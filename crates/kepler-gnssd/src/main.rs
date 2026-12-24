// SPDX-License-Identifier: GPL-2.0-or-later
//
//! Long-running userspace owner of the Samsung KEPLER GNSS receiver.
//!
//! The kernel boots the receiver when its device is opened. This daemon owns the
//! runtime transport, establishes the CHPP/BETP session, and serves NMEA to every
//! client connected to /run/gnss-share.sock. Where there is a diagnostic channel
//! (downstream's /dev/gnss_dump) it can drain and decode that too. Navigation starts on the first client and stops on the
//! last without tearing down the receiver's warm state.

mod mems;
mod protocol;

use gnss_betp::{dump_message_name, ChppDecoder, DumpDecoder};
use protocol::{
    encode_prologue, parse_prologue, Event, Output, PrologueRecord, Protocol,
    MIDSID_DCXO_CORRECTIONS,
};
use std::collections::{BTreeMap, VecDeque};
use std::ffi::{CStr, CString};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const DEFAULT_CHPP: &str = "/dev/gnss0";
/// How long to wait for the modem, which boots the receiver
const OPEN_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_SOCKET: &str = "/run/gnss-share.sock";
const DEFAULT_PROLOGUE: &str = "/etc/kepler-gnssd/session-prologue.bin";
/// Where the session-open batch that last produced a fix is kept.  State the
/// daemon writes about this board, not configuration someone installs, so it
/// lives under /var/lib rather than /etc.
const DEFAULT_SESSION_CACHE: &str = "/var/lib/kepler-gnssd/session-open.bin";
/// Where the crystal calibration the receiver handed back is kept. Stock's
/// equivalent is `cm_dcxo_corrections.bin`. Per-unit, so it is learned here
/// and never shipped.
const DEFAULT_DCXO_CACHE: &str = "/var/lib/kepler-gnssd/dcxo-corrections.bin";
const DEFAULT_GROUP: &str = "geoclue";
/// gpsd drops privileges to nobody:dialout, and grantpt leaves a slave owned
/// by root alone, so a device it cannot open is no use to it.
const DEFAULT_PTY_GROUP: &str = "dialout";
const MAX_CLIENT_BACKLOG: usize = 16 * 1024;
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);
/*
 * How many times a frame is re-offered to the receiver before the session is
 * given up on, and how long to wait in between.
 *
 * A write to the receiver is a two-wire handshake: the driver asserts the
 * host-ready line and waits for the receiver to answer on its own before it
 * clocks anything.  That handshake has to share both lines with the inbound
 * burst path, so a write can lose it and come back ETIMEDOUT with the
 * receiver perfectly alive -- which is what the vendor driver reports as
 * EBUSY, and what its daemon answers by offering the frame again.  Treating
 * one lost handshake as the end of the session instead costs the whole
 * session: the daemon exits, systemd restarts it ten seconds later, and the
 * receiver is left mid-frame for the next run to trip over.  Four tries over
 * ~150 ms is far longer than a burst takes to drain and still short enough
 * that a receiver which really has stopped answering is reported promptly.
 */
const WRITE_TRIES: u32 = 4;
const WRITE_RETRY: Duration = Duration::from_millis(50);

const USAGE: &str = "\
kepler-gnssd -- serve Samsung KEPLER GNSS positions as NMEA

Usage: kepler-gnssd [OPTIONS]

The receiver must have been started by gnss-codeload once this boot.

Options:
      --device PATH          CHPP device (default: /dev/gnss0)
      --dump-device PATH     SHMIPC diagnostic device (default: none)
      --prologue PATH        Board session profile (default:
                             /etc/kepler-gnssd/session-prologue.bin)
      --session-cache PATH   Where to keep the session-open batch that last
                             produced a fix, and replay it on later runs
                             (default: /var/lib/kepler-gnssd/session-open.bin).
                             Written only once a session has actually fixed, so
                             a batch that does not work is never persisted
      --no-session-cache     Always open with the batch compiled in, and do not
                             record one
      --dcxo-cache PATH      Where to keep the crystal calibration the receiver
                             hands back, and give it back at the next session
                             start, which narrows the acquisition frequency
                             search (default:
                             /var/lib/kepler-gnssd/dcxo-corrections.bin)
      --no-dcxo-cache        Do not keep or replay it
      --socket PATH          NMEA stream socket (default: /run/gnss-share.sock)
      --socket-group GROUP   Socket group (default: geoclue)
      --no-socket-group      Keep the daemon's effective group
      --socket-mode OCTAL    Socket permissions (default: 0660)
      --interval-ms MS       Position period (default: 1000)
      --mems                 Feed accelerometer and gyroscope samples to the
                             receiver, as stock does; the staged header
                             declares MEMS present, so the navigation engine
                             expects them
      --mems-hz HZ           Sensor rate when --mems is given (default: 100)
      --dump-capture PATH    Save raw dump-channel bytes for diagnosis
      --dump-log             Print decoded KEPLER LOG_TEXT records
      --log-records          Report every record id the receiver sends, as it
                             first appears, and a census every 60s. The daemon
                             acts only on the position record, so this is the
                             only way to see what else is on offer
      --pty PATH             Also serve NMEA on a pseudo-terminal linked at
                             PATH, for consumers that need a device rather
                             than a socket (gpsd takes a serial device or a
                             tcp:// URL, never a unix socket). Navigation
                             starts when something opens it, not merely
                             because it exists.
      --pty-group GROUP      Group for the pty (default: dialout, the group
                             gpsd drops to)
      --no-pty-group         Leave the pty owned as grantpt made it
      --always-on            Stream without a socket client (device tests)
  -v, --verbose              Log setup, clients, fixes and dump statistics
  -h, --help                 Show this help
";

#[derive(Debug)]
struct Args {
    chpp: PathBuf,
    dump: Option<PathBuf>,
    prologue: PathBuf,
    session_cache: Option<PathBuf>,
    dcxo_cache: Option<PathBuf>,
    socket: PathBuf,
    socket_group: Option<String>,
    socket_mode: u32,
    interval_ms: u32,
    mems: bool,
    mems_hz: u32,
    dump_capture: Option<PathBuf>,
    dump_log: bool,
    log_records: bool,
    always_on: bool,
    pty: Option<PathBuf>,
    pty_group: Option<String>,
    verbose: bool,
}

fn parse_args() -> Result<Args, String> {
    use lexopt::prelude::*;

    let mut args = Args {
        chpp: DEFAULT_CHPP.into(),
        dump: None,
        prologue: DEFAULT_PROLOGUE.into(),
        session_cache: Some(DEFAULT_SESSION_CACHE.into()),
        dcxo_cache: Some(DEFAULT_DCXO_CACHE.into()),
        socket: DEFAULT_SOCKET.into(),
        socket_group: Some(DEFAULT_GROUP.into()),
        socket_mode: 0o660,
        interval_ms: 1_000,
        mems: false,
        mems_hz: 100,
        dump_capture: None,
        dump_log: false,
        log_records: false,
        always_on: false,
        pty: None,
        pty_group: Some(DEFAULT_PTY_GROUP.into()),
        verbose: false,
    };
    let mut parser = lexopt::Parser::from_env();
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Long("device") => args.chpp = parser.value().map_err(|e| e.to_string())?.into(),
            Long("dump-device") => {
                args.dump = Some(parser.value().map_err(|e| e.to_string())?.into())
            }
            Long("prologue") => args.prologue = parser.value().map_err(|e| e.to_string())?.into(),
            Long("session-cache") => {
                args.session_cache = Some(parser.value().map_err(|e| e.to_string())?.into())
            }
            Long("no-session-cache") => args.session_cache = None,
            Long("dcxo-cache") => {
                args.dcxo_cache = Some(parser.value().map_err(|e| e.to_string())?.into())
            }
            Long("no-dcxo-cache") => args.dcxo_cache = None,
            Long("socket") => args.socket = parser.value().map_err(|e| e.to_string())?.into(),
            Long("socket-group") => {
                args.socket_group = Some(
                    parser
                        .value()
                        .map_err(|e| e.to_string())?
                        .to_string_lossy()
                        .into_owned(),
                )
            }
            Long("no-socket-group") => args.socket_group = None,
            Long("socket-mode") => {
                let value = parser
                    .value()
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .into_owned();
                let value = value.strip_prefix("0o").unwrap_or(&value);
                args.socket_mode = u32::from_str_radix(value, 8)
                    .map_err(|_| format!("invalid octal socket mode {value:?}"))?;
                if args.socket_mode > 0o777 {
                    return Err("socket mode must not exceed 0777".into());
                }
            }
            Long("mems") => args.mems = true,
            Long("mems-hz") => {
                args.mems_hz = parser
                    .value()
                    .map_err(|e| e.to_string())?
                    .parse()
                    .map_err(|_| "mems-hz must be an integer".to_string())?;
                if !(10..=200).contains(&args.mems_hz) {
                    return Err("mems-hz must be between 10 and 200".into());
                }
            }
            Long("interval-ms") => {
                let value = parser
                    .value()
                    .map_err(|e| e.to_string())?
                    .to_string_lossy()
                    .parse::<u32>()
                    .map_err(|_| "interval must be an integer in milliseconds".to_string())?;
                if !(100..=60_000).contains(&value) {
                    return Err("interval must be between 100 and 60000 ms".into());
                }
                args.interval_ms = value;
            }
            Long("dump-capture") => {
                args.dump_capture = Some(parser.value().map_err(|e| e.to_string())?.into())
            }
            Long("dump-log") => args.dump_log = true,
            Long("log-records") => args.log_records = true,
            Long("always-on") => args.always_on = true,
            Long("pty") => args.pty = Some(parser.value().map_err(|e| e.to_string())?.into()),
            Long("pty-group") => {
                args.pty_group = Some(
                    parser
                        .value()
                        .map_err(|e| e.to_string())?
                        .into_string()
                        .map_err(|_| "--pty-group is not valid UTF-8".to_string())?,
                )
            }
            Long("no-pty-group") => args.pty_group = None,
            Short('v') | Long("verbose") => args.verbose = true,
            Short('h') | Long("help") => {
                print!("{USAGE}");
                exit(0);
            }
            _ => return Err(arg.unexpected().to_string()),
        }
    }
    Ok(args)
}

static STOP: AtomicBool = AtomicBool::new(false);

/*
 * Paused for system sleep (SIGUSR1, cleared by SIGUSR2; sent by the
 * system-sleep hook). A session left running across suspend-to-RAM goes
 * unserved for the whole sleep -- the receiver's data-ready line is not a
 * wakeup -- and the receiver can come out of it answering control messages
 * but never streaming again, which survives AP reboots. Stopping navigation
 * first is what the stock GNSS daemon effectively does: it never leaves a
 * session running that nothing reads.
 */
static PAUSED: AtomicBool = AtomicBool::new(false);
const PAUSED_MARKER: &str = "/run/kepler-gnssd.paused";

extern "C" fn signal_stop(_: libc::c_int) {
    STOP.store(true, Ordering::Release);
}

extern "C" fn signal_pause(_: libc::c_int) {
    PAUSED.store(true, Ordering::Release);
}

extern "C" fn signal_resume(_: libc::c_int) {
    PAUSED.store(false, Ordering::Release);
}

fn install_signal_handlers() {
    unsafe {
        let handler = signal_stop as *const () as libc::sighandler_t;
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGTERM, handler);
        libc::signal(libc::SIGUSR1, signal_pause as *const () as libc::sighandler_t);
        libc::signal(libc::SIGUSR2, signal_resume as *const () as libc::sighandler_t);
    }
}

struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn bind_socket(args: &Args) -> io::Result<(UnixListener, SocketGuard)> {
    if let Some(dir) = args.socket.parent() {
        std::fs::create_dir_all(dir)?;
    }
    if let Ok(metadata) = std::fs::symlink_metadata(&args.socket) {
        if !metadata.file_type().is_socket() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                format!("{} exists and is not a socket", args.socket.display()),
            ));
        }
        if UnixStream::connect(&args.socket).is_ok() {
            return Err(io::Error::new(
                io::ErrorKind::AddrInUse,
                format!("{} is already serving clients", args.socket.display()),
            ));
        }
        std::fs::remove_file(&args.socket)?;
    }

    let listener = UnixListener::bind(&args.socket)?;
    let guard = SocketGuard(args.socket.clone());
    std::fs::set_permissions(
        &args.socket,
        std::fs::Permissions::from_mode(args.socket_mode),
    )?;
    if let Some(group) = &args.socket_group {
        match group_gid(group) {
            Ok(gid) => chown_group(&args.socket, gid)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                eprintln!(
                    "kepler-gnssd: group {group:?} does not exist; socket keeps the daemon's group"
                );
            }
            Err(e) => return Err(e),
        }
    }
    listener.set_nonblocking(true)?;
    Ok((listener, guard))
}

fn group_gid(name: &str) -> io::Result<libc::gid_t> {
    let name = CString::new(name)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "group contains NUL"))?;
    let group = unsafe { libc::getgrnam(name.as_ptr()) };
    if group.is_null() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "socket group not found",
        ));
    }
    Ok(unsafe { (*group).gr_gid })
}

fn chown_group(path: &Path, gid: libc::gid_t) -> io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "socket path contains NUL"))?;
    let rc = unsafe { libc::chown(path.as_ptr(), !0 as libc::uid_t, gid) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Whether anything is actually listening for fixes. A socket client counts
/// from the moment it connects; a pseudo-terminal counts only while something
/// has its other end open, so leaving the device present costs nothing until a
/// reader such as gpsd arrives.
fn has_subscriber(args: &Args, peers: &[Peer]) -> bool {
    !PAUSED.load(Ordering::Acquire)
        && (args.always_on
            || peers
                .iter()
                .any(|peer| if peer.persistent { peer.attached } else { true }))
}

fn pollfd(fd: RawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd,
        events,
        revents: 0,
    }
}

fn timeout_ms(deadline: Option<Instant>) -> i32 {
    let Some(deadline) = deadline else {
        return 1_000;
    };
    let now = Instant::now();
    if deadline <= now {
        return 0;
    }
    deadline.duration_since(now).as_millis().min(1_000) as i32
}


/// A pseudo-terminal whose slave is linked at a stable path, so a consumer that
/// needs a device rather than a socket can be pointed straight at it. gpsd
/// takes a serial device or a tcp://, udp:// or gpsd:// URL and has no unix
/// socket source at all, so without this it needs a socat bridge in between.
struct PtyGuard {
    path: PathBuf,
}

impl Drop for PtyGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn open_pty(path: &Path, group: Option<&str>) -> io::Result<(File, PtyGuard)> {
    let fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let master = unsafe { OwnedFd::from_raw_fd(fd) };
    if unsafe { libc::grantpt(master.as_raw_fd()) } < 0
        || unsafe { libc::unlockpt(master.as_raw_fd()) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    let name = unsafe { libc::ptsname(master.as_raw_fd()) };
    if name.is_null() {
        return Err(io::Error::last_os_error());
    }
    let slave = unsafe { CStr::from_ptr(name) }.to_string_lossy().into_owned();

    // A consumer that stops reading must not be able to stall the daemon.
    if unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if let Some(name) = group {
        let gid = group_gid(name)?;
        chown_group(Path::new(&slave), gid)?;
    }
    std::fs::set_permissions(&slave, std::fs::Permissions::from_mode(0o660))?;

    // A master reports POLLHUP only once its slave has been opened and closed
    // again. Until then it looks as if a reader were attached, which would
    // keep the receiver navigating from boot with nobody listening.
    drop(
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOCTTY)
            .open(&slave)?,
    );

    let _ = std::fs::remove_file(path);
    std::os::unix::fs::symlink(&slave, path)?;
    eprintln!(
        "kepler-gnssd: NMEA device {} -> {slave}",
        path.display()
    );
    Ok((File::from(master), PtyGuard { path: path.to_path_buf() }))
}

struct Peer {
    io: File,
    output: VecDeque<u8>,
    read_open: bool,
    doomed: bool,
    /// A pseudo-terminal stays even with nothing on the other end: a master
    /// with no slave open reports POLLHUP, and dropping it on that would take
    /// the device away the moment gpsd restarted.
    persistent: bool,
    /// Whether anything currently has the other end open. A master with no
    /// slave open reports POLLHUP, so this tracks a reader arriving and
    /// leaving -- which is what makes a pty subscribe on demand like a socket
    /// client rather than navigating for as long as the daemon lives.
    attached: bool,
}

fn accept_all(listener: &UnixListener, peers: &mut Vec<Peer>, verbose: bool) -> io::Result<()> {
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(true)?;
                peers.push(Peer {
                    io: File::from(OwnedFd::from(stream)),
                    output: VecDeque::new(),
                    read_open: true,
                    doomed: false,
                    persistent: false,
                    attached: true,
                });
                if verbose {
                    eprintln!(
                        "kepler-gnssd: NMEA client connected ({} total)",
                        peers.len()
                    );
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn service_peer(peer: &mut Peer, revents: libc::c_short) {
    if revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
        peer.doomed = !peer.persistent;
        return;
    }
    if peer.read_open && revents & libc::POLLIN != 0 {
        let mut discard = [0u8; 128];
        loop {
            match peer.io.read(&mut discard) {
                Ok(0) => {
                    // NMEA is a one-way stream. A client may close only its
                    // write half (for example `socat` after stdin reaches EOF)
                    // and continue reading fixes from the other half.
                    peer.read_open = false;
                    break;
                }
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    peer.doomed = true;
                    break;
                }
            }
        }
    }
    if revents & libc::POLLOUT != 0 && !peer.output.is_empty() {
        let bytes = peer.output.make_contiguous();
        match peer.io.write(bytes) {
            Ok(0) => peer.doomed = true,
            Ok(n) => {
                peer.output.drain(..n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => peer.doomed = true,
        }
    }
    if peer.persistent {
        // POLLHUP on a master means no slave is open; it clears when a reader
        // such as gpsd opens the device.
        peer.attached = revents & libc::POLLHUP == 0;
    }
    if revents & libc::POLLHUP != 0 {
        peer.doomed = !peer.persistent;
    }
}

/// Whether a failed write says "not now" rather than "never again".
///
/// ETIMEDOUT is the driver's lost-handshake report and EBUSY is the vendor
/// driver's; EINTR and EAGAIN are the usual pair.  Anything else -- ENODEV
/// from a receiver that has gone away, EIO -- is terminal and propagates.
fn write_is_transient(e: &io::Error) -> bool {
    matches!(
        e.raw_os_error(),
        Some(libc::ETIMEDOUT) | Some(libc::EBUSY) | Some(libc::EINTR) | Some(libc::EAGAIN)
    )
}

/// Hand one frame to the receiver, re-offering the part it has not taken.
///
/// The offset is tracked rather than restarting the frame, because a short
/// write has already reached the receiver and resending those bytes would
/// corrupt the stream.
fn write_frame<W: Write>(dev: &mut W, bytes: &[u8]) -> io::Result<()> {
    let mut off = 0;
    let mut tries = 0;
    while off < bytes.len() {
        match dev.write(&bytes[off..]) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => {
                off += n;
                tries = 0;
            }
            Err(ref e) if write_is_transient(e) => {
                tries += 1;
                if tries >= WRITE_TRIES {
                    return Err(io::Error::from_raw_os_error(e.raw_os_error().unwrap()));
                }
                std::thread::sleep(WRITE_RETRY);
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

fn write_chpp(dev: &mut File, writes: Vec<Vec<u8>>) -> io::Result<()> {
    for bytes in writes {
        write_frame(dev, &bytes)?;
    }
    Ok(())
}

/// Keep the session-open batch that just produced a fix, so the next run opens
/// with what is known to work on this board rather than the table compiled in.
///
/// Written through a temporary and renamed, so a run that dies mid-write
/// cannot leave a half-written batch behind. Failures are reported and
/// otherwise ignored: a cache that cannot be written costs nothing but the
/// bootstrap, and is no reason to stop serving positions.
fn save_session_cache(path: &Path, records: &[protocol::PrologueRecord]) {
    if records.is_empty() {
        return;
    }
    save_blob(path, &encode_prologue(records), &format!("{} records", records.len()));
}

/// Write `bytes` to `path` through a temporary and a rename, skipping the
/// write when the file already holds them.
fn save_blob(path: &Path, encoded: &[u8], what: &str) {
    if let Ok(existing) = std::fs::read(path) {
        if existing == encoded {
            return;
        }
    }
    if let Some(dir) = path.parent() {
        if let Err(e) = std::fs::create_dir_all(dir) {
            eprintln!("kepler-gnssd: {}: {e}", dir.display());
            return;
        }
    }
    let tmp = path.with_extension("tmp");
    let write = std::fs::write(&tmp, encoded).and_then(|()| std::fs::rename(&tmp, path));
    match write {
        Ok(()) => eprintln!("kepler-gnssd: recorded {what} to {}", path.display()),
        Err(e) => {
            let _ = std::fs::remove_file(&tmp);
            eprintln!("kepler-gnssd: {}: {e}", path.display());
        }
    }
}

fn handle_output(
    output: Output,
    dev: &mut File,
    peers: &mut [Peer],
    verbose: bool,
) -> io::Result<()> {
    write_chpp(dev, output.writes)?;
    for event in output.events {
        match event {
            Event::State(state) => eprintln!("kepler-gnssd: {state}"),
            Event::Position(position) => {
                let nmea = format!("{}{}", position.to_gga(), position.to_rmc());
                for peer in peers.iter_mut() {
                    if peer.output.len() + nmea.len() > MAX_CLIENT_BACKLOG {
                        if peer.persistent {
                            // Nothing has the device open: keep the newest
                            // sentences and let the stale ones go.
                            let drop_to = peer.output.len() / 2;
                            peer.output.drain(..drop_to);
                            peer.output.extend(nmea.bytes());
                        } else {
                            peer.doomed = true;
                        }
                    } else {
                        peer.output.extend(nmea.bytes());
                    }
                }
                if verbose {
                    eprintln!(
                        "kepler-gnssd: fix {:.7}, {:.7}, accuracy {:.1} m",
                        position.lat_deg, position.lon_deg, position.h_acc_m
                    );
                }
            }
        }
    }
    Ok(())
}

#[derive(Default)]
struct DumpStats {
    bytes: u64,
    frames: u64,
    log_text: u64,
    ids: BTreeMap<u16, u64>,
}

fn read_dump(
    dump: &mut File,
    decoder: &mut DumpDecoder,
    capture: &mut Option<File>,
    stats: &mut DumpStats,
    print_log: bool,
) -> io::Result<()> {
    let mut buf = [0u8; 8192];
    loop {
        match dump.read(&mut buf) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "dump channel closed",
                ))
            }
            Ok(n) => {
                stats.bytes += n as u64;
                if let Some(file) = capture {
                    file.write_all(&buf[..n])?;
                }
                decoder.push(&buf[..n]);
                while let Some(frame) = decoder.next_frame() {
                    stats.frames += 1;
                    *stats.ids.entry(frame.midsid).or_insert(0) += 1;
                    if let Some(log) = frame.log_text() {
                        stats.log_text += 1;
                        if print_log {
                            eprintln!("kepler[{:<10}] {}", log.receiver_ms, log.text);
                        }
                    }
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

struct DumpSummary {
    stats: DumpStats,
    buffered: usize,
}

struct DumpDrain {
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<io::Result<DumpSummary>>>,
}

impl DumpDrain {
    /// Start the independent dump drain and wait until it has consumed
    /// everything already queued. CHPP writes can block for the driver's
    /// five-second handshake timeout, so draining this high-volume channel in
    /// the main poll loop is not continuous enough.
    fn start(path: &Path, args: &Args) -> io::Result<Self> {
        let mut dump = OpenOptions::new().read(true).write(true).open(path)?;
        set_nonblocking(dump.as_raw_fd())?;
        let mut capture = match &args.dump_capture {
            Some(path) => Some(File::create(path)?),
            None => None,
        };
        let print_log = args.dump_log;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(0);
        let handle = std::thread::Builder::new()
            .name("kepler-dump".into())
            .spawn(move || {
                let mut decoder = DumpDecoder::new();
                let mut stats = DumpStats::default();

                // Drain the backlog before allowing the first CHPP RESET.
                let initial = (|| -> io::Result<()> {
                    let revents = poll_revents(dump.as_raw_fd(), 0)?;
                    if revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "dump channel failed",
                        ));
                    }
                    if revents & libc::POLLIN != 0 {
                        read_dump(&mut dump, &mut decoder, &mut capture, &mut stats, print_log)?;
                    }
                    Ok(())
                })();
                if let Err(e) = initial {
                    let kind = e.kind();
                    let message = e.to_string();
                    let _ = ready_tx.send(Err(message.clone()));
                    return Err(io::Error::new(kind, message));
                }
                let _ = ready_tx.send(Ok(()));

                while !thread_stop.load(Ordering::Acquire) {
                    let revents = match poll_revents(dump.as_raw_fd(), 100) {
                        Ok(revents) => revents,
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) => return Err(e),
                    };
                    if revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "dump channel failed",
                        ));
                    }
                    if revents & libc::POLLIN != 0 {
                        read_dump(&mut dump, &mut decoder, &mut capture, &mut stats, print_log)?;
                    }
                }
                Ok(DumpSummary {
                    stats,
                    buffered: decoder.buffered_len(),
                })
            })?;

        match ready_rx.recv_timeout(Duration::from_secs(1)) {
            Ok(Ok(())) => Ok(Self {
                stop,
                handle: Some(handle),
            }),
            Ok(Err(message)) => {
                let _ = handle.join();
                Err(io::Error::other(message))
            }
            Err(e) => {
                stop.store(true, Ordering::Release);
                let _ = handle.join();
                Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("dump drain did not start: {e}"),
                ))
            }
        }
    }

    fn check(&mut self) -> io::Result<()> {
        if !self
            .handle
            .as_ref()
            .is_some_and(|handle| handle.is_finished())
        {
            return Ok(());
        }
        match self.handle.take().unwrap().join() {
            Ok(Err(e)) => Err(e),
            Ok(Ok(_)) => Err(io::Error::other("dump drain stopped unexpectedly")),
            Err(_) => Err(io::Error::other("dump drain thread panicked")),
        }
    }

    fn finish(mut self) -> io::Result<DumpSummary> {
        self.stop.store(true, Ordering::Release);
        let Some(handle) = self.handle.take() else {
            return Err(io::Error::other("dump drain already stopped"));
        };
        match handle.join() {
            Ok(result) => result,
            Err(_) => Err(io::Error::other("dump drain thread panicked")),
        }
    }
}

impl Drop for DumpDrain {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn poll_revents(fd: RawFd, timeout_ms: i32) -> io::Result<libc::c_short> {
    let mut pfd = pollfd(fd, libc::POLLIN);
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(pfd.revents)
    }
}

fn read_chpp(
    dev: &mut File,
    decoder: &mut ChppDecoder,
    protocol: &mut Protocol,
    peers: &mut [Peer],
    verbose: bool,
) -> io::Result<()> {
    let mut buf = [0u8; 8192];
    let n = match dev.read(&mut buf) {
        Ok(0) => {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "CHPP channel closed",
            ))
        }
        Ok(n) => n,
        Err(e) if e.kind() == io::ErrorKind::Interrupted => return Ok(()),
        Err(e) => return Err(e),
    };
    decoder.push(&buf[..n]);
    while let Some(frame) = decoder.next_frame() {
        let output = protocol.on_frame(&frame, Instant::now());
        handle_output(output, dev, peers, verbose)?;
    }
    Ok(())
}

fn dump_summary(summary: &DumpSummary) {
    eprintln!(
        "kepler-gnssd: dump channel: {} bytes, {} frames, {} LOG_TEXT, {} buffered bytes",
        summary.stats.bytes, summary.stats.frames, summary.stats.log_text, summary.buffered
    );
    if !summary.stats.ids.is_empty() {
        eprint!("kepler-gnssd: dump records:");
        for (&id, &count) in &summary.stats.ids {
            eprint!(
                " {id:#06x}({})={count}",
                dump_message_name(id).unwrap_or("unknown")
            );
        }
        eprintln!();
    }
}

fn run_loop(
    args: &Args,
    listener: &UnixListener,
    chpp: &mut File,
    dump_drain: &mut Option<DumpDrain>,
    protocol: &mut Protocol,
    chpp_decoder: &mut ChppDecoder,
    peers: &mut Vec<Peer>,
) -> io::Result<()> {
    let mut was_ready = protocol.is_ready();
    let mut setup_generation = protocol.setup_generation();
    let mut setup_deadline = (!was_ready).then(|| Instant::now() + SETUP_TIMEOUT);
    // The sensor feed is opened once navigation is actually running: the
    // receiver has no use for samples before then, and reading the sensors
    // while idle would spin the sensor hub for nothing.
    let mut sensors: Option<mems::Mems> = None;
    let mut mems_failed = false;
    let mut mems_sent: u64 = 0;
    let mut mems_dropped: u64 = 0;
    let mut cache_saved = false;
    let mut last_census = Instant::now();
    let mut paused_seen = false;
    while !STOP.load(Ordering::Acquire) {
        if let Some(drain) = dump_drain {
            drain.check()?;
        }
        let now = Instant::now();
        handle_output(protocol.tick(now), chpp, peers, args.verbose)?;
        let paused = PAUSED.load(Ordering::Acquire);
        if paused != paused_seen {
            paused_seen = paused;
            handle_output(
                protocol.set_wanted(has_subscriber(args, peers), now),
                chpp,
                peers,
                args.verbose,
            )?;
            if paused {
                let _ = std::fs::write(PAUSED_MARKER, b"");
            } else {
                let _ = std::fs::remove_file(PAUSED_MARKER);
            }
            eprintln!(
                "kepler-gnssd: navigation {} for system sleep",
                if paused { "paused" } else { "resumed" }
            );
        }
        if args.log_records {
            for (midsid, proto, len) in protocol.take_new_records() {
                eprintln!(
                    "kepler-gnssd: receiver sends {midsid:#06x} (proto {proto}, {len} bytes)"
                );
            }
            if now.duration_since(last_census) >= Duration::from_secs(60) {
                last_census = now;
                let census = protocol.record_census();
                let line = census
                    .iter()
                    .map(|(m, (n, l))| format!("{m:#06x}x{n}/{l}B"))
                    .collect::<Vec<_>>()
                    .join(" ");
                eprintln!("kepler-gnssd: records so far: {line}");
            }
        }
        if let Some(raw) = protocol.take_dcxo() {
            if let Some(path) = args.dcxo_cache.as_deref() {
                save_blob(path, &raw, &format!("{} bytes of crystal calibration", raw.len()));
            }
        }
        // A fix proves the batch this session opened with. Keep it once.
        if !cache_saved && protocol.has_fixed() {
            if let Some(path) = args.session_cache.as_deref() {
                save_session_cache(path, protocol.session_open_used());
            }
            cache_saved = true;
        }
        if args.mems {
            if sensors.is_none() && !mems_failed && protocol.is_streaming() {
                match mems::Mems::open(args.mems_hz, mems::boottime_ns()) {
                    Ok(m) => {
                        if args.verbose {
                            eprintln!("kepler-gnssd: MEMS feed open at {} Hz", args.mems_hz);
                        }
                        sensors = Some(m);
                    }
                    Err(e) => {
                        // Report once; a missing sensor is not fatal, but
                        // retrying every loop would flood the log.
                        eprintln!("kepler-gnssd: MEMS feed unavailable: {e}");
                        mems_failed = true;
                    }
                }
            }
            if !protocol.is_streaming() {
                sensors = None;
            }
            if let Some(m) = sensors.as_mut() {
                while let Some(body) = m.poll() {
                    let out = protocol.send_record(mems::MIDSID_MEMS, mems::PROTO_MEMS, &body);
                    /*
                     * A sensor batch is not worth a session.  The receiver
                     * fuses whatever arrives and the next batch is 50 ms
                     * away, so a refused one is dropped -- resending it later
                     * would feed the nav engine stale motion anyway.  Stop
                     * offering samples for this iteration and let the poll
                     * below give the link a moment.
                     */
                    match handle_output(out, chpp, peers, args.verbose) {
                        Ok(()) => mems_sent += 1,
                        Err(ref e) if write_is_transient(e) => {
                            mems_dropped += 1;
                            if mems_dropped % 100 == 1 {
                                eprintln!(
                                    "kepler-gnssd: receiver would not take a sensor batch ({e}); \
                                     {mems_dropped} dropped so far"
                                );
                            }
                            break;
                        }
                        Err(e) => return Err(e),
                    }
                    // Periodic rather than per-record: at 100 Hz in batches of
                    // five this is one line every ten seconds.
                    if args.verbose && mems_sent % 200 == 0 {
                        eprintln!("kepler-gnssd: MEMS records sent: {mems_sent}");
                    }
                }
            }
        }
        let ready = protocol.is_ready();
        let generation = protocol.setup_generation();
        if generation != setup_generation {
            setup_generation = generation;
            setup_deadline = Some(now + SETUP_TIMEOUT);
        } else if ready {
            setup_deadline = None;
        } else if was_ready {
            setup_deadline = Some(now + SETUP_TIMEOUT);
        }
        was_ready = ready;
        if setup_deadline.is_some_and(|deadline| deadline <= now) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "CHPP/BETP setup did not complete within 30 seconds",
            ));
        }

        let mut fds = Vec::with_capacity(2 + peers.len());
        fds.push(pollfd(chpp.as_raw_fd(), libc::POLLIN));
        fds.push(pollfd(listener.as_raw_fd(), libc::POLLIN));
        let mut polled: Vec<usize> = Vec::with_capacity(peers.len());
        for (index, peer) in peers.iter().enumerate() {
            if peer.persistent && !peer.attached {
                continue;
            }
            let mut events = 0;
            if peer.read_open {
                events |= libc::POLLIN;
            }
            if !peer.output.is_empty() {
                events |= libc::POLLOUT;
            }
            fds.push(pollfd(peer.io.as_raw_fd(), events));
            polled.push(index);
        }
        // Sensor samples arrive on a channel poll() cannot see, so come back
        // for each batch instead of waiting for the receiver to say something.
        let mems_deadline = sensors.as_ref().map(|m| Instant::now() + m.batch_period());
        let deadline = [protocol.next_deadline(), setup_deadline, mems_deadline]
            .into_iter()
            .flatten()
            .min();
        let rc = unsafe {
            libc::poll(
                fds.as_mut_ptr(),
                fds.len() as libc::nfds_t,
                timeout_ms(deadline),
            )
        };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }

        if fds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "CHPP channel failed",
            ));
        }
        if fds[0].revents & libc::POLLIN != 0 {
            read_chpp(chpp, chpp_decoder, protocol, peers, args.verbose)?;
        }
        let wanted_before = has_subscriber(&args, &peers);

        /*
         * A pty master with no slave open reports POLLHUP, and POLLHUP comes
         * back whatever events were asked for -- so polling an unattached
         * device alongside everything else would return immediately, forever.
         * Sample those separately with a zero timeout instead, which notices a
         * reader arriving within one loop iteration.
         *
         * This has to run after wanted_before is taken: updating it earlier
         * made the subscriber state change invisible to the comparison below,
         * so navigation never started when gpsd opened the device.
         */
        for peer in peers.iter_mut().filter(|p| p.persistent) {
            if let Ok(revents) = poll_revents(peer.io.as_raw_fd(), 0) {
                peer.attached = revents & libc::POLLHUP == 0;
            }
        }
        if fds[1].revents & libc::POLLIN != 0 {
            accept_all(listener, peers, args.verbose)?;
        }
        for (slot, &index) in polled.iter().enumerate() {
            service_peer(&mut peers[index], fds[2 + slot].revents);
        }
        let old_len = peers.len();
        peers.retain(|peer| !peer.doomed);
        if args.verbose && peers.len() != old_len {
            eprintln!(
                "kepler-gnssd: NMEA client disconnected ({} total)",
                peers.len()
            );
        }
        let wanted_after = has_subscriber(&args, &peers);
        if wanted_before != wanted_after {
            handle_output(
                protocol.set_wanted(wanted_after, Instant::now()),
                chpp,
                peers,
                args.verbose,
            )?;
        }
    }
    Ok(())
}

/// Open the receiver, which makes the kernel boot it. That fails with EAGAIN
/// until the modem is up, because the modem loads the firmware. A receiver that
/// already runs is left alone, unless it stopped answering in the last session.
fn open_receiver(path: &Path) -> io::Result<File> {
    let deadline = Instant::now() + OPEN_TIMEOUT;
    loop {
        match OpenOptions::new().read(true).write(true).open(path) {
            Err(e)
                if e.kind() == io::ErrorKind::WouldBlock
                    && Instant::now() < deadline
                    && !STOP.load(Ordering::Acquire) =>
            {
                std::thread::sleep(Duration::from_millis(200))
            }
            result => return result,
        }
    }
}

fn run(args: Args) -> io::Result<()> {
    /*
     * A board profile is optional. Stock rebuilds these records from gps.cfg at
     * every session open, so they are configuration rather than state: a board
     * that has none has simply not had them captured yet, and the receiver
     * still opens its BETP service and streams without them. A file that *is*
     * present has to be a valid one.
     */
    let prologue = match std::fs::read(&args.prologue) {
        Ok(raw) => parse_prologue(&raw).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {e}", args.prologue.display()),
            )
        })?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            eprintln!(
                "kepler-gnssd: no board profile at {}; continuing without one",
                args.prologue.display()
            );
            Vec::new()
        }
        Err(e) => return Err(e),
    };
    /*
     * The crystal calibration a previous run was handed. Stock pushes this at
     * session start before anything else, so it goes in front of the prologue.
     */
    let mut prologue = prologue;
    if let Some(raw) = args.dcxo_cache.as_ref().and_then(|p| std::fs::read(p).ok()) {
        eprintln!(
            "kepler-gnssd: replaying {} bytes of stored crystal calibration",
            raw.len()
        );
        prologue.insert(
            0,
            PrologueRecord {
                midsid: MIDSID_DCXO_CORRECTIONS,
                proto: 2,
                data: raw,
            },
        );
    }

    /*
     * The session-open batch a previous run proved on this board.  Absent on a
     * fresh install, in which case the batch compiled in opens the session and
     * -- if that session fixes -- gets written here for next time.
     */
    let session_open = match args.session_cache.as_ref().map(std::fs::read) {
        Some(Ok(raw)) => parse_prologue(&raw).unwrap_or_else(|e| {
            eprintln!("kepler-gnssd: ignoring unreadable session cache: {e}");
            Vec::new()
        }),
        _ => Vec::new(),
    };

    let (listener, _socket_guard) = bind_socket(&args)?;
    let mut pty_guard = None;
    let mut initial_peers: Vec<Peer> = Vec::new();
    if let Some(path) = args.pty.clone() {
        let (io, guard) = open_pty(&path, args.pty_group.as_deref())?;
        pty_guard = Some(guard);
        initial_peers.push(Peer {
            io,
            output: VecDeque::new(),
            read_open: false,
            doomed: false,
            persistent: true,
            // Nothing has the device open yet, so it is not a subscriber.
            attached: false,
        });
    }
    let _ = &pty_guard;
    let mut chpp = open_receiver(&args.chpp)?;
    let mut dump_drain = match &args.dump {
        Some(path) => Some(DumpDrain::start(path, &args)?),
        None => None,
    };

    eprintln!(
        "kepler-gnssd: serving {} from {}, profile {}",
        args.socket.display(),
        args.chpp.display(),
        if prologue.is_empty() {
            "none".into()
        } else {
            args.prologue.display().to_string()
        }
    );
    if !session_open.is_empty() {
        eprintln!(
            "kepler-gnssd: opening with the {} cached session-open records",
            session_open.len()
        );
    }
    let mut protocol =
        Protocol::with_session_open(prologue, session_open, args.interval_ms);
    let mut chpp_decoder = ChppDecoder::new();
    let mut peers: Vec<Peer> = initial_peers;
    handle_output(protocol.begin(), &mut chpp, &mut peers, args.verbose)?;
    if args.always_on {
        handle_output(
            protocol.set_wanted(true, Instant::now()),
            &mut chpp,
            &mut peers,
            args.verbose,
        )?;
    }

    let loop_result = run_loop(
        &args,
        &listener,
        &mut chpp,
        &mut dump_drain,
        &mut protocol,
        &mut chpp_decoder,
        &mut peers,
    );

    // POS_REQ(tbf=0) is the application close. Keep the descriptors alive for
    // a short grace period after the write so the kernel completes the SPI
    // transaction before process teardown.
    let stop_result = handle_output(
        protocol.stop(Instant::now()),
        &mut chpp,
        &mut peers,
        args.verbose,
    );
    std::thread::sleep(Duration::from_millis(200));
    let dump_result = dump_drain.map(DumpDrain::finish).transpose();

    if let Err(primary) = loop_result {
        if let Err(cleanup) = stop_result {
            eprintln!("kepler-gnssd: navigation-stop cleanup failed: {cleanup}");
        }
        if let Err(cleanup) = dump_result {
            eprintln!("kepler-gnssd: dump cleanup failed: {cleanup}");
        }
        return Err(primary);
    }

    stop_result?;
    if let Some(summary) = dump_result? {
        if args.verbose || args.dump_log || args.dump_capture.is_some() {
            dump_summary(&summary);
        }
    }
    Ok(())
}

fn main() {
    let args = match parse_args() {
        Ok(args) => args,
        Err(e) => {
            eprintln!("kepler-gnssd: {e}\n\n{USAGE}");
            exit(2);
        }
    };
    install_signal_handlers();
    if let Err(e) = run(args) {
        eprintln!("kepler-gnssd: {e}");
        exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A writer that fails the first `fail` calls with `errno` and then
    /// accepts everything, recording what it was handed.
    struct FlakyWriter {
        fail: u32,
        errno: i32,
        taken: Vec<u8>,
        calls: u32,
    }

    impl Write for FlakyWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.calls += 1;
            if self.fail > 0 {
                self.fail -= 1;
                return Err(io::Error::from_raw_os_error(self.errno));
            }
            self.taken.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_lost_handshake_is_retried_not_fatal() {
        let mut w = FlakyWriter {
            fail: 2,
            errno: libc::ETIMEDOUT,
            taken: Vec::new(),
            calls: 0,
        };
        write_frame(&mut w, b"abcd").unwrap();
        assert_eq!(w.taken, b"abcd");
        assert_eq!(w.calls, 3);
    }

    #[test]
    fn a_receiver_that_never_answers_is_reported() {
        let mut w = FlakyWriter {
            fail: u32::MAX,
            errno: libc::ETIMEDOUT,
            taken: Vec::new(),
            calls: 0,
        };
        let e = write_frame(&mut w, b"abcd").unwrap_err();
        assert!(write_is_transient(&e));
        assert_eq!(w.calls, WRITE_TRIES);
        assert!(w.taken.is_empty());
    }

    #[test]
    fn a_terminal_error_is_not_retried() {
        let mut w = FlakyWriter {
            fail: u32::MAX,
            errno: libc::ENODEV,
            taken: Vec::new(),
            calls: 0,
        };
        let e = write_frame(&mut w, b"abcd").unwrap_err();
        assert!(!write_is_transient(&e));
        assert_eq!(w.calls, 1);
    }

    /// A short write has already reached the receiver: the retry must carry on
    /// from the offset rather than resend what it took.
    #[test]
    fn a_short_write_resumes_at_the_offset() {
        struct ShortThenTimeout {
            step: u32,
            taken: Vec<u8>,
        }
        impl Write for ShortThenTimeout {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.step += 1;
                match self.step {
                    1 => {
                        self.taken.extend_from_slice(&buf[..2]);
                        Ok(2)
                    }
                    2 => Err(io::Error::from_raw_os_error(libc::EBUSY)),
                    _ => {
                        self.taken.extend_from_slice(buf);
                        Ok(buf.len())
                    }
                }
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let mut w = ShortThenTimeout {
            step: 0,
            taken: Vec::new(),
        };
        write_frame(&mut w, b"abcdef").unwrap();
        assert_eq!(w.taken, b"abcdef");
    }

    #[test]
    fn deadlines_are_capped_so_signals_are_observed() {
        assert_eq!(timeout_ms(None), 1_000);
        assert!(timeout_ms(Some(Instant::now() + Duration::from_secs(10))) <= 1_000);
        assert_eq!(timeout_ms(Some(Instant::now())), 0);
    }

    #[test]
    fn client_write_half_close_keeps_the_nmea_subscriber() {
        let (mut client, server) = UnixStream::pair().unwrap();
        server.set_nonblocking(true).unwrap();
        let mut peer = Peer {
            io: File::from(OwnedFd::from(server)),
            output: VecDeque::new(),
            read_open: true,
            doomed: false,
            persistent: false,
            attached: true,
        };

        client.shutdown(std::net::Shutdown::Write).unwrap();
        let revents = poll_revents(peer.io.as_raw_fd(), 0).unwrap();
        assert_ne!(revents & libc::POLLIN, 0);
        service_peer(&mut peer, revents);
        assert!(!peer.doomed);
        assert!(!peer.read_open);

        peer.output.extend(b"$GPRMC,test\r\n");
        service_peer(&mut peer, libc::POLLOUT);
        let mut got = [0u8; 13];
        client.read_exact(&mut got).unwrap();
        assert_eq!(&got, b"$GPRMC,test\r\n");
    }

    #[test]
    fn a_persistent_peer_survives_hangup_and_errors() {
        // A pty master with no slave open reports POLLHUP, and the device must
        // not go away just because nothing has it open yet.
        let (client, server) = UnixStream::pair().unwrap();
        server.set_nonblocking(true).unwrap();
        let mut peer = Peer {
            io: File::from(OwnedFd::from(server)),
            output: VecDeque::new(),
            read_open: false,
            doomed: false,
            persistent: true,
            attached: true,
        };
        drop(client);
        service_peer(&mut peer, libc::POLLHUP);
        assert!(!peer.doomed);
        service_peer(&mut peer, libc::POLLERR);
        assert!(!peer.doomed);
    }
}
