// SPDX-License-Identifier: GPL-2.0-or-later
//
//! Long-running userspace owner of the Samsung KEPLER GNSS receiver.
//!
//! The receiver is already codeloaded before this process starts. This daemon
//! owns both runtime transports, establishes the CHPP/BETP session, drains and
//! decodes the SHMIPC diagnostics, and serves NMEA to every client connected to
//! /run/gnss-share.sock. Navigation starts on the first client and stops on the
//! last without tearing down the receiver's warm state.

mod mems;
mod protocol;

use gnss_betp::{dump_message_name, ChppDecoder, DumpDecoder};
use protocol::{parse_prologue, Event, Output, Protocol};
use std::collections::{BTreeMap, VecDeque};
use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::exit;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const DEFAULT_CHPP: &str = "/dev/gnss0";
const DEFAULT_DUMP: &str = "/dev/gnss_dump0";
const DEFAULT_SOCKET: &str = "/run/gnss-share.sock";
const DEFAULT_PROLOGUE: &str = "/etc/kepler-gnssd/session-prologue.bin";
const DEFAULT_GROUP: &str = "geoclue";
const MAX_CLIENT_BACKLOG: usize = 16 * 1024;
const SETUP_TIMEOUT: Duration = Duration::from_secs(30);

const USAGE: &str = "\
kepler-gnssd -- serve Samsung KEPLER GNSS positions as NMEA

Usage: kepler-gnssd [OPTIONS]

The receiver must have been started by gnss-codeload once this boot.

Options:
      --device PATH          CHPP device (default: /dev/gnss0)
      --dump-device PATH     SHMIPC diagnostic device (default: /dev/gnss_dump0)
      --prologue PATH        Board session profile (default:
                             /etc/kepler-gnssd/session-prologue.bin)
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
      --always-on            Stream without a socket client (device tests)
  -v, --verbose              Log setup, clients, fixes and dump statistics
  -h, --help                 Show this help
";

#[derive(Debug)]
struct Args {
    chpp: PathBuf,
    dump: PathBuf,
    prologue: PathBuf,
    socket: PathBuf,
    socket_group: Option<String>,
    socket_mode: u32,
    interval_ms: u32,
    mems: bool,
    mems_hz: u32,
    dump_capture: Option<PathBuf>,
    dump_log: bool,
    always_on: bool,
    verbose: bool,
}

fn parse_args() -> Result<Args, String> {
    use lexopt::prelude::*;

    let mut args = Args {
        chpp: DEFAULT_CHPP.into(),
        dump: DEFAULT_DUMP.into(),
        prologue: DEFAULT_PROLOGUE.into(),
        socket: DEFAULT_SOCKET.into(),
        socket_group: Some(DEFAULT_GROUP.into()),
        socket_mode: 0o660,
        interval_ms: 1_000,
        mems: false,
        mems_hz: 100,
        dump_capture: None,
        dump_log: false,
        always_on: false,
        verbose: false,
    };
    let mut parser = lexopt::Parser::from_env();
    while let Some(arg) = parser.next().map_err(|e| e.to_string())? {
        match arg {
            Long("device") => args.chpp = parser.value().map_err(|e| e.to_string())?.into(),
            Long("dump-device") => args.dump = parser.value().map_err(|e| e.to_string())?.into(),
            Long("prologue") => args.prologue = parser.value().map_err(|e| e.to_string())?.into(),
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
            Long("always-on") => args.always_on = true,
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

extern "C" fn signal_stop(_: libc::c_int) {
    STOP.store(true, Ordering::Release);
}

fn install_signal_handlers() {
    unsafe {
        let handler = signal_stop as *const () as libc::sighandler_t;
        libc::signal(libc::SIGINT, handler);
        libc::signal(libc::SIGTERM, handler);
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

struct Peer {
    stream: UnixStream,
    output: VecDeque<u8>,
    read_open: bool,
    doomed: bool,
}

fn accept_all(listener: &UnixListener, peers: &mut Vec<Peer>, verbose: bool) -> io::Result<()> {
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(true)?;
                peers.push(Peer {
                    stream,
                    output: VecDeque::new(),
                    read_open: true,
                    doomed: false,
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
        peer.doomed = true;
        return;
    }
    if peer.read_open && revents & libc::POLLIN != 0 {
        let mut discard = [0u8; 128];
        loop {
            match peer.stream.read(&mut discard) {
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
        match peer.stream.write(bytes) {
            Ok(0) => peer.doomed = true,
            Ok(n) => {
                peer.output.drain(..n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => peer.doomed = true,
        }
    }
    if revents & libc::POLLHUP != 0 {
        peer.doomed = true;
    }
}

fn write_chpp(dev: &mut File, writes: Vec<Vec<u8>>) -> io::Result<()> {
    for bytes in writes {
        dev.write_all(&bytes)?;
    }
    Ok(())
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
                        peer.doomed = true;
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
    fn start(args: &Args) -> io::Result<Self> {
        let mut dump = OpenOptions::new().read(true).write(true).open(&args.dump)?;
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
    dump_drain: &mut DumpDrain,
    protocol: &mut Protocol,
    chpp_decoder: &mut ChppDecoder,
    peers: &mut Vec<Peer>,
) -> io::Result<()> {
    let mut was_ready = protocol.is_ready();
    let mut setup_generation = protocol.setup_generation();
    let mut setup_deadline = (!was_ready).then(|| Instant::now() + SETUP_TIMEOUT);
    // The sensor feed is opened once navigation is actually running: the
    // receiver has no use for samples before then, and holding the IIO buffers
    // open while idle would spin the sensor hub for nothing.
    let mut sensors: Option<mems::Mems> = None;
    let mut mems_failed = false;
    let mut mems_sent: u64 = 0;
    while !STOP.load(Ordering::Acquire) {
        dump_drain.check()?;
        let now = Instant::now();
        handle_output(protocol.tick(now), chpp, peers, args.verbose)?;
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
                    handle_output(out, chpp, peers, args.verbose)?;
                    mems_sent += 1;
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
        for peer in peers.iter() {
            let mut events = 0;
            if peer.read_open {
                events |= libc::POLLIN;
            }
            if !peer.output.is_empty() {
                events |= libc::POLLOUT;
            }
            fds.push(pollfd(peer.stream.as_raw_fd(), events));
        }
        let polled_peers = peers.len();
        let deadline = [protocol.next_deadline(), setup_deadline]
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
        let wanted_before = args.always_on || !peers.is_empty();
        if fds[1].revents & libc::POLLIN != 0 {
            accept_all(listener, peers, args.verbose)?;
        }
        for i in 0..polled_peers {
            service_peer(&mut peers[i], fds[2 + i].revents);
        }
        let old_len = peers.len();
        peers.retain(|peer| !peer.doomed);
        if args.verbose && peers.len() != old_len {
            eprintln!(
                "kepler-gnssd: NMEA client disconnected ({} total)",
                peers.len()
            );
        }
        let wanted_after = args.always_on || !peers.is_empty();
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

fn run(args: Args) -> io::Result<()> {
    let raw = std::fs::read(&args.prologue)?;
    let prologue = parse_prologue(&raw).map_err(|e| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            format!("{}: {e}", args.prologue.display()),
        )
    })?;
    let (listener, _socket_guard) = bind_socket(&args)?;
    let mut chpp = OpenOptions::new().read(true).write(true).open(&args.chpp)?;
    let mut dump_drain = DumpDrain::start(&args)?;

    eprintln!(
        "kepler-gnssd: serving {} from {} and {}, profile {}",
        args.socket.display(),
        args.chpp.display(),
        args.dump.display(),
        args.prologue.display()
    );
    let mut protocol = Protocol::new(prologue, args.interval_ms);
    let mut chpp_decoder = ChppDecoder::new();
    let mut peers: Vec<Peer> = Vec::new();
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
    let dump_result = dump_drain.finish();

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
    let summary = dump_result?;
    if args.verbose || args.dump_log || args.dump_capture.is_some() {
        dump_summary(&summary);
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
            stream: server,
            output: VecDeque::new(),
            read_open: true,
            doomed: false,
        };

        client.shutdown(std::net::Shutdown::Write).unwrap();
        let revents = poll_revents(peer.stream.as_raw_fd(), 0).unwrap();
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
}
