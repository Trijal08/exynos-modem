// SPDX-License-Identifier: GPL-2.0-or-later
//
//! One SIT control port: the device fd, the listening socket, and the clients.
//!
//! The kernel port is what forces this daemon to exist. `wwan_port_op_start`
//! refcounts opens rather than rejecting them, so a second opener *succeeds* --
//! but there is one shared `rxq` per port, so two readers race `skb_dequeue()`
//! and steal frames from each other. Sharing the node directly is therefore not
//! "mostly fine", it is silently lossy, which is why `mm-sit-tool` has always
//! required stopping ModemManager first.
//!
//! Three kernel behaviours shape the loop below, all in `s5300_modem.c`:
//!
//!   * **Writes have no backpressure.** `EPOLLOUT` is always set for a SIT port
//!     and carries no ring information -- the driver never calls
//!     `wwan_port_txoff()`. A full 4 KB FMT txq returns `-EBUSY` straight to
//!     userspace even on a blocking fd, so the retry has to live here.
//!     `/dev/umts_oem1` shares that txq and its lock, so a large GEMS reply is a
//!     routine source of it.
//!   * **Messages larger than 2036 bytes arrive fragmented.** The SIT rx path
//!     drops the link header's fragment bits and delivers each fragment as its
//!     own skb, unlike the OEM channel which reassembles. Fragments are
//!     contiguous payload bytes, so we accumulate and split on the declared
//!     length. The capture corpus has frames up to 4121 bytes, so this is a
//!     live case, not a theoretical one.
//!   * **A CP crash removes the device nodes.** The fd stays valid but reads
//!     give `-EIO`, writes `-ENODEV`, and poll reports `POLLHUP`. The node comes
//!     back under the same name with a different minor once the CP reboots.

use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use samsung_sit::{frame_length, msg_type, SitError, HEADER_SIZE};

use crate::log::{Dir, Trace};
use crate::mux::{ClientId, Mux};

/// Read buffer for the device. One `read()` returns one queued skb, and the FMT
/// rx ring is 4 KB, so nothing can exceed this -- but a short read would leave
/// the tail of a frame queued with no boundary marker, desyncing the stream, so
/// the buffer is deliberately oversized rather than merely sufficient.
const DEV_READ_BUF: usize = 8192;

/// Largest message the SIT tx path accepts (`S5300_FMT_FRAME_PAYLOAD`); above
/// it the kernel returns `-EMSGSIZE` and does not fragment.
const MAX_TX: usize = 2036;

/// How long to keep retrying a `-EBUSY` write before giving up on the request.
/// The kernel re-asserts `SEND_FMT` on every rejected attempt, so retrying is
/// what un-wedges the ring; the sibling OEM chardev uses the same 20 ms poll
/// against a 2 s deadline in `s5300_fmt_chardev_frame_tx`.
const TX_RETRY_INTERVAL: Duration = Duration::from_millis(20);
const TX_DEADLINE: Duration = Duration::from_secs(1);

/// Drop a client whose socket has backed up past this. A client that stops
/// reading must not grow the proxy without bound, nor stall the device drain
/// for everyone else.
const MAX_CLIENT_BACKLOG: usize = 1 << 20;

/// Delay before reopening the device after it goes away. CP recovery is a full
/// firmware re-download -- tens of seconds -- so polling faster only burns wakeups.
const REOPEN_DELAY: Duration = Duration::from_secs(1);

pub struct Config {
    pub index: usize,
    pub dev: PathBuf,
    pub sock: PathBuf,
    pub trace: Option<PathBuf>,
    pub verbose: bool,
    pub auth: crate::auth::Mode,
}

struct Peer {
    id: ClientId,
    sock: UnixStream,
    inbuf: Vec<u8>,
    outbuf: VecDeque<u8>,
    /// Set when the peer must go once its buffers are dealt with.
    doomed: bool,
    indications: bool,
    #[cfg(feature = "polkit")]
    _authorization: Option<std::sync::Arc<crate::polkit::Grant>>,
}

/// Indications the CP sent while nothing was listening, replayed to the first
/// client that takes them.
///
/// The CP talks as soon as the driver releases it and does not repeat itself.
/// Its carrier-configuration handshake is the case that matters: it pushes
/// CARRIER_CONFIG_SIM_INFO once, naming the SIM it wants a configuration for,
/// and waits to be pointed at one. Miss it and the CP applies no carrier
/// policy, keeps no URSP rules, and from then on refuses every PDN but the one
/// it attached with -- which is a modem that registers, carries data, and
/// cannot place a VoLTE call.
///
/// That is a window this proxy cannot close by being quick: it binds its socket
/// before any client exists, so for the first seconds of a boot there is a
/// listener on the device and nobody behind it. Dropping those frames is what
/// it used to do.
///
/// Bounded, because a boot with no client ever must not grow without end, and
/// cleared when the device is reopened: indications from a CP that has since
/// restarted describe a state that no longer exists.
#[derive(Default)]
struct Early {
    frames: VecDeque<Vec<u8>>,
    bytes: usize,
    dropped: usize,
}

/// Enough for a boot's worth of unsolicited traffic, not enough to matter.
const EARLY_MAX_FRAMES: usize = 64;
const EARLY_MAX_BYTES: usize = 64 * 1024;

impl Early {
    fn push(&mut self, frame: &[u8]) {
        if self.frames.len() >= EARLY_MAX_FRAMES
            || self.bytes + frame.len() > EARLY_MAX_BYTES
        {
            self.dropped += 1;
            return;
        }
        self.bytes += frame.len();
        self.frames.push_back(frame.to_vec());
    }

    fn clear(&mut self) {
        self.frames.clear();
        self.bytes = 0;
        self.dropped = 0;
    }
}

/// Serve this port forever, reopening the device across CP restarts.
pub fn run(cfg: Config) {
    let dev_name = cfg
        .dev
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("sit")
        .to_string();

    let listener = match bind(&cfg.sock) {
        Ok(l) => l,
        Err(e) => {
            eprintln!("sit-proxy: {}: {}", cfg.sock.display(), e);
            return;
        }
    };
    // Authorization is an opt-in transport. Existing raw clients keep their
    // framing; with polkit enabled they must be root regardless of chmod.
    if cfg.auth == crate::auth::Mode::Polkit {
        if let Err(e) = std::fs::set_permissions(&cfg.sock, std::fs::Permissions::from_mode(0o600))
        {
            eprintln!("sit-proxy: cannot secure raw socket: {e}");
            return;
        }
    }
    let auth_path = cfg.sock.with_file_name(format!("{}.auth", cfg.index));
    // Remove a stale endpoint when authorization was explicitly disabled.
    let _ = std::fs::remove_file(&auth_path);
    #[cfg(feature = "polkit")]
    let auth_listener = if cfg.auth == crate::auth::Mode::Polkit {
        match bind(&auth_path).and_then(|l| {
            std::fs::set_permissions(&auth_path, std::fs::Permissions::from_mode(0o666))?;
            Ok(l)
        }) {
            Ok(l) => Some(l),
            Err(e) => {
                eprintln!("sit-proxy: cannot create authorization socket: {e}");
                return;
            }
        }
    } else {
        None
    };

    let mut trace = match cfg.trace.as_deref() {
        Some(p) => match Trace::create(p, &dev_name, cfg.index) {
            Ok(t) => Some(t),
            Err(e) => {
                eprintln!(
                    "sit-proxy: {}: {}, continuing without a trace",
                    p.display(),
                    e
                );
                None
            }
        },
        None => None,
    };

    eprintln!(
        "sit-proxy: port {} serving {} on {}{}",
        cfg.index,
        cfg.dev.display(),
        cfg.sock.display(),
        if cfg.verbose { " (verbose)" } else { "" }
    );

    let mut next_client: ClientId = 1;
    loop {
        match serve(
            &cfg,
            &listener,
            &mut trace,
            &mut next_client,
            #[cfg(feature = "polkit")]
            auth_listener.as_ref(),
        ) {
            Ok(()) => eprintln!("sit-proxy: {} closed, reopening", cfg.dev.display()),
            Err(e) => {
                if cfg.verbose || e.kind() != io::ErrorKind::NotFound {
                    eprintln!("sit-proxy: {}: {}, retrying", cfg.dev.display(), e);
                }
            }
        }
        std::thread::sleep(REOPEN_DELAY);
    }
}

/// Create the listening socket, replacing a stale one left by a crash.
fn bind(path: &Path) -> io::Result<UnixListener> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    // A path-based AF_UNIX socket is not removed on exit, and bind() fails on
    // an existing node. Removing it is safe here because a second proxy would
    // fail to open the device anyway.
    match std::fs::remove_file(path) {
        Ok(()) => (),
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Err(e) => return Err(e),
    }
    let l = UnixListener::bind(path)?;
    l.set_nonblocking(true)?;
    Ok(l)
}

/// Own the device until it goes away. Returns `Ok` on a clean close, `Err` on a
/// transport error; either way the caller reopens.
fn serve(
    cfg: &Config,
    listener: &UnixListener,
    trace: &mut Option<Trace>,
    next_client: &mut ClientId,
    #[cfg(feature = "polkit")] auth_listener: Option<&UnixListener>,
) -> io::Result<()> {
    let mut dev = OpenOptions::new().read(true).write(true).open(&cfg.dev)?;
    let mut mux = Mux::new();
    let mut peers: Vec<Peer> = Vec::new();
    let mut early = Early::default();
    let mut devbuf: Vec<u8> = Vec::with_capacity(DEV_READ_BUF);
    let mut readbuf = vec![0u8; DEV_READ_BUF];
    #[cfg(feature = "polkit")]
    let mut gate = auth_listener
        .map(|_| crate::polkit::Gate::new())
        .transpose()?;

    if cfg.verbose {
        eprintln!("sit-proxy: opened {}", cfg.dev.display());
    }

    loop {
        let mut fds: Vec<libc::pollfd> = Vec::with_capacity(peers.len() + 2);
        fds.push(pollfd(dev.as_raw_fd(), libc::POLLIN));
        fds.push(pollfd(listener.as_raw_fd(), libc::POLLIN));
        for p in &peers {
            let mut events = libc::POLLIN;
            if !p.outbuf.is_empty() {
                events |= libc::POLLOUT;
            }
            fds.push(pollfd(p.sock.as_raw_fd(), events));
        }
        // How many peers this poll set describes. accept_all() below appends to
        // `peers`, so the sweep must use this rather than peers.len() -- a new
        // client arriving in the same wakeup would otherwise index past `fds`.
        // Reaping happens after the sweep, so indices 0..polled stay valid.
        let polled = peers.len();
        #[cfg(feature = "polkit")]
        if let (Some(listener), Some(gate)) = (auth_listener, gate.as_ref()) {
            fds.push(pollfd(listener.as_raw_fd(), libc::POLLIN));
            fds.push(pollfd(gate.wake_fd(), libc::POLLIN));
        }

        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let e = io::Error::last_os_error();
            if e.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(e);
        }

        // The device first: draining it promptly matters because the kernel rxq
        // is unbounded and its allocations are GFP_ATOMIC.
        let dev_ev = fds[0].revents;
        if dev_ev & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
            mux.reset_inflight();
            return Ok(());
        }
        if dev_ev & libc::POLLIN != 0 {
            match dev.read(&mut readbuf) {
                Ok(0) => return Ok(()),
                Ok(n) => devbuf.extend_from_slice(&readbuf[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => (),
                Err(e) => return Err(e),
            }
            drain_device(cfg, &mut devbuf, &mut mux, &mut peers, &mut early, trace);
        }

        if fds[1].revents & libc::POLLIN != 0 {
            accept_all(cfg, listener, &mut mux, &mut peers, &mut early, next_client);
        }

        for i in 0..polled {
            let revents = fds[2 + i].revents;
            if revents & libc::POLLOUT != 0 {
                flush_peer(&mut peers[i]);
            }
            if revents & libc::POLLIN != 0 {
                match read_peer(cfg, i, &mut peers, &mut mux, &mut dev, trace) {
                    Ok(()) => (),
                    // The device died mid-forward; restart the whole session.
                    Err(e) if is_device_gone(&e) => {
                        mux.reset_inflight();
                        return Err(e);
                    }
                    Err(_) => peers[i].doomed = true,
                }
            }
            if revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                peers[i].doomed = true;
            }
        }

        #[cfg(feature = "polkit")]
        if let (Some(listener), Some(gate)) = (auth_listener, gate.as_mut()) {
            if fds[2 + polled].revents & libc::POLLIN != 0 {
                gate.accept(listener);
            }
            if fds[3 + polled].revents & libc::POLLIN != 0 {
                for authorized in gate.take_ready() {
                    add_peer(
                        cfg,
                        authorized.sock,
                        &mut mux,
                        &mut peers,
                        &mut early,
                        next_client,
                        authorized.indications,
                        authorized.grant,
                    );
                }
            }
        }

        // Reap after the sweep so the poll indices stay valid throughout it.
        let mut i = 0;
        while i < peers.len() {
            if peers[i].doomed {
                let p = peers.remove(i);
                if cfg.verbose {
                    eprintln!(
                        "sit-proxy: port {} client {} ({}) gone",
                        cfg.index,
                        p.id,
                        mux.label_of(p.id)
                    );
                }
                mux.remove_client(p.id);
            } else {
                i += 1;
            }
        }
    }
}

fn pollfd(fd: std::os::fd::RawFd, events: libc::c_short) -> libc::pollfd {
    libc::pollfd {
        fd,
        events,
        revents: 0,
    }
}

/// `-ENODEV` and `-EIO` are how the kernel reports a port whose CP has gone.
fn is_device_gone(e: &io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENODEV) | Some(libc::EIO))
}

fn accept_all(
    cfg: &Config,
    listener: &UnixListener,
    mux: &mut Mux,
    peers: &mut Vec<Peer>,
    early: &mut Early,
    next_client: &mut ClientId,
) {
    loop {
        match listener.accept() {
            Ok((sock, _)) => {
                if cfg.auth == crate::auth::Mode::Polkit
                    && !crate::auth::peer_credentials(&sock).is_ok_and(|c| c.uid == 0)
                {
                    eprintln!("sit-proxy: non-root raw client denied; use the .auth endpoint");
                    continue;
                }
                add_peer(
                    cfg,
                    sock,
                    mux,
                    peers,
                    early,
                    next_client,
                    true,
                    #[cfg(feature = "polkit")]
                    None,
                );
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                eprintln!("sit-proxy: accept: {e}");
                return;
            }
        }
    }
}

fn add_peer(
    cfg: &Config,
    sock: UnixStream,
    mux: &mut Mux,
    peers: &mut Vec<Peer>,
    early: &mut Early,
    next_client: &mut ClientId,
    indications: bool,
    #[cfg(feature = "polkit")] authorization: Option<std::sync::Arc<crate::polkit::Grant>>,
) {
    if let Err(e) = sock.set_nonblocking(true) {
        eprintln!("sit-proxy: client set_nonblocking: {e}");
        return;
    }
    let id = *next_client;
    *next_client += 1;
    let label = peer_label(&sock);
    eprintln!(
        "sit-proxy: port {} client {} connected ({})",
        cfg.index, id, label
    );
    mux.add_client(id, label);
    peers.push(Peer {
        id,
        sock,
        inbuf: Vec::new(),
        outbuf: VecDeque::new(),
        doomed: false,
        indications,
        #[cfg(feature = "polkit")]
        _authorization: authorization,
    });

    // Hand over whatever the CP said while nothing was listening. In frame
    // order, so a client that reasons about sequence still can.
    if indications && !early.frames.is_empty() {
        let n = early.frames.len();
        let peer = peers.last_mut().expect("just pushed");
        for frame in early.frames.iter() {
            queue_to_peer(peer, frame);
        }
        eprintln!(
            "sit-proxy: port {} client {}: replayed {} indication(s) the CP sent \
             before anything was listening{}",
            cfg.index,
            id,
            n,
            if early.dropped > 0 {
                format!(" ({} dropped, buffer full)", early.dropped)
            } else {
                String::new()
            }
        );
        early.clear();
    }
}

/// Name a client for the trace log from its credentials. No hello message and
/// no envelope -- the wire between proxy and client stays exactly the SIT frames
/// it would have exchanged with the device.
fn peer_label(sock: &UnixStream) -> String {
    let mut cred = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut cred as *mut libc::ucred as *mut libc::c_void,
            &mut len,
        )
    };
    if rc != 0 || cred.pid <= 0 {
        return "?".to_string();
    }
    std::fs::read_to_string(format!("/proc/{}/comm", cred.pid))
        .map(|s| s.trim().to_string())
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| format!("pid{}", cred.pid))
}

/// Split whatever the device gave us into whole frames and route each one.
fn drain_device(
    cfg: &Config,
    buf: &mut Vec<u8>,
    mux: &mut Mux,
    peers: &mut [Peer],
    early: &mut Early,
    trace: &mut Option<Trace>,
) {
    loop {
        let frame = match take_frame(buf) {
            Ok(Some(f)) => f,
            Ok(None) => return,
            Err(e) => {
                // A length we cannot trust means we no longer know where the
                // next frame starts; the only safe move is to drop what we have
                // and resync on the next read, which is what ModemManager's
                // reassembler does too.
                eprintln!("sit-proxy: port {}: {}, resyncing", cfg.index, e);
                buf.clear();
                return;
            }
        };

        match frame.first().copied() {
            Some(msg_type::INDICATION) => {
                if let Some(t) = trace {
                    let _ = t.record(Dir::Rx, "broadcast", &frame);
                }
                // No token, so nobody owns it: every client sees it and filters
                // by id. That is the property the IMS work needs -- ModemManager
                // can watch an AIMS indication with no coupling to the helper.
                let mut taken = false;
                for p in peers.iter_mut().filter(|p| p.indications) {
                    queue_to_peer(p, &frame);
                    taken = true;
                }
                // Nobody is listening yet. Keep it for whoever arrives: the CP
                // says some of these once and never again (see Early).
                if !taken {
                    early.push(&frame);
                }
            }
            Some(msg_type::RESPONSE) => match mux.on_response(&frame) {
                Some((client, out)) => {
                    if let Some(t) = trace {
                        let _ = t.record(Dir::Rx, mux.label_of(client), &out);
                    }
                    if let Some(p) = peers.iter_mut().find(|p| p.id == client) {
                        queue_to_peer(p, &out);
                    }
                }
                None => {
                    if let Some(t) = trace {
                        let _ = t.record(Dir::Rx, "unrouted", &frame);
                    }
                    if cfg.verbose {
                        eprintln!(
                            "sit-proxy: port {}: response token 0x{:04x} has no waiter, dropping",
                            cfg.index,
                            u16::from_le_bytes([frame[6], frame[7]])
                        );
                    }
                }
            },
            _ => {
                if let Some(t) = trace {
                    let _ = t.record(Dir::Rx, "unrouted", &frame);
                }
                if cfg.verbose {
                    eprintln!(
                        "sit-proxy: port {}: dropping unexpected frame from the CP",
                        cfg.index
                    );
                }
            }
        }
    }
}

/// Read from one client and forward its requests to the CP.
fn read_peer(
    cfg: &Config,
    i: usize,
    peers: &mut [Peer],
    mux: &mut Mux,
    dev: &mut File,
    trace: &mut Option<Trace>,
) -> io::Result<()> {
    let mut chunk = [0u8; 4096];
    loop {
        match peers[i].sock.read(&mut chunk) {
            Ok(0) => {
                peers[i].doomed = true;
                return Ok(());
            }
            Ok(n) => peers[i].inbuf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                peers[i].doomed = true;
                return Ok(());
            }
        }
        // One read at a time; the loop below forwards what completed, and poll
        // brings us back for the rest.
        break;
    }

    let id = peers[i].id;
    loop {
        let frame = match take_frame(&mut peers[i].inbuf) {
            Ok(Some(f)) => f,
            Ok(None) => return Ok(()),
            Err(e) => {
                eprintln!(
                    "sit-proxy: port {} client {}: {}, dropping it",
                    cfg.index, id, e
                );
                peers[i].doomed = true;
                return Ok(());
            }
        };

        if frame.len() > MAX_TX {
            // The SIT tx path does not fragment; the kernel would return
            // -EMSGSIZE. Say so rather than let it look like a lost frame.
            eprintln!(
                "sit-proxy: port {} client {}: request of {} bytes exceeds the {} byte SIT limit",
                cfg.index,
                id,
                frame.len(),
                MAX_TX
            );
            continue;
        }

        let out = match mux.on_request(id, &frame) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("sit-proxy: port {} client {}: {}", cfg.index, id, e);
                continue;
            }
        };
        let token = u16::from_le_bytes([out[6], out[7]]);

        if let Some(t) = trace {
            let _ = t.record(Dir::Tx, mux.label_of(id), &out);
        }

        match write_frame(dev, &out) {
            Ok(()) => (),
            Err(e) if is_device_gone(&e) => return Err(e),
            Err(e) => {
                // Busy for a whole second, or some other transient. Forget the
                // token so it is not held until the table wraps; the client's
                // own command timeout is what reports this upwards.
                mux.cancel(token);
                eprintln!(
                    "sit-proxy: port {} client {}: write failed: {}",
                    cfg.index, id, e
                );
            }
        }
    }
}

/// Write one frame to the device, riding out a full FMT tx ring.
fn write_frame(dev: &mut File, frame: &[u8]) -> io::Result<()> {
    let deadline = Instant::now() + TX_DEADLINE;
    loop {
        match dev.write(frame) {
            Ok(n) if n == frame.len() => return Ok(()),
            Ok(n) => {
                return Err(io::Error::other(format!(
                    "short write {}/{}",
                    n,
                    frame.len()
                )))
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(e.raw_os_error(), Some(libc::EBUSY) | Some(libc::EAGAIN))
                    && Instant::now() < deadline =>
            {
                std::thread::sleep(TX_RETRY_INTERVAL);
            }
            Err(e) => return Err(e),
        }
    }
}

fn queue_to_peer(p: &mut Peer, frame: &[u8]) {
    if p.outbuf.len() + frame.len() > MAX_CLIENT_BACKLOG {
        p.doomed = true;
        return;
    }
    p.outbuf.extend(frame.iter().copied());
    flush_peer(p);
}

/// Push as much of the outbox as the socket will take. Whatever is left waits
/// for `POLLOUT`, so one wedged client never blocks the device drain.
fn flush_peer(p: &mut Peer) {
    while !p.outbuf.is_empty() {
        let (front, _) = p.outbuf.as_slices();
        let chunk = if front.is_empty() {
            p.outbuf.make_contiguous();
            p.outbuf.as_slices().0
        } else {
            front
        };
        match p.sock.write(chunk) {
            Ok(0) => {
                p.doomed = true;
                return;
            }
            Ok(n) => {
                p.outbuf.drain(..n);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                p.doomed = true;
                return;
            }
        }
    }
}

/// Take one whole frame off the front of `buf`, if there is one.
///
/// This is the reassembly that a message larger than 2036 bytes needs, and it
/// is also what makes a short read harmless.
fn take_frame(buf: &mut Vec<u8>) -> Result<Option<Vec<u8>>, SitError> {
    if buf.len() < HEADER_SIZE {
        return Ok(None);
    }
    let len = frame_length(buf)? as usize;
    if buf.len() < len {
        return Ok(None);
    }
    Ok(Some(buf.drain(..len).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, id: u16, token: u16, len: usize) -> Vec<u8> {
        let mut f = vec![0u8; len.max(HEADER_SIZE)];
        f[0] = kind;
        f[2..4].copy_from_slice(&id.to_le_bytes());
        let total = f.len() as u16;
        f[4..6].copy_from_slice(&total.to_le_bytes());
        f[6..8].copy_from_slice(&token.to_le_bytes());
        f
    }

    #[test]
    fn a_partial_header_yields_nothing_yet() {
        let mut buf = vec![0x02, 0x00, 0x06, 0x09];
        assert_eq!(take_frame(&mut buf).unwrap(), None);
        assert_eq!(buf.len(), 4, "the partial frame is kept for the next read");
    }

    #[test]
    fn a_frame_split_across_reads_is_reassembled() {
        // The 4121-byte case from the corpus: a GET_CELL_INFO_LIST response
        // arrives as three link frames, because the SIT rx path does not
        // reassemble the way the OEM channel does.
        let whole = frame(msg_type::RESPONSE, 0x070c, 9, 4121);
        let mut buf = Vec::new();

        for part in whole.chunks(MAX_TX) {
            assert_eq!(
                take_frame(&mut buf).unwrap(),
                None,
                "must not emit a fragment as if it were a frame"
            );
            buf.extend_from_slice(part);
        }

        assert_eq!(take_frame(&mut buf).unwrap(), Some(whole));
        assert!(buf.is_empty());
    }

    #[test]
    fn several_frames_in_one_read_all_come_out() {
        let a = frame(msg_type::INDICATION, 0x0906, 0, 210);
        let b = frame(msg_type::RESPONSE, 0x0701, 3, 86);
        let c = frame(msg_type::INDICATION, 0x074a, 0, 299);
        let mut buf = Vec::new();
        buf.extend_from_slice(&a);
        buf.extend_from_slice(&b);
        buf.extend_from_slice(&c);

        assert_eq!(take_frame(&mut buf).unwrap(), Some(a));
        assert_eq!(take_frame(&mut buf).unwrap(), Some(b));
        assert_eq!(take_frame(&mut buf).unwrap(), Some(c));
        assert_eq!(take_frame(&mut buf).unwrap(), None);
    }

    #[test]
    fn a_frame_and_a_half_leaves_the_half() {
        let a = frame(msg_type::RESPONSE, 0x0801, 1, 16);
        let b = frame(msg_type::RESPONSE, 0x0801, 2, 16);
        let mut buf = Vec::new();
        buf.extend_from_slice(&a);
        buf.extend_from_slice(&b[..7]);

        assert_eq!(take_frame(&mut buf).unwrap(), Some(a));
        assert_eq!(take_frame(&mut buf).unwrap(), None);
        assert_eq!(buf.len(), 7);
    }

    fn peer_pair() -> (Peer, UnixStream) {
        let (a, b) = UnixStream::pair().unwrap();
        a.set_nonblocking(true).unwrap();
        b.set_nonblocking(true).unwrap();
        (
            Peer {
                id: 1,
                sock: a,
                inbuf: Vec::new(),
                outbuf: VecDeque::new(),
                doomed: false,
                indications: true,
                #[cfg(feature = "polkit")]
                _authorization: None,
            },
            b,
        )
    }

    #[test]
    fn frames_queued_to_a_client_arrive_intact() {
        let (mut p, mut other) = peer_pair();
        let ind = frame(msg_type::INDICATION, 0x074a, 0, 299);
        let resp = frame(msg_type::RESPONSE, 0x0701, 5, 86);

        queue_to_peer(&mut p, &ind);
        queue_to_peer(&mut p, &resp);
        assert!(
            p.outbuf.is_empty(),
            "a small write fits in the socket buffer"
        );
        assert!(!p.doomed);

        let mut got = vec![0u8; ind.len() + resp.len()];
        let mut n = 0;
        while n < got.len() {
            n += other.read(&mut got[n..]).unwrap();
        }
        assert_eq!(&got[..ind.len()], &ind[..]);
        assert_eq!(&got[ind.len()..], &resp[..]);
    }

    #[test]
    fn a_client_that_stops_reading_is_dropped_not_buffered_forever() {
        // The reader never reads, so the socket buffer fills and the rest backs
        // up in the outbox. Past the cap the client goes, rather than growing
        // the proxy or stalling the device drain for everyone else.
        let (mut p, _other) = peer_pair();
        let big = frame(msg_type::INDICATION, 0x0906, 0, 2000);
        // Generous bound: the kernel socket buffer absorbs an unknown amount
        // first, so count enough frames to overrun any plausible one plus the
        // cap, and stop as soon as the reap happens.
        for _ in 0..8192 {
            queue_to_peer(&mut p, &big);
            if p.doomed {
                break;
            }
        }
        assert!(p.doomed, "a wedged client must be reaped");
        assert!(p.outbuf.len() <= MAX_CLIENT_BACKLOG + big.len());
    }

    /// What the CP says before anyone is listening is kept, in order, and
    /// handed to the first client that takes indications. The carrier-config
    /// handshake depends on it: the CP names its SIM once and waits.
    #[test]
    fn indications_sent_before_any_client_are_replayed() {
        let mut early = Early::default();
        let first = frame(msg_type::INDICATION, 0x4602, 0, 8);
        let second = frame(msg_type::INDICATION, 0x0906, 0, 4);

        early.push(&first);
        early.push(&second);
        assert_eq!(early.frames.len(), 2);

        let (mut peer, mut client) = peer_pair();
        for f in early.frames.iter() {
            queue_to_peer(&mut peer, f);
        }
        early.clear();
        assert!(early.frames.is_empty());
        assert_eq!(early.bytes, 0);

        let mut got = vec![0u8; first.len() + second.len()];
        let mut n = 0;
        while n < got.len() {
            n += client.read(&mut got[n..]).unwrap();
        }
        assert_eq!(&got[..first.len()], &first[..], "first frame, in order");
        assert_eq!(&got[first.len()..], &second[..], "second frame, in order");
    }

    /// A boot where no client ever arrives must not grow without end.
    #[test]
    fn the_replay_buffer_is_bounded() {
        let mut early = Early::default();
        let ind = frame(msg_type::INDICATION, 0x0906, 0, 64);

        for _ in 0..EARLY_MAX_FRAMES * 2 {
            early.push(&ind);
        }
        assert_eq!(early.frames.len(), EARLY_MAX_FRAMES);
        assert_eq!(early.dropped, EARLY_MAX_FRAMES);
        assert!(early.bytes <= EARLY_MAX_BYTES);

        let mut big = Early::default();
        let huge = frame(msg_type::INDICATION, 0x0906, 0, EARLY_MAX_BYTES + 1);
        big.push(&huge);
        assert!(big.frames.is_empty(), "a frame over the byte cap is refused");
        assert_eq!(big.dropped, 1);
    }

    #[test]
    fn a_length_below_the_header_is_an_error_not_a_hang() {
        // Left unrejected this would be a zero-length drain and an infinite
        // loop in drain_device.
        let mut buf = vec![0x01, 0x00, 0x01, 0x08, 0x03, 0x00, 0x01, 0x00];
        assert!(take_frame(&mut buf).is_err());
    }
}
