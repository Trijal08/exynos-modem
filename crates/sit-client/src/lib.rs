// SPDX-License-Identifier: GPL-2.0-or-later
//
//! Blocking client for the Exynos SIT control port.
//!
//! Talks to [`sit-proxy`](../sit_proxy/index.html) over its AF_UNIX socket, or
//! straight to `/dev/wwan0sitN` when no proxy is running. What crosses the
//! proxy socket is exactly what crosses the device node -- whole SIT frames,
//! nothing wrapped around them, no handshake -- so the two transports differ
//! only in how they are opened and how a read timeout is armed.
//!
//! **Prefer the proxy.** The kernel lets several processes open the device but
//! they all dequeue from one shared rxq, so a second reader steals frames from
//! ModemManager and from itself. Opening the node directly while MM is up is
//! the documented way to get scattered "Serial command timed out" with a
//! healthy-looking link.
//!
//! The transport is deliberately blocking and single-threaded: these are
//! diagnostic tools issuing one command at a time, not a daemon.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use samsung_sit::{frame_length, msg_type, SitHeader, HEADER_SIZE};

/// Where sit-proxy puts its sockets, one per device node.
pub const DEFAULT_SOCKET_DIR: &str = "/run/sit-proxy";
/// Device nodes, indexed the same way as the proxy's sockets.
pub const DEFAULT_DEVS: [&str; 2] = ["/dev/wwan0sit0", "/dev/wwan0sit1"];
/// Frames larger than this are a desynchronised stream, not a message.
const FRAME_MAX: usize = 8192;

/// What went wrong. Transport faults and protocol faults are kept apart
/// because they call for different responses: a timeout usually means the CP is
/// busy or the port is contended, a desync means the stream is unusable.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// No matching response within the deadline.
    Timeout,
    /// The peer closed the socket or the device returned EOF.
    Closed,
    /// A frame whose declared length is impossible; the stream is out of step.
    Desync(u16),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Io(e) => write!(f, "{e}"),
            Error::Timeout => write!(f, "timed out waiting for a response"),
            Error::Closed => write!(f, "the SIT port closed"),
            Error::Desync(n) => write!(f, "implausible frame length {n}; stream desynchronised"),
        }
    }
}

impl std::error::Error for Error {}

impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Error::Io(e)
    }
}

enum Transport {
    Proxy(UnixStream),
    Device(File),
}

impl Transport {
    fn as_raw_fd(&self) -> RawFd {
        match self {
            Transport::Proxy(s) => s.as_raw_fd(),
            Transport::Device(f) => f.as_raw_fd(),
        }
    }
}

impl Read for Transport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Transport::Proxy(s) => s.read(buf),
            Transport::Device(f) => f.read(buf),
        }
    }
}

impl Write for Transport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Transport::Proxy(s) => s.write(buf),
            Transport::Device(f) => f.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            Transport::Proxy(s) => s.flush(),
            Transport::Device(f) => f.flush(),
        }
    }
}

/// A connection to one SIT control port.
pub struct SitClient {
    io: Transport,
    /// Reassembly buffer. The proxy socket is SOCK_STREAM, so a read can carry
    /// a partial frame or several; the device node happens to deliver one frame
    /// per read, but going through the same path costs nothing and keeps one
    /// code path.
    rx: Vec<u8>,
    /// Indications that arrived while waiting for a response. Kept rather than
    /// dropped: they are the interesting half of this protocol, and a caller
    /// polling for one should not lose it because a command overlapped.
    pending: Vec<Vec<u8>>,
    token: u16,
    via_proxy: bool,
}

impl SitClient {
    /// Connect to port `index`, preferring the proxy and falling back to the
    /// device node.
    pub fn connect(index: usize) -> Result<Self, Error> {
        let sock = Path::new(DEFAULT_SOCKET_DIR).join(index.to_string());
        match Self::connect_proxy(&sock) {
            Ok(c) => Ok(c),
            Err(_) => {
                let dev = DEFAULT_DEVS
                    .get(index)
                    .copied()
                    .unwrap_or(DEFAULT_DEVS[0])
                    .to_string();
                Self::open_device(Path::new(&dev))
            }
        }
    }

    /// Connect to a specific proxy socket.
    pub fn connect_proxy(path: &Path) -> Result<Self, Error> {
        Ok(Self::new(
            Transport::Proxy(UnixStream::connect(path)?),
            true,
        ))
    }

    /// Ask the optional polkit gate for access, then use ordinary SIT framing.
    /// `path` is the raw socket path; the handshake runs on `path.auth`.
    /// Authorization has a separate timeout and NEVER falls back to a raw
    /// socket/device on denial or when the gate is absent. Set interaction
    /// only for an explicit user action; discovery should normally pass false.
    pub fn connect_proxy_authorized(
        path: &Path,
        interactive: bool,
        timeout: Duration,
    ) -> Result<Self, Error> {
        Self::authorize_proxy(path, interactive, timeout, 1)
    }

    /// Keep approval scoped to this process while at least one authorized
    /// connection remains open. Other processes, including the same user's,
    /// need their own approval. Requires authorization protocol version 2.
    /// These LPA connections request responses only, so an idle helper does
    /// not accumulate unsolicited indications intended for ModemManager.
    pub fn connect_proxy_session(
        path: &Path,
        interactive: bool,
        timeout: Duration,
    ) -> Result<Self, Error> {
        Self::authorize_proxy(path, interactive, timeout, 2)
    }

    fn authorize_proxy(
        path: &Path,
        interactive: bool,
        timeout: Duration,
        version: u8,
    ) -> Result<Self, Error> {
        let mut name = path.as_os_str().to_os_string();
        name.push(".auth");
        let mut sock = UnixStream::connect(Path::new(&name))?;
        sock.set_read_timeout(Some(timeout))?;
        sock.set_write_timeout(Some(timeout))?;
        sock.write_all(&[
            b'S',
            b'I',
            b'T',
            b'A',
            version,
            u8::from(interactive),
            u8::from(version == 2),
            0,
        ])?;
        let mut reply = [0u8; 8];
        sock.read_exact(&mut reply)?;
        if reply[..4] != *b"SITA" || reply[4] != version || reply[6..] != [0, 0] {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid sit-proxy authorization reply",
            )
            .into());
        }
        let message = match reply[5] {
            0 => None,
            1 => Some("modem access was denied"),
            2 => Some("modem access requires authentication; request interactive authorization"),
            3 => Some("modem authorization failed or was cancelled"),
            _ => Some("unknown modem authorization result"),
        };
        if let Some(message) = message {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, message).into());
        }
        sock.set_read_timeout(None)?;
        sock.set_write_timeout(None)?;
        Ok(Self::new(Transport::Proxy(sock), true))
    }

    /// Open a device node directly. See the module docs: this steals frames
    /// from any other reader, ModemManager included.
    pub fn open_device(path: &Path) -> Result<Self, Error> {
        let f = OpenOptions::new().read(true).write(true).open(path)?;
        Ok(Self::new(Transport::Device(f), false))
    }

    fn new(io: Transport, via_proxy: bool) -> Self {
        Self {
            io,
            rx: Vec::with_capacity(FRAME_MAX),
            pending: Vec::new(),
            token: 0,
            via_proxy,
        }
    }

    /// Whether this went through the proxy rather than the raw device.
    pub fn via_proxy(&self) -> bool {
        self.via_proxy
    }

    /// Next request token. Starts at 1: the CP echoes it back, and zero is what
    /// an indication carries, so it makes a poor first request id.
    pub fn next_token(&mut self) -> u16 {
        self.token = self.token.wrapping_add(1).max(1);
        self.token
    }

    /// Indications banked while waiting for responses, oldest first.
    pub fn take_indications(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.pending)
    }

    /// Send a request without waiting for anything.
    ///
    /// For fire-and-forget writes, and for requests whose effect is observed as
    /// an indication rather than in the response.
    pub fn send(&mut self, request: &[u8]) -> Result<(), Error> {
        self.io.write_all(request)?;
        self.io.flush()?;
        Ok(())
    }

    /// Send `request` and wait for the response with the same id and token.
    ///
    /// Frames that are not that response are not discarded: indications are
    /// banked for [`take_indications`](Self::take_indications), and a response
    /// for a different token is dropped with the rest, since it belongs to a
    /// command that has already timed out.
    pub fn command(&mut self, request: &[u8], timeout: Duration) -> Result<Vec<u8>, Error> {
        let want = SitHeader::parse(request)
            .map(|h| (h.id, h.token))
            .map_err(|_| Error::Desync(0))?;
        self.io.write_all(request)?;
        self.io.flush()?;

        let deadline = Instant::now() + timeout;
        loop {
            let frame = self.read_frame_until(deadline)?;
            match SitHeader::parse(&frame) {
                Ok(h) if h.msg_type == msg_type::INDICATION => self.pending.push(frame),
                Ok(h) if (h.id, h.token) == want => return Ok(frame),
                // A stale response, or one for another client the proxy also
                // fanned out to. Not ours; keep waiting.
                _ => continue,
            }
        }
    }

    /// Read the next frame of any kind, waiting up to `timeout`.
    pub fn read_frame(&mut self, timeout: Duration) -> Result<Vec<u8>, Error> {
        if !self.pending.is_empty() {
            return Ok(self.pending.remove(0));
        }
        self.read_frame_until(Instant::now() + timeout)
    }

    fn read_frame_until(&mut self, deadline: Instant) -> Result<Vec<u8>, Error> {
        loop {
            if let Some(f) = self.take_buffered()? {
                return Ok(f);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() || !self.wait_readable(left)? {
                return Err(Error::Timeout);
            }
            let mut buf = [0u8; 4096];
            match self.io.read(&mut buf) {
                Ok(0) => return Err(Error::Closed),
                Ok(n) => self.rx.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(Error::Io(e)),
            }
        }
    }

    /// Split one whole frame off the reassembly buffer, if there is one.
    fn take_buffered(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if self.rx.len() < HEADER_SIZE {
            return Ok(None);
        }
        let len = frame_length(&self.rx).map_err(|_| Error::Desync(0))? as usize;
        if len < HEADER_SIZE || len > FRAME_MAX {
            return Err(Error::Desync(len as u16));
        }
        if self.rx.len() < len {
            return Ok(None);
        }
        Ok(Some(self.rx.drain(..len).collect()))
    }

    /// poll(2) rather than SO_RCVTIMEO, because the device node is a File and
    /// has no set_read_timeout.
    fn wait_readable(&self, timeout: Duration) -> Result<bool, Error> {
        let mut fd = libc::pollfd {
            fd: self.io.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
        let rc = unsafe { libc::poll(&mut fd, 1, ms) };
        match rc {
            -1 => {
                let e = io::Error::last_os_error();
                if e.kind() == io::ErrorKind::Interrupted {
                    Ok(true) // let the caller re-poll against the deadline
                } else {
                    Err(Error::Io(e))
                }
            }
            0 => Ok(false),
            _ => Ok(true),
        }
    }
}

/// Resolve a user-supplied `--device`/`--socket` into a connection.
///
/// An explicit path is honoured as given -- a socket if it is one, otherwise a
/// device node -- so a caller can always force either transport.
pub fn open(explicit: Option<&PathBuf>, index: usize) -> Result<SitClient, Error> {
    match explicit {
        None => SitClient::connect(index),
        Some(p) => {
            let is_socket = std::fs::metadata(p)
                .map(|m| {
                    use std::os::unix::fs::FileTypeExt;
                    m.file_type().is_socket()
                })
                .unwrap_or(false);
            if is_socket {
                SitClient::connect_proxy(p)
            } else {
                SitClient::open_device(p)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream as Pair;

    #[test]
    fn authorization_consumes_only_handshake_and_never_falls_back() {
        use std::os::unix::net::UnixListener;
        let raw_path = std::env::temp_dir().join(format!("sit-auth-client-{}", std::process::id()));
        let auth_path =
            raw_path.with_file_name(format!("sit-auth-client-{}.auth", std::process::id()));
        // A working raw endpoint is deliberately present throughout denials.
        let raw = UnixListener::bind(&raw_path).unwrap();
        raw.set_nonblocking(true).unwrap();
        let listener = UnixListener::bind(&auth_path).unwrap();
        let server = std::thread::spawn(move || {
            for status in [0, 1, 2, 3, 255] {
                let (mut sock, _) = listener.accept().unwrap();
                sock.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut hello = [0; 8];
                sock.read_exact(&mut hello).unwrap();
                assert_eq!(hello, *b"SITA\x01\x00\x00\x00");
                let mut reply = b"SITA\x01\x00\x00\x00".to_vec();
                reply[5] = status;
                if status == 0 {
                    // One write contains the handshake and the first SIT frame.
                    reply.extend(frame(0x024d, msg_type::INDICATION, 0, 4));
                }
                sock.write_all(&reply).unwrap();
            }
        });
        let mut client =
            SitClient::connect_proxy_authorized(&raw_path, false, Duration::from_secs(2)).unwrap();
        assert_eq!(
            client.read_frame(Duration::from_secs(1)).unwrap(),
            frame(0x024d, msg_type::INDICATION, 0, 4)
        );
        for _ in 0..4 {
            assert!(
                matches!(SitClient::connect_proxy_authorized(&raw_path, false,
                Duration::from_secs(2)), Err(Error::Io(e)) if e.kind() == io::ErrorKind::PermissionDenied)
            );
        }
        server.join().unwrap();
        std::fs::remove_file(&auth_path).unwrap();
        assert!(
            SitClient::connect_proxy_authorized(&raw_path, true, Duration::from_secs(1)).is_err()
        );
        assert!(matches!(raw.accept(), Err(e) if e.kind() == io::ErrorKind::WouldBlock));
        std::fs::remove_file(raw_path).unwrap();
    }

    fn frame(id: u16, ty: u8, token: u16, extra: usize) -> Vec<u8> {
        let len = (HEADER_SIZE + extra) as u16;
        let mut f = vec![0u8; len as usize];
        f[0] = ty;
        f[2..4].copy_from_slice(&id.to_le_bytes());
        f[4..6].copy_from_slice(&len.to_le_bytes());
        f[6..8].copy_from_slice(&token.to_le_bytes());
        f
    }

    fn client_pair() -> (SitClient, Pair) {
        let (a, b) = Pair::pair().unwrap();
        (SitClient::new(Transport::Proxy(a), true), b)
    }

    /// A stream transport can split and coalesce; reassembly has to cope with
    /// both, which is the whole reason this layer exists.
    #[test]
    fn frames_reassemble_across_arbitrary_read_boundaries() {
        let (mut c, mut peer) = client_pair();
        let mut wire = frame(0x0701, msg_type::RESPONSE, 1, 4);
        wire.extend_from_slice(&frame(0x0702, msg_type::RESPONSE, 2, 8));
        // Dribble it out in three pieces, splitting mid-header and mid-body.
        peer.write_all(&wire[..3]).unwrap();
        peer.write_all(&wire[3..14]).unwrap();
        peer.write_all(&wire[14..]).unwrap();

        let f1 = c.read_frame(Duration::from_secs(1)).unwrap();
        let f2 = c.read_frame(Duration::from_secs(1)).unwrap();
        assert_eq!(f1.len(), HEADER_SIZE + 4);
        assert_eq!(f2.len(), HEADER_SIZE + 8);
        assert_eq!(SitHeader::parse(&f2).unwrap().id, 0x0702);
    }

    /// Indications arriving mid-command must not be lost, and must not be
    /// mistaken for the response.
    #[test]
    fn an_indication_during_a_command_is_banked_not_dropped() {
        let (mut c, mut peer) = client_pair();
        let req = frame(0x0730, msg_type::REQUEST, 7, 4);
        peer.write_all(&frame(0x0906, msg_type::INDICATION, 0, 16))
            .unwrap();
        peer.write_all(&frame(0x0730, msg_type::RESPONSE, 7, 87))
            .unwrap();

        let rsp = c.command(&req, Duration::from_secs(1)).unwrap();
        assert_eq!(SitHeader::parse(&rsp).unwrap().id, 0x0730);
        let inds = c.take_indications();
        assert_eq!(inds.len(), 1);
        assert_eq!(SitHeader::parse(&inds[0]).unwrap().id, 0x0906);
    }

    /// A response for someone else's token is not ours to return.
    #[test]
    fn a_foreign_response_does_not_satisfy_a_command() {
        let (mut c, mut peer) = client_pair();
        let req = frame(0x0730, msg_type::REQUEST, 7, 4);
        peer.write_all(&frame(0x0730, msg_type::RESPONSE, 99, 12))
            .unwrap();
        assert!(matches!(
            c.command(&req, Duration::from_millis(120)),
            Err(Error::Timeout)
        ));
    }

    #[test]
    fn a_closed_port_and_a_silent_one_are_told_apart() {
        let (mut c, peer) = client_pair();
        drop(peer);
        assert!(matches!(
            c.read_frame(Duration::from_millis(120)),
            Err(Error::Closed)
        ));

        let (mut c, _peer) = client_pair();
        assert!(matches!(
            c.read_frame(Duration::from_millis(120)),
            Err(Error::Timeout)
        ));
    }

    #[test]
    fn an_impossible_length_is_a_desync_not_a_hang() {
        let (mut c, mut peer) = client_pair();
        let mut bad = frame(0x0701, msg_type::RESPONSE, 1, 0);
        bad[4..6].copy_from_slice(&2u16.to_le_bytes()); // shorter than a header
        peer.write_all(&bad).unwrap();
        assert!(matches!(
            c.read_frame(Duration::from_millis(200)),
            Err(Error::Desync(_))
        ));
    }

    #[test]
    fn tokens_never_reuse_zero() {
        let (mut c, _peer) = client_pair();
        c.token = u16::MAX;
        assert_eq!(c.next_token(), 1);
    }
}
