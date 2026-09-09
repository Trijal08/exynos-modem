// SPDX-License-Identifier: GPL-2.0-or-later
//! Optional authorization on N.auth; pending sockets never enter the SIT mux.
//! Each worker owns a D-Bus connection, so cancellation cannot affect another
//! client. A bounded number of workers wait independently of the modem loop.
use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use zbus::zvariant::{Fd, Value};

const ACTION: &str = "org.exynosmodem.sit-proxy.access";
const SERVICE: &str = "org.freedesktop.PolicyKit1";
const OBJECT: &str = "/org/freedesktop/PolicyKit1/Authority";
const INTERFACE: &str = "org.freedesktop.PolicyKit1.Authority";
const CANCEL_ID: &str = "sit-proxy-connect";
const AUTH_TIMEOUT: Duration = Duration::from_secs(120);
static ACTIVE: AtomicUsize = AtomicUsize::new(0);
const MAX_PENDING: usize = 4;
static EPOCH: AtomicU64 = AtomicU64::new(0);
type Grants = HashMap<(u32, i32), Weak<Grant>>;
static GRANTS: OnceLock<Mutex<Grants>> = OnceLock::new();

/// Version-2 clients may reuse an approval across ports while a connection
/// holds this lease. PID reuse is excluded by checking the retained pidfd is
/// still alive; a UID alone is never enough to find a grant.
pub struct Grant {
    pidfd: OwnedFd,
    epoch: u64,
}
impl Grant {
    fn valid(&self) -> bool {
        let mut p = libc::pollfd {
            fd: self.pidfd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        self.epoch == EPOCH.load(Ordering::Acquire) && unsafe { libc::poll(&mut p, 1, 0) } == 0
    }
}

pub struct Authorized {
    pub sock: UnixStream,
    pub grant: Option<Arc<Grant>>,
    pub indications: bool,
}

struct Permit;
impl Permit {
    fn acquire() -> Option<Self> {
        ACTIVE
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < MAX_PENDING).then_some(n + 1)
            })
            .ok()
            .map(|_| Self)
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        ACTIVE.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct Gate {
    ready: mpsc::Receiver<Authorized>,
    sender: mpsc::SyncSender<Authorized>,
    wake_read: UnixStream,
    wake_write: Arc<UnixStream>,
    stopped: Arc<AtomicBool>,
}

impl Gate {
    pub fn new() -> io::Result<Self> {
        let (wake_read, wake_write) = UnixStream::pair()?;
        wake_read.set_nonblocking(true)?;
        wake_write.set_nonblocking(true)?;
        let (sender, ready) = mpsc::sync_channel(MAX_PENDING);
        Ok(Self {
            ready,
            sender,
            wake_read,
            wake_write: Arc::new(wake_write),
            stopped: Arc::new(AtomicBool::new(false)),
        })
    }

    pub fn wake_fd(&self) -> i32 {
        self.wake_read.as_raw_fd()
    }

    pub fn take_ready(&mut self) -> Vec<Authorized> {
        let mut buf = [0u8; 64];
        while self.wake_read.read(&mut buf).is_ok_and(|n| n > 0) {}
        self.ready.try_iter().collect()
    }

    pub fn accept(&self, listener: &UnixListener) {
        // Bound work per wakeup as well as total workers; raw/root clients and
        // the CP must keep making progress under an unprivileged connect flood.
        for _ in 0..MAX_PENDING {
            let (mut sock, _) = match listener.accept() {
                Ok(pair) => pair,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => {
                    eprintln!("sit-proxy: authorization accept: {e}");
                    break;
                }
            };
            let Some(permit) = Permit::acquire() else {
                continue;
            };
            let sender = self.sender.clone();
            let wake = self.wake_write.clone();
            let stopped = self.stopped.clone();
            if let Err(e) = std::thread::Builder::new()
                .name("sit-authorize".into())
                .spawn(move || {
                    let _permit = permit;
                    let mut version = 1;
                    let result = handshake(&mut sock, &stopped, &mut version);
                    match result {
                        Ok((0, grant, indications)) if !stopped.load(Ordering::Acquire) => {
                            if sock.set_nonblocking(true).is_ok()
                                && sender
                                    .try_send(Authorized {
                                        sock,
                                        grant,
                                        indications,
                                    })
                                    .is_ok()
                            {
                                let _ = (&*wake).write(&[1]);
                            }
                        }
                        Ok((status, _, _)) => {
                            eprintln!("sit-proxy: authorization denied (status {status})")
                        }
                        Err(e) => {
                            eprintln!("sit-proxy: authorization failed: {e}");
                            let _ = reply(&mut sock, version, 3);
                        }
                    }
                })
            {
                eprintln!("sit-proxy: cannot start authorization worker: {e}");
            }
        }
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        EPOCH.fetch_add(1, Ordering::AcqRel);
    }
}

fn reply(sock: &mut UnixStream, version: u8, status: u8) -> io::Result<()> {
    sock.write_all(&[b'S', b'I', b'T', b'A', version, status, 0, 0])
}

fn handshake(
    sock: &mut UnixStream,
    stopped: &AtomicBool,
    version: &mut u8,
) -> io::Result<(u8, Option<Arc<Grant>>, bool)> {
    sock.set_read_timeout(Some(Duration::from_secs(3)))?;
    sock.set_write_timeout(Some(Duration::from_secs(1)))?;
    let cred = crate::auth::peer_credentials(sock)?;
    let mut hello = [0u8; 8];
    sock.read_exact(&mut hello)?;
    if matches!(hello[4], 1 | 2) {
        *version = hello[4];
    }
    if hello[..4] != *b"SITA"
        || !matches!(hello[4], 1 | 2)
        || hello[5] > 1
        || hello[7] != 0
        || hello[6] > u8::from(hello[4] == 2)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "invalid authorization handshake",
        ));
    }
    // Root never needs a working system bus, even with the feature enabled.
    let epoch = EPOCH.load(Ordering::Acquire);
    let mut grant = None;
    let status = if cred.uid == 0 {
        0
    } else {
        let pidfd = peer_pidfd(sock)?;
        let key = (cred.uid, cred.pid);
        if hello[4] == 2 {
            let mut grants = GRANTS.get_or_init(Default::default).lock().unwrap();
            grants.retain(|_, weak| weak.upgrade().is_some_and(|g| g.valid()));
            grant = grants.get(&key).and_then(Weak::upgrade);
        }
        if grant.is_some() {
            0
        } else {
            let status = async_io::block_on(check(sock, &pidfd, cred.uid, hello[5] == 1, stopped))?;
            if status == 0 && hello[4] == 2 {
                let lease = Arc::new(Grant { pidfd, epoch });
                if !lease.valid() {
                    return Err(io::Error::other(
                        "authorizing process exited or modem restarted",
                    ));
                }
                GRANTS
                    .get_or_init(Default::default)
                    .lock()
                    .unwrap()
                    .insert(key, Arc::downgrade(&lease));
                grant = Some(lease);
            }
            status
        }
    };
    if stopped.load(Ordering::Acquire)
        || disconnected(sock)
        || epoch != EPOCH.load(Ordering::Acquire)
    {
        return Err(io::Error::new(
            io::ErrorKind::ConnectionAborted,
            "client or modem disconnected",
        ));
    }
    reply(sock, hello[4], status)?;
    sock.set_read_timeout(None)?;
    sock.set_write_timeout(None)?;
    Ok((status, grant, hello[6] == 0))
}

fn peer_pidfd(sock: &UnixStream) -> io::Result<OwnedFd> {
    let mut fd: i32 = -1;
    let mut len = std::mem::size_of_val(&fd) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            sock.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERPIDFD,
            (&mut fd as *mut i32).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    if fd < 0 {
        return Err(io::Error::other("missing peer pidfd"));
    }
    // No PID lookup fallback: old kernels may use the root-only transport.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn disconnected(sock: &UnixStream) -> bool {
    let mut p = libc::pollfd {
        fd: sock.as_raw_fd(),
        events: libc::POLLRDHUP,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut p, 1, 0) };
    rc < 0 || p.revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0
}

async fn cancelled(sock: &UnixStream, stopped: &AtomicBool, deadline: Instant) {
    loop {
        if stopped.load(Ordering::Acquire) || disconnected(sock) || Instant::now() >= deadline {
            return;
        }
        async_io::Timer::after(Duration::from_millis(100)).await;
    }
}

async fn check(
    sock: &UnixStream,
    pidfd: &OwnedFd,
    uid: u32,
    interactive: bool,
    stopped: &AtomicBool,
) -> io::Result<u8> {
    let deadline = Instant::now() + AUTH_TIMEOUT;
    let conn = futures_lite::future::race(
        async { zbus::Connection::system().await.map_err(io::Error::other) },
        async {
            cancelled(sock, stopped, deadline).await;
            Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "bus connection cancelled",
            ))
        },
    )
    .await?;
    let uid = i32::try_from(uid).map_err(io::Error::other)?;
    let subject = (
        "unix-process",
        HashMap::from([
            ("uid", Value::from(uid)),
            // This must be a D-Bus UNIX_FD ('h'), with SCM_RIGHTS transfer, not
            // the numeric descriptor encoded as an integer. The prose API docs
            // incorrectly describe this field as int32; polkit's source uses 'h'.
            ("pidfd", Value::from(Fd::from(pidfd.as_fd()))),
        ]),
    );
    let details = HashMap::<&str, &str>::new();
    let body = (subject, ACTION, details, u32::from(interactive), CANCEL_ID);
    let result = futures_lite::future::race(
        async {
            Some(
                conn.call_method(
                    Some(SERVICE),
                    OBJECT,
                    Some(INTERFACE),
                    "CheckAuthorization",
                    &body,
                )
                .await,
            )
        },
        async {
            cancelled(sock, stopped, deadline).await;
            None
        },
    )
    .await;
    let status = match result {
        Some(Ok(message)) => {
            let (allowed, challenge, _): (bool, bool, HashMap<String, String>) =
                message.body().deserialize().map_err(io::Error::other)?;
            if allowed {
                0
            } else if challenge {
                2
            } else {
                1
            }
        }
        Some(Err(e)) => {
            let _ = conn.close().await;
            return Err(io::Error::other(e));
        }
        None => {
            // Cancel the authority's outstanding prompt, even on a client
            // disconnect. Bound cancellation itself in case the bus is sick.
            futures_lite::future::race(
                async {
                    let _ = conn
                        .call_method(
                            Some(SERVICE),
                            OBJECT,
                            Some(INTERFACE),
                            "CancelCheckAuthorization",
                            &(CANCEL_ID,),
                        )
                        .await;
                },
                async {
                    async_io::Timer::after(Duration::from_secs(2)).await;
                },
            )
            .await;
            3
        }
    };
    let _ = conn.close().await;
    Ok(status)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn socket_peer_has_a_kernel_pidfd() {
        let (a, _b) = UnixStream::pair().unwrap();
        let fd = peer_pidfd(&a).unwrap();
        assert!(fd.as_raw_fd() >= 0);
    }
    #[test]
    fn disconnect_is_detected_even_with_queued_data() {
        let (a, mut b) = UnixStream::pair().unwrap();
        assert!(!disconnected(&a));
        b.write_all(b"not forwarded").unwrap();
        drop(b);
        assert!(disconnected(&a));
    }
}
