//! The shared serve loop for the CP's message-per-frame chardev channels.
//!
//! Each of the OEM channels is the same shape at the transport level: one
//! `read()` returns exactly one application message (the kernel strips the
//! EXYNOS link header and reassembles any multi-frame packet), and one
//! `write()` sends exactly one. Only the schema on top differs, so the loop
//! lives here and each channel supplies a [`Handler`].

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::Path;
use std::time::Duration;

/// The kernel reassembles one EXYNOS multi-frame packet per read().  Its link
/// header has an 8-bit fragment countdown, so the largest possible message is
/// 256 full 2036-byte payload fragments (a 2048-byte FMT frame minus header).
pub const MAX_MSG: usize = 256 * (2048 - 12);

pub trait Handler {
    /// Short channel name for log lines.
    fn name(&self) -> &str;

    /// Decode one received message and return the encoded replies (0 or more).
    fn handle(&self, frame: &[u8]) -> Vec<Vec<u8>>;

    /// Messages to send once, as soon as the port is open, before anything is
    /// read. For the channels where the AP is the requester rather than the
    /// responder: with no prologue such a channel only ever drains the CP's
    /// unsolicited indications, which is what this daemon used to do on every
    /// one of them. Replies arrive through [`Handler::handle`] like any other
    /// message.
    fn prologue(&self) -> &'static [&'static [u8]] {
        &[]
    }
}

/// Serve a channel forever, reopening on error.  The device node exists from
/// s5300 probe but only carries traffic once the CP is ONLINE; a read/write
/// error (e.g. a CP crash+reboot cycle) just reopens and resumes.
pub fn run(dev: &Path, handler: &dyn Handler) {
    loop {
        match serve(dev, handler) {
            Ok(()) => eprintln!("{}: {} closed, reopening", handler.name(), dev.display()),
            Err(e) => eprintln!("{}: {}: {}, retrying", handler.name(), dev.display(), e),
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn serve(dev: &Path, handler: &dyn Handler) -> io::Result<()> {
    let mut f = OpenOptions::new().read(true).write(true).open(dev)?;
    let mut buf = vec![0u8; MAX_MSG];

    let prologue = handler.prologue();
    if !prologue.is_empty() {
        // In capture order: these carry their own sequence numbers and the CP
        // answers each with the one it was given, so the order is part of the
        // data. A write error reopens, like any other.
        for msg in prologue {
            write_frame(&mut f, msg)?;
        }
        eprintln!("{}: sent {} prologue message(s)", handler.name(), prologue.len());
    }
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let replies = handler.handle(&buf[..n]);
        // ponytail: a bulk reply -- only the uecap file serve returns more than
        // one frame -- fills the 4096-byte FMT ring at the CP's requested
        // 4000-byte block and starves ModemManager's SIT control channel, so
        // the data call dies (txq full: ch 0x84 ... space 47, cause 2253).
        // Let the ring drain between blocks. Replace with real back-pressure
        // if the driver ever reports FMT ring space.
        let paced = replies.len() > 1;
        for out in replies {
            write_frame(&mut f, &out)?;
            if paced {
                std::thread::sleep(Duration::from_millis(3));
            }
        }
    }
}

/// Write one message as exactly one frame.  The kernel wraps the whole buffer in
/// one link frame and returns the full count or an error -- never a short write
/// -- so this is a single write() per message; loop only for EINTR.
fn write_frame(f: &mut impl Write, msg: &[u8]) -> io::Result<()> {
    loop {
        match f.write(msg) {
            Ok(n) if n == msg.len() => return Ok(()),
            Ok(n) => return Err(io::Error::other(format!("short write {}/{}", n, msg.len()))),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

/// Hex for a log line, truncated so a stray large message cannot flood the
/// console.
pub fn hex(bytes: &[u8]) -> String {
    const MAX: usize = 64;
    let mut s = String::with_capacity(2 * bytes.len().min(MAX) + 8);
    for b in bytes.iter().take(MAX) {
        s.push_str(&format!("{:02x}", b));
    }
    if bytes.len() > MAX {
        s.push_str(&format!("... ({} bytes)", bytes.len()));
    }
    s
}

/// Untruncated hex, for the frames whose wire format we are still decoding.
pub fn hex_all(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{:02x}", b)).collect()
}
