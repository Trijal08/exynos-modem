//! exynos-modem: userspace daemon for the Exynos s5300 modem's vendor channels.
//!
//! Today it answers the CP's oem_ipc1 ("GEMS") channel on /dev/umts_oem1 -- the
//! UE-capability-config file requests the CP streams once ONLINE.  Left
//! unanswered the CP's internal LTE-RRC message queue overflows and the modem
//! asserts (PAL_QUEUE_FULL) mid-traffic, which is the random crash the mainline
//! bring-up has been chasing.  Boot (cbd-lite) and RFS still run as separate
//! binaries for now; they fold in here later.
//!
//! Usage: exynos-modem [oem-device [uecap-dir]]
//!   defaults: /dev/umts_oem1  /vendor/firmware/uecapconfig

mod oem;
mod proto;

use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use oem::Oem;
use proto::{AppHeader, APP_HDR_LEN};

const DEFAULT_DEV: &str = "/dev/umts_oem1";
const DEFAULT_UECAP: &str = "/vendor/firmware/uecapconfig";
// One read() returns one frame; the FMT ring caps a frame well under this.
const MAX_MSG: usize = 8192;

fn main() {
    let mut args = std::env::args().skip(1);
    let dev = args.next().map(PathBuf::from).unwrap_or_else(|| PathBuf::from(DEFAULT_DEV));
    let uecap = args.next().map(PathBuf::from).unwrap_or_else(|| PathBuf::from(DEFAULT_UECAP));

    let oem = Oem::new(uecap.clone());
    eprintln!(
        "exynos-modem: oem on {} serving {}",
        dev.display(),
        uecap.display()
    );

    // The device node exists from s5300 probe but only carries traffic once the
    // CP is ONLINE; a read/write error (e.g. a CP crash+reboot cycle) just
    // reopens and resumes.
    loop {
        match serve(&dev, &oem) {
            Ok(()) => eprintln!("exynos-modem: {} closed, reopening", dev.display()),
            Err(e) => eprintln!("exynos-modem: {}: {}, retrying", dev.display(), e),
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn serve(dev: &Path, oem: &Oem) -> io::Result<()> {
    let mut f = OpenOptions::new().read(true).write(true).open(dev)?;
    let mut buf = vec![0u8; MAX_MSG];
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        let msg = &buf[..n];
        let Some(hdr) = AppHeader::parse(msg) else {
            eprintln!("oem: short/garbled frame ({} bytes)", n);
            continue;
        };
        for out in oem.handle(&hdr, &msg[APP_HDR_LEN..]) {
            write_frame(&mut f, &out)?;
        }
    }
}

/// Write one app message as exactly one frame.  The kernel wraps the whole
/// buffer in one FMT frame and returns the full count or an error -- never a
/// short write -- so this is a single write() per message; loop only for EINTR.
fn write_frame(f: &mut impl Write, msg: &[u8]) -> io::Result<()> {
    loop {
        match f.write(msg) {
            Ok(n) if n == msg.len() => return Ok(()),
            Ok(n) => {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!("short write {}/{}", n, msg.len()),
                ))
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}
