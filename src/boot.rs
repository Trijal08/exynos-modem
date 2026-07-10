//! CP boot: brings the cold Exynos-5300 to ONLINE on /dev/umts_boot0.
//!
//! Ported from modem/cbd-lite.c (itself RE'd from the vendor `cbd`).  The
//! sequence: HANDOVER_BLOCK_INFO + POWER_ON + LOAD_CP_IMAGE (PBL) +
//! START_CP_BOOTLOADER, then std_boot_load_cp_images -- a SIT std_dl download of
//! TOC/MAIN/VSS/APM (from modem.bin) + NV_NORM/NV_PROT/REPLAY (per-device
//! files), each a START handshake, 0xc000-byte data frames with a per-frame ack,
//! and an END terminator -- then a 0xa400 finish and COMPLETE_NORMAL_BOOTUP.
//!
//! std_dl (out/cbd-re), cmd = (stage_id & 0xfff) << 4:
//!   START : write u32 0xa100|cmd ; read u32, expect 0xc100|cmd
//!   data  : write { u16 0xa10b|cmd, u16 chunk+8, u32 total, u32 sent, payload }
//!           then read u32, expect 0xc10b|cmd
//!   CRC   : write { u16 0xa301|cmd, u16 0, u32 crc } ; read 0xc300|cmd (MAIN only)
//!   END   : write u32 0xa10d|cmd ; read u32, expect 0xc10d|cmd
//!   finish: write u32 0xa400 ; read u32, expect 0xc400
//! Reads are gated on poll(POLLIN, 2s), retried up to ACK_WAIT_MS.
//!
//! Upstream-ideal is kernel-driven boot via request_firmware (like MHI); kept in
//! userspace for now so the driver stays transport-only (see exynos-modem-daemon.md §1.2).

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::Path;
use std::time::Duration;

// ioctl encoding (asm-generic): dir[31:30] size[29:16] type[15:8] nr[7:0].
const fn io(t: u32, nr: u32) -> u32 {
    (t << 8) | nr
}
const fn iow(t: u32, nr: u32, sz: u32) -> u32 {
    (1 << 30) | (sz << 16) | (t << 8) | nr
}

const MAGIC: u32 = b'o' as u32;
const IOCTL_POWER_ON: u32 = io(MAGIC, 0x19);
const IOCTL_START_CP_BOOTLOADER: u32 = iow(MAGIC, 0x22, 4); // sizeof(boot_mode)
const IOCTL_COMPLETE_NORMAL_BOOTUP: u32 = io(MAGIC, 0x23);
// Reserved for future crash detection (poll status -> reload the CP on a crash).
#[allow(dead_code)]
const IOCTL_GET_CP_STATUS: u32 = io(MAGIC, 0x27);
const IOCTL_LOAD_CP_IMAGE: u32 = iow(MAGIC, 0x40, 28); // sizeof(cp_image), packed
const IOCTL_HANDOVER_BLOCK_INFO: u32 = io(MAGIC, 0x57);

const HANDOVER_SIZE: usize = 161; // sizeof(t_handover_block_info)
const MSS: usize = 0xc000; // std_dl payload/frame (cbd's 0xC000, hw-confirmed)
const ACK_WAIT_MS: i32 = 16000; // total wait for a std_dl ack
const TOC_BYTES: usize = 0x400; // 32 records x 32 bytes

/// Read the factory image + per-device NV straight from the mounted vendor
/// partitions -- the same paths /vendor/bin/cbd uses -- so nothing device-
/// specific is baked into the initramfs.
const MODEM_PATH: &str = "/mnt/vendor/modem_img/images/default/modem.bin";
// TODO(§5b): build the handover block at runtime from chosen/config/imei{1,2} +
// chosen/plat/* + /mnt/vendor/persist/modem/cpsha (reserved[3]=0) instead of
// baking a per-device blob.  For now consume the same file cbd-lite did.
const HANDOVER_PATH: &str = "/lib/firmware/tegu/cp_handover.bin";

/// modem.bin sections streamed after TOC (stage 1), in download order.
const IMAGE_SECS: [&str; 3] = ["MAIN", "VSS", "APM"];
/// Per-device sections streamed from separate vendor files after the modem.bin
/// sections (hw-captured cbd order).  REPLAY is regenerated fresh each boot by
/// the init into tmpfs (MAIN rejects a stale on-disk archive).
const NV_SECS: [(&str, &str); 3] = [
    ("NV_NORM", "/mnt/vendor/efs/nv_normal.bin"),
    ("NV_PROT", "/mnt/vendor/efs/nv_protected.bin"),
    ("REPLAY", "/tmp/replay_region.bin"),
];

#[repr(C, packed)]
struct CpImage {
    binary: u64,
    size: u32,
    m_offset: u32,
    b_offset: u32,
    mode: u32,
    len: u32,
}

#[derive(Clone, Copy)]
struct TocEntry {
    offset: u32,
    load: u32,
    size: u32,
    crc: u32,
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

fn err(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

/// One TOC record: name bytes (12) + the entry fields.
fn toc_entry(toc: &[u8], i: usize) -> (&[u8], TocEntry) {
    let e = &toc[i * 32..i * 32 + 32];
    (
        &e[..12],
        TocEntry {
            offset: le32(&e[12..]),
            load: le32(&e[16..]),
            size: le32(&e[20..]),
            crc: le32(&e[24..]),
        },
    )
}

fn toc_find(toc: &[u8], name: &str) -> Option<TocEntry> {
    for i in 1..TOC_BYTES / 32 {
        let (nm, ent) = toc_entry(toc, i);
        let nlen = nm.iter().position(|&c| c == 0).unwrap_or(12);
        if &nm[..nlen] == name.as_bytes() {
            return Some(ent);
        }
    }
    None
}

fn ioctl_ptr(fd: RawFd, req: u32, arg: *mut libc::c_void) -> i32 {
    unsafe { libc::ioctl(fd, req as _, arg) }
}

fn ioctl_none(fd: RawFd, req: u32) -> i32 {
    ioctl_ptr(fd, req, std::ptr::null_mut())
}

/// poll(POLLIN, ms): >0 revents, 0 timeout, <0 error.
fn poll_in(fd: RawFd, ms: i32) -> i32 {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let r = unsafe { libc::poll(&mut pfd, 1, ms) };
    if r < 0 {
        return r;
    }
    if r == 0 {
        return 0;
    }
    pfd.revents as i32
}

/// A no-arg ioctl step, checked.
fn step_none(fd: RawFd, req: u32, tag: &str) -> io::Result<()> {
    eprintln!("boot: {}", tag);
    let r = ioctl_none(fd, req);
    if r < 0 {
        return Err(err(format!("{} FAILED ret {}", tag, r)));
    }
    Ok(())
}

/// A pointer-arg ioctl step, checked.
fn step_ptr(fd: RawFd, req: u32, arg: *mut libc::c_void, tag: &str) -> io::Result<()> {
    eprintln!("boot: {}", tag);
    let r = ioctl_ptr(fd, req, arg);
    if r < 0 {
        return Err(err(format!("{} FAILED ret {}", tag, r)));
    }
    Ok(())
}

/// std_udl_req_resp: write req (if nonzero), poll+read the 4-byte ack (== exp).
fn udl_req_resp(dev: &mut File, fd: RawFd, req: u32, exp: u32) -> io::Result<()> {
    if req != 0 {
        dev.write_all(&req.to_le_bytes())?;
    }
    if exp == 0 {
        return Ok(());
    }
    // Retry the poll: the first data frame can lag CP-side setup.
    let mut waited = 0;
    let mut p;
    loop {
        p = poll_in(fd, 2000);
        if p != 0 {
            break;
        }
        waited += 2000;
        if waited >= ACK_WAIT_MS {
            break;
        }
    }
    if p <= 0 {
        return Err(err(format!(
            "udl poll timeout (exp {:#x} waited {}ms)",
            exp, waited
        )));
    }
    let mut resp = [0u8; 4];
    dev.read_exact(&mut resp)?;
    let resp = u32::from_le_bytes(resp);
    if resp != exp {
        return Err(err(format!("udl resp {:#x} != exp {:#x}", resp, exp)));
    }
    Ok(())
}

/// Stream one section over SIT std_dl (START, data frames + acks, optional CRC,
/// END).  With verify_crc nonzero, send the 0xa3-class CRC-verify frame after the
/// data so the PBL can validate the section -- cbd does this for MAIN only.
#[allow(clippy::too_many_arguments)]
fn dl_section(
    dev: &mut File,
    fd: RawFd,
    src: &mut File,
    file_off: u32,
    total: u32,
    stage: u32,
    verify_crc: u32,
    frame: &mut [u8],
) -> io::Result<()> {
    let cmd = (stage & 0xfff) << 4;
    eprintln!("boot: stream stage {} ({} bytes)", stage, total);

    udl_req_resp(dev, fd, 0xa100 | cmd, 0xc100 | cmd)?; // START
    src.seek(SeekFrom::Start(file_off as u64))?;

    let mut sent: u32 = 0;
    let mut nf: u32 = 0;
    while sent < total {
        let chunk = (total - sent).min(MSS as u32) as usize;
        let op = (0xa10b | cmd) as u16;
        let hl = chunk as u16 + 8;
        frame[0..2].copy_from_slice(&op.to_le_bytes());
        frame[2..4].copy_from_slice(&hl.to_le_bytes());
        frame[4..8].copy_from_slice(&total.to_le_bytes());
        frame[8..12].copy_from_slice(&sent.to_le_bytes());
        src.read_exact(&mut frame[12..12 + chunk])?;
        dev.write_all(&frame[..12 + chunk])?;
        udl_req_resp(dev, fd, 0, 0xc10b | cmd)?; // per-frame ack
        sent += chunk as u32;
        if nf == 0 || (nf & 0xff) == 0 {
            eprintln!("boot:   frame {} acked, sent {:#x}/{:#x}", nf, sent, total);
        }
        nf += 1;
    }

    // CRC-verify (hw-confirmed for MAIN): an 8-byte frame on the 0xa3 message
    // class carrying the section's TOC crc, then a 0xc3-class ack.  Without it
    // the PBL never validates MAIN and refuses to launch it.
    if verify_crc != 0 {
        let op = (0xa301 | cmd) as u16;
        frame[0..2].copy_from_slice(&op.to_le_bytes());
        frame[2..4].copy_from_slice(&0u16.to_le_bytes());
        frame[4..8].copy_from_slice(&verify_crc.to_le_bytes());
        dev.write_all(&frame[..8])?;
        udl_req_resp(dev, fd, 0, 0xc300 | cmd)?;
        eprintln!("boot:   CRC verified {:#x}", verify_crc);
    }

    udl_req_resp(dev, fd, 0xa10d | cmd, 0xc10d | cmd)?; // END
    eprintln!("boot:   stage streamed");
    Ok(())
}

fn boot(dev_path: &Path) -> io::Result<File> {
    let mut img = File::open(MODEM_PATH)
        .map_err(|e| err(format!("cannot open {}: {}", MODEM_PATH, e)))?;
    let mut toc = [0u8; TOC_BYTES];
    img.read_exact(&mut toc).map_err(|_| err("TOC read fail"))?;

    let boot = toc_find(&toc, "BOOT").ok_or_else(|| err("no BOOT in TOC"))?;
    if boot.size as usize > 0x20000 {
        return Err(err("oversized BOOT in TOC"));
    }
    let mut pbl = vec![0u8; boot.size as usize];
    img.seek(SeekFrom::Start(boot.offset as u64))?;
    img.read_exact(&mut pbl).map_err(|_| err("BOOT read fail"))?;
    eprintln!("boot: BOOT {:#x} bytes @ file {:#x}", boot.size, boot.offset);

    // Handover blob is optional; the kernel copies HANDOVER_SIZE bytes.
    let ho = std::fs::read(HANDOVER_PATH)
        .ok()
        .filter(|v| v.len() >= HANDOVER_SIZE);

    let mut dev = OpenOptions::new()
        .read(true)
        .write(true)
        .open(dev_path)
        .map_err(|e| err(format!("cannot open {}: {}", dev_path.display(), e)))?;
    let fd = dev.as_raw_fd();
    eprintln!("boot: opened {}", dev_path.display());

    match &ho {
        Some(ho) => {
            // Best-effort like cbd (return ignored).
            let _ = step_ptr(
                fd,
                IOCTL_HANDOVER_BLOCK_INFO,
                ho.as_ptr() as *mut libc::c_void,
                "IOCTL_HANDOVER_BLOCK_INFO",
            );
        }
        None => eprintln!("boot: no handover blob, skipping"),
    }

    step_none(fd, IOCTL_POWER_ON, "IOCTL_POWER_ON")?;

    let cp = CpImage {
        binary: pbl.as_ptr() as u64,
        size: boot.size,
        m_offset: boot.load,
        b_offset: 0,
        mode: 0, // BOOT_MODE
        len: boot.size,
    };
    step_ptr(
        fd,
        IOCTL_LOAD_CP_IMAGE,
        &cp as *const CpImage as *mut libc::c_void,
        "IOCTL_LOAD_CP_IMAGE",
    )?;

    let bm: i32 = 0; // CP_BOOT_MODE_NORMAL
    step_ptr(
        fd,
        IOCTL_START_CP_BOOTLOADER,
        &bm as *const i32 as *mut libc::c_void,
        "IOCTL_START_CP_BOOTLOADER",
    )?;

    // The cold CP now runs its SIT download server.  cbd streams 7 sections with
    // a sequential stage nibble 1..7, then a 0xa400 finish: TOC(1)/MAIN(2)/
    // VSS(3)/APM(4) from modem.bin, then NV_NORM(5)/NV_PROT(6)/REPLAY(7).
    let mut frame = vec![0u8; 12 + MSS];
    let toc0 = toc_entry(&toc, 0).1;
    dl_section(&mut dev, fd, &mut img, toc0.offset, toc0.size, 1, 0, &mut frame)?;
    for (s, name) in IMAGE_SECS.iter().enumerate() {
        let e = toc_find(&toc, name).ok_or_else(|| err(format!("missing TOC section {}", name)))?;
        let crc = if s == 0 { e.crc } else { 0 }; // CRC-verify MAIN only
        dl_section(&mut dev, fd, &mut img, e.offset, e.size, 2 + s as u32, crc, &mut frame)?;
    }
    for (s, (toc_name, path)) in NV_SECS.iter().enumerate() {
        let e = toc_find(&toc, toc_name)
            .ok_or_else(|| err(format!("missing TOC section {}", toc_name)))?;
        let mut nv = File::open(path).map_err(|e| err(format!("cannot open {}: {}", path, e)))?;
        dl_section(&mut dev, fd, &mut nv, 0, e.size, 5 + s as u32, 0, &mut frame)?;
    }

    // IOCTL_REQ_SECURITY is a SHMEM-modem step; on our LINKDEV_PCIE s5300 cpif
    // never assigns ld->security_req so cbd never calls it -- the discrete CP
    // self-verifies in BL1 (RSA + anti-rollback) and via the per-section CRC.

    udl_req_resp(&mut dev, fd, 0xa400, 0xc400)?; // SIT finish terminator
    eprintln!("boot: images streamed");

    step_none(fd, IOCTL_COMPLETE_NORMAL_BOOTUP, "IOCTL_COMPLETE_NORMAL_BOOTUP")?;
    // The CP transitions to ONLINE on its own from here; no need to poll status.
    // (A future crash monitor can poll IOCTL_GET_CP_STATUS and reload on a fault.)
    eprintln!("boot: CP boot complete, holding boot fd");
    Ok(dev)
}

/// Boot the CP once, then hold the boot fd open forever (closing it can reset
/// the CP).  A boot failure is logged; the other channels keep running.
pub fn run(dev: &Path) {
    eprintln!("boot: booting CP on {}", dev.display());
    match boot(dev) {
        Ok(_held) => loop {
            std::thread::sleep(Duration::from_secs(3600));
        },
        Err(e) => eprintln!("boot: FAILED: {}", e),
    }
}
