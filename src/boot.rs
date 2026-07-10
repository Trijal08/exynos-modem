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
// Optional baked blob, used only as a bring-up cross-check
// (check_handover_against_baked): the block is built live from runtime sources
// now, so no per-device blob needs to be staged.
const HANDOVER_PATH: &str = "/lib/firmware/tegu/cp_handover.bin";

// Runtime handover sources (§5b).  The IMEIs are injected into /chosen by the
// Android bootloader; cpsha is a factory blob on the persist partition.
const IMEI1_PATH: &str = "/proc/device-tree/chosen/config/imei1";
const IMEI2_PATH: &str = "/proc/device-tree/chosen/config/imei2";
const CPSHA_PATH: &str = "/mnt/vendor/persist/modem/cpsha";
// The HW/RF-variant identifiers (platform/major/minor/modem_sku/modem_hw/rf_sub/
// rfid/product/stage/variant) are 4-byte big-endian cells under here.
const PLAT_DIR: &str = "/proc/device-tree/chosen/plat";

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

/// Extract the firmware version from an INFO section: "info" magic at 0, a u32
/// length at 0x10, the version string at 0x14 (e.g. "g5300t-251202-260127-...").
fn parse_info_version(buf: &[u8]) -> Option<String> {
    if buf.len() < 0x14 || &buf[..4] != b"info" {
        return None;
    }
    let vlen = le32(&buf[0x10..]) as usize;
    if 0x14 + vlen > buf.len() {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[0x14..0x14 + vlen]).into_owned())
}

/// The model token (before the first '-') must name the s5300, so we never
/// stream the hardcoded s5300 stage layout at a different-generation modem.
fn version_is_s5300(version: &str) -> bool {
    version
        .split('-')
        .next()
        .unwrap_or("")
        .to_ascii_lowercase()
        .contains("5300")
}

/// Confirm modem.bin is an s5300 image before streaming it.  The section set,
/// download order and stage numbers below are hardcoded for the s5300, so a
/// mismatched image must be rejected rather than mis-streamed.
fn verify_modem_is_s5300(img: &mut File, toc: &[u8]) -> io::Result<String> {
    let info =
        toc_find(toc, "INFO").ok_or_else(|| err("no INFO section -- unrecognised modem image"))?;
    let mut buf = vec![0u8; info.size as usize];
    img.seek(SeekFrom::Start(info.offset as u64))?;
    img.read_exact(&mut buf).map_err(|_| err("INFO read fail"))?;
    let version =
        parse_info_version(&buf).ok_or_else(|| err("INFO unparseable -- unrecognised modem image"))?;
    if !version_is_s5300(&version) {
        return Err(err(format!(
            "modem image is '{}', not an s5300 -- refusing to stream it",
            version
        )));
    }
    Ok(version)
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

fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Copy a C string into a fixed field, null-padded (buffer is pre-zeroed, so the
/// field is always null-terminated as long as s is shorter than cap).
fn put_cstr(b: &mut [u8], off: usize, cap: usize, s: &[u8]) {
    let n = s.len().min(cap - 1);
    b[off..off + n].copy_from_slice(&s[..n]);
}

/// Read a device-tree string property, stripped of its null terminator + padding.
fn read_dt_string(path: &str) -> Option<Vec<u8>> {
    let raw = std::fs::read(path).ok()?;
    let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    let trimmed = raw[..end].trim_ascii();
    (!trimmed.is_empty()).then(|| trimmed.to_vec())
}

/// Read a 4-byte big-endian device-tree cell (chosen/plat/*).
fn read_dt_u32_be(path: &str) -> Option<u32> {
    let raw = std::fs::read(path).ok()?;
    (raw.len() == 4).then(|| u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

/// The HW/RF-variant identifiers the handover block carries, read from
/// chosen/plat/* (the same ones the CP later keys RF selection on).
struct PlatIds {
    platform: u32,
    major: u32,
    minor: u32,
    modem_sku: u32,
    modem_hw: u32,
    rf_sub: u32,
    rfid: u32,
    product: u32,
    stage: u32,
    variant: u32,
}

/// Build the 161-byte t_handover_block_info from runtime sources (§5b).  Only
/// imei1/imei2 (cpid) and cpsha (cpsig) are device-specific; the variant
/// identifiers come from chosen/plat/*.  reserved[3]=0 -- the 0x6816544d seen on
/// a baked blob is a userdebug-only debug marker the CP ignores.  Bails with a
/// descriptive error if any source is missing (nothing is silently defaulted).
fn build_handover() -> io::Result<Vec<u8>> {
    let plat = |name: &str| -> io::Result<u32> {
        let path = format!("{}/{}", PLAT_DIR, name);
        read_dt_u32_be(&path).ok_or_else(|| err(format!("missing/invalid {}", path)))
    };
    let ids = PlatIds {
        platform: plat("platform")?,
        major: plat("major")?,
        minor: plat("minor")?,
        modem_sku: plat("modem_sku")?,
        modem_hw: plat("modem_hw")?,
        rf_sub: plat("rf_sub")?,
        rfid: plat("rfid")?,
        product: plat("product")?,
        stage: plat("stage")?,
        variant: plat("variant")?,
    };
    let imei1 = read_dt_string(IMEI1_PATH).ok_or_else(|| err(format!("missing {}", IMEI1_PATH)))?;
    let imei2 = read_dt_string(IMEI2_PATH).ok_or_else(|| err(format!("missing {}", IMEI2_PATH)))?;
    let cpsha = std::fs::read(CPSHA_PATH).map_err(|e| err(format!("{}: {}", CPSHA_PATH, e)))?;
    if cpsha.len() < 64 {
        return Err(err(format!(
            "{} too short ({} bytes, need 64)",
            CPSHA_PATH,
            cpsha.len()
        )));
    }
    Ok(assemble_handover(&ids, &imei1, &imei2, &cpsha))
}

/// Lay out the 161-byte block.  Field offsets are §5b of exynos-modem-daemon.md;
/// version=1 and revision/cpinfo/reserved[3]=0 are firmware constants (no
/// chosen/plat node backs them).
fn assemble_handover(ids: &PlatIds, imei1: &[u8], imei2: &[u8], cpsha: &[u8]) -> Vec<u8> {
    let mut b = vec![0u8; HANDOVER_SIZE];
    put_u32(&mut b, 0, 1); // version (constant)
    put_u32(&mut b, 4, ids.platform); // project_id
    // revision @8 = 0 (no chosen/plat node on tegu)
    put_u32(&mut b, 12, ids.major); // major_id
    put_u32(&mut b, 16, ids.minor); // minor_id
    put_u32(&mut b, 20, ids.modem_sku); // modem_sku
    put_u32(&mut b, 24, ids.modem_hw); // modem_hw
    // cpinfo @28,32,36 = 0
    put_u32(&mut b, 40, ids.rf_sub); // rf_sub
    put_u32(&mut b, 44, ids.rfid); // rf_config
    put_u32(&mut b, 48, ids.product); // reserved[0]
    put_u32(&mut b, 52, ids.stage); // reserved[1]
    put_u32(&mut b, 56, ids.variant); // reserved[2]
    // reserved[3] @60 = 0 (production; the userdebug 0x6816544d marker is dropped)
    put_cstr(&mut b, 64, 16, imei1); // cpid[0]
    put_cstr(&mut b, 80, 16, imei2); // cpid[1]
    let n = cpsha.len().min(64);
    b[96..96 + n].copy_from_slice(&cpsha[..n]); // cpsig (64 hex + trailing \0)
    b
}

/// Bring-up aid: compare a built block against a staged baked cp_handover.bin (if
/// present) -- the only expected difference is reserved[3] (baked userdebug
/// 0x6816544d vs our production 0).  Anything else means a runtime source is off.
fn check_handover_against_baked(built: &[u8]) {
    let Ok(baked) = std::fs::read(HANDOVER_PATH) else {
        return;
    };
    if baked.len() < HANDOVER_SIZE {
        return;
    }
    let diffs: Vec<usize> = (0..HANDOVER_SIZE).filter(|&i| built[i] != baked[i]).collect();
    if diffs.is_empty() {
        eprintln!("boot: dynamic handover byte-identical to baked blob");
    } else if diffs.iter().all(|&i| (60..64).contains(&i)) {
        eprintln!("boot: dynamic handover matches baked except reserved[3] (expected)");
    } else {
        eprintln!(
            "boot: WARNING dynamic handover differs from baked at offsets {:?}",
            diffs
        );
    }
}

fn boot(dev_path: &Path) -> io::Result<File> {
    // Build the handover first so a missing device input (imei/cpsha/plat id)
    // fails fast, before touching the 100 MB image.
    let ho = build_handover()?;
    eprintln!("boot: built handover block from runtime sources");
    check_handover_against_baked(&ho);

    let mut img = File::open(MODEM_PATH)
        .map_err(|e| err(format!("cannot open {}: {}", MODEM_PATH, e)))?;
    let mut toc = [0u8; TOC_BYTES];
    img.read_exact(&mut toc).map_err(|_| err("TOC read fail"))?;

    // Reject a different-generation image before streaming the s5300 layout.
    let version = verify_modem_is_s5300(&mut img, &toc)?;
    eprintln!("boot: s5300 modem image {}", version);

    let boot = toc_find(&toc, "BOOT").ok_or_else(|| err("no BOOT in TOC"))?;
    if boot.size as usize > 0x20000 {
        return Err(err("oversized BOOT in TOC"));
    }
    let mut pbl = vec![0u8; boot.size as usize];
    img.seek(SeekFrom::Start(boot.offset as u64))?;
    img.read_exact(&mut pbl).map_err(|_| err("BOOT read fail"))?;
    eprintln!("boot: BOOT {:#x} bytes @ file {:#x}", boot.size, boot.offset);

    let mut dev = OpenOptions::new()
        .read(true)
        .write(true)
        .open(dev_path)
        .map_err(|e| err(format!("cannot open {}: {}", dev_path.display(), e)))?;
    let fd = dev.as_raw_fd();
    eprintln!("boot: opened {}", dev_path.display());

    // Stage the handover block (best-effort ioctl like cbd, return ignored).
    let _ = step_ptr(
        fd,
        IOCTL_HANDOVER_BLOCK_INFO,
        ho.as_ptr() as *mut libc::c_void,
        "IOCTL_HANDOVER_BLOCK_INFO",
    );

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

#[cfg(test)]
mod tests {
    use super::*;

    fn le32_at(b: &[u8], off: usize) -> u32 {
        le32(&b[off..])
    }

    // Distinct per-field values so a swapped offset is caught.
    const IDS: PlatIds = PlatIds {
        platform: 0x06,
        major: 0x11,
        minor: 0x12,
        modem_sku: 0x20,
        modem_hw: 0x24,
        rf_sub: 0x28,
        rfid: 0x2c,
        product: 0x30,
        stage: 0x34,
        variant: 0x38,
    };

    #[test]
    fn handover_layout_matches_5b() {
        let imei1 = b"123456789012345";
        let imei2 = b"123456789012346";
        let cpsha = [b'a'; 64];
        let b = assemble_handover(&IDS, imei1, imei2, &cpsha);

        assert_eq!(b.len(), HANDOVER_SIZE); // 161
        // Constants.
        assert_eq!(le32_at(&b, 0), 1); // version
        assert_eq!(le32_at(&b, 8), 0); // revision (no plat node)
        assert_eq!(le32_at(&b, 28), 0); // cpinfo[0]
        assert_eq!(le32_at(&b, 32), 0); // cpinfo[1]
        assert_eq!(le32_at(&b, 36), 0); // cpinfo[2]
        assert_eq!(le32_at(&b, 60), 0); // reserved[3] (production, not the userdebug marker)
        // Each chosen/plat identifier lands at its handover offset (§5b).
        assert_eq!(le32_at(&b, 4), IDS.platform); // project_id
        assert_eq!(le32_at(&b, 12), IDS.major); // major_id
        assert_eq!(le32_at(&b, 16), IDS.minor); // minor_id
        assert_eq!(le32_at(&b, 20), IDS.modem_sku); // modem_sku
        assert_eq!(le32_at(&b, 24), IDS.modem_hw); // modem_hw
        assert_eq!(le32_at(&b, 40), IDS.rf_sub); // rf_sub
        assert_eq!(le32_at(&b, 44), IDS.rfid); // rf_config
        assert_eq!(le32_at(&b, 48), IDS.product); // reserved[0]
        assert_eq!(le32_at(&b, 52), IDS.stage); // reserved[1]
        assert_eq!(le32_at(&b, 56), IDS.variant); // reserved[2]
        // cpid[0]/cpid[1]: 15-digit IMEI, null-padded in a 16-byte field.
        assert_eq!(&b[64..79], imei1);
        assert_eq!(b[79], 0);
        assert_eq!(&b[80..95], imei2);
        assert_eq!(b[95], 0);
        // cpsig: 64 bytes then a null terminator (the last byte of the struct).
        assert_eq!(&b[96..160], &cpsha);
        assert_eq!(b[160], 0);
    }

    #[test]
    fn identifies_s5300_from_info() {
        // Build an INFO section like tegu's: "info" magic, u32 len at 0x10, the
        // version string at 0x14.
        let ver = b"g5300t-251202-260127-B-14784800";
        let mut info = Vec::new();
        info.extend_from_slice(b"info\0\0\0\0"); // 0x00 magic
        info.extend_from_slice(&[0u8; 4]); // 0x08
        info.extend_from_slice(&0x50u32.to_le_bytes()); // 0x0c
        info.extend_from_slice(&(ver.len() as u32).to_le_bytes()); // 0x10 len
        info.extend_from_slice(ver); // 0x14 string

        assert_eq!(
            parse_info_version(&info).as_deref(),
            Some("g5300t-251202-260127-B-14784800")
        );
        assert!(version_is_s5300("g5300t-251202-260127-B-14784800"));
        // A different generation is rejected...
        assert!(!version_is_s5300("g5400t-251202-260127-B-14784800"));
        assert!(!version_is_s5300("g5123-000"));
        // ...and a build number that merely contains 5300 does not false-accept
        // (only the model token before the first '-' is checked).
        assert!(!version_is_s5300("g5124-53000000"));
        // Bad magic is unparseable.
        assert!(parse_info_version(b"xxxx\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0").is_none());
    }

    #[test]
    fn handover_truncates_overlong_imei() {
        // A field never overflows and stays null-terminated even for a 16-char
        // input (put_cstr caps at cap-1 = 15).
        let long = b"1234567890123450000";
        let b = assemble_handover(&IDS, long, b"", &[0u8; 64]);
        assert_eq!(&b[64..79], &long[..15]);
        assert_eq!(b[79], 0);
        // Empty imei2 leaves the field all-zero.
        assert!(b[80..96].iter().all(|&c| c == 0));
    }
}
