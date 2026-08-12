//! Shared CP-boot base: the std_dl download protocol, the cbd ioctl interface,
//! TOC/INFO parsing and the handover byte helpers.  Model-independent -- each
//! generation's boot recipe (e.g. s5300.rs) composes these over the same
//! /dev/umts_boot node and the same std_dl transport.
//!
//! std_dl (out/cbd-re), cmd = (stage_id & 0xfff) << 4:
//!   START : write u32 0xa100|cmd ; read u32, expect 0xc100|cmd
//!   data  : write { u16 0xa10b|cmd, u16 chunk+8, u32 total, u32 sent, payload }
//!           then read u32, expect 0xc10b|cmd
//!   CRC   : write { u16 0xa301|cmd, u16 0, u32 crc } ; read 0xc300|cmd
//!   END   : write u32 0xa10d|cmd ; read u32, expect 0xc10d|cmd
//!   finish: write u32 0xa400 ; read u32, expect 0xc400
//! Reads are gated on poll(POLLIN, 2s), retried up to ACK_WAIT_MS.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::io::RawFd;
use std::path::Path;

// ioctl encoding (asm-generic): dir[31:30] size[29:16] type[15:8] nr[7:0].
const fn io(t: u32, nr: u32) -> u32 {
    (t << 8) | nr
}
const fn iow(t: u32, nr: u32, sz: u32) -> u32 {
    (1 << 30) | (sz << 16) | (t << 8) | nr
}
const fn iowr(t: u32, nr: u32, sz: u32) -> u32 {
    (3 << 30) | (sz << 16) | (t << 8) | nr
}

const MAGIC: u32 = b'o' as u32;
const IOCTL_POWER_ON: u32 = io(MAGIC, 0x19);
const IOCTL_CP_RESET: u32 = io(MAGIC, 0x21); // arg: ResetMode (0 warm, 1 dump, 2 cold)
const IOCTL_START_CP_BOOTLOADER: u32 = iow(MAGIC, 0x22, 4); // sizeof(boot_mode)
const IOCTL_COMPLETE_NORMAL_BOOTUP: u32 = io(MAGIC, 0x23);
// Reserved for future crash detection (poll status -> reload the CP on a crash).
#[allow(dead_code)]
pub(crate) const IOCTL_GET_CP_STATUS: u32 = io(MAGIC, 0x27);
const IOCTL_LOAD_CP_IMAGE: u32 = iow(MAGIC, 0x40, 28); // sizeof(cp_image), packed
const IOCTL_GET_SRINFO: u32 = iowr(MAGIC, 0x45, 16); // sizeof(s5300_srinfo)
const IOCTL_HANDOVER_BLOCK_INFO: u32 = io(MAGIC, 0x57);

pub(crate) const MSS: usize = 0xc000; // std_dl payload/frame (cbd's 0xC000, hw-confirmed)
const ACK_WAIT_MS: i32 = 16000; // total wait for a std_dl ack
pub(crate) const TOC_BYTES: usize = 0x400; // 32 records x 32 bytes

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
pub(crate) struct TocEntry {
    pub(crate) offset: u32,
    pub(crate) load: u32,
    pub(crate) size: u32,
    pub(crate) crc: u32,
}

pub(crate) fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

pub(crate) fn err(msg: impl Into<String>) -> io::Error {
    io::Error::other(msg.into())
}

/// One TOC record: name bytes (12) + the entry fields.
pub(crate) fn toc_entry(toc: &[u8], i: usize) -> (&[u8], TocEntry) {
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

pub(crate) fn toc_find(toc: &[u8], name: &str) -> Option<TocEntry> {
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
pub(crate) fn parse_info_version(buf: &[u8]) -> Option<String> {
    if buf.len() < 0x14 || &buf[..4] != b"info" {
        return None;
    }
    let vlen = le32(&buf[0x10..]) as usize;
    if 0x14 + vlen > buf.len() {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[0x14..0x14 + vlen]).into_owned())
}

fn ioctl_ptr(fd: RawFd, req: u32, arg: *mut libc::c_void) -> i32 {
    unsafe { libc::ioctl(fd, req as _, arg) }
}

fn ioctl_none(fd: RawFd, req: u32) -> i32 {
    ioctl_ptr(fd, req, std::ptr::null_mut())
}

/// An ioctl carrying an integer flag in the arg slot (for _IO commands).
fn ioctl_int(fd: RawFd, req: u32, arg: libc::c_ulong) -> i32 {
    unsafe { libc::ioctl(fd, req as _, arg) }
}

/// CP status the kernel returns from IOCTL_GET_CP_STATUS (enum modem_state).
pub(crate) const CP_STATE_OFFLINE: i32 = 0;
pub(crate) const CP_STATE_ONLINE: i32 = 4;

/// Read the CP status; the kernel returns enum modem_state as the ioctl result.
pub(crate) fn get_cp_status(fd: RawFd) -> i32 {
    ioctl_none(fd, IOCTL_GET_CP_STATUS)
}

/// Which GPIO reset the kernel runs for IOCTL_CP_RESET (downstream
/// modem_ctrl_s5100.c parity): Warm is the wreset pulse, the crash-recovery
/// reset; Dump is the wreset with DUMP_NOTI high, so a following PBL
/// load+start boots the ROM's minidump agent (which decodes the crash record
/// into srinfo); Cold is the full power-off/on cycle -- downstream's only
/// reset for a CP that is NOT crashed (a warm wreset of a running CP leaves
/// the endpoint half-alive, the boot stuck at boot_stage 0), and the recovery
/// bottom when a warm-reset re-boot already failed.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum ResetMode {
    Warm = 0,
    Dump = 1,
    Cold = 2,
}

/// CP reset primitive (kernel IOCTL_CP_RESET, cbd's POWER_RESET).
pub(crate) fn cp_reset(fd: RawFd, mode: ResetMode) -> io::Result<()> {
    let r = ioctl_int(fd, IOCTL_CP_RESET, mode as libc::c_ulong);
    if r < 0 {
        return Err(err(format!("IOCTL_CP_RESET({:?}) FAILED ret {}", mode, r)));
    }
    Ok(())
}

/// IOCTL_GET_SRINFO transfer descriptor (kernel struct s5300_srinfo).
#[repr(C)]
struct SrinfoReq {
    buf: u64,
    len: u32,
    reserved: u32,
}

/// Copy the raw srinfo region (the CP's crash record) into `out`; returns the
/// number of bytes the kernel copied (capped at the 3 MB region size).
pub(crate) fn get_srinfo(fd: RawFd, out: &mut [u8]) -> io::Result<usize> {
    let mut req = SrinfoReq {
        buf: out.as_mut_ptr() as u64,
        len: out.len() as u32,
        reserved: 0,
    };
    let r = ioctl_ptr(
        fd,
        IOCTL_GET_SRINFO,
        &mut req as *mut SrinfoReq as *mut libc::c_void,
    );
    if r < 0 {
        return Err(err(format!("IOCTL_GET_SRINFO FAILED ret {}", r)));
    }
    Ok(req.len as usize)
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

/// Open the boot device node read/write.
pub(crate) fn open_boot_dev(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|e| err(format!("cannot open {}: {}", path.display(), e)))
}

/// Stage the handover block (best-effort like cbd -- the return is ignored).
pub(crate) fn stage_handover(fd: RawFd, ho: &[u8]) {
    let _ = step_ptr(
        fd,
        IOCTL_HANDOVER_BLOCK_INFO,
        ho.as_ptr() as *mut libc::c_void,
        "IOCTL_HANDOVER_BLOCK_INFO",
    );
}

pub(crate) fn power_on(fd: RawFd) -> io::Result<()> {
    step_none(fd, IOCTL_POWER_ON, "IOCTL_POWER_ON")
}

/// LOAD_CP_IMAGE: hand the PBL to the CP (binary points at its bytes; m_offset is
/// the section's load address).
pub(crate) fn load_cp_image(fd: RawFd, binary: &[u8], m_offset: u32) -> io::Result<()> {
    let cp = CpImage {
        binary: binary.as_ptr() as u64,
        size: binary.len() as u32,
        m_offset,
        b_offset: 0,
        mode: 0, // BOOT_MODE
        len: binary.len() as u32,
    };
    step_ptr(
        fd,
        IOCTL_LOAD_CP_IMAGE,
        &cp as *const CpImage as *mut libc::c_void,
        "IOCTL_LOAD_CP_IMAGE",
    )
}

/// Downstream enum cp_boot_mode indices carried in the START arg.  The mainline
/// kernel currently ignores the index (the daemon's ioctl sequence selects the
/// mode), but send the truthful one like cbd does.
pub(crate) const CP_BOOT_MODE_NORMAL: i32 = 0;
pub(crate) const CP_BOOT_MODE_DUMP: i32 = 1;

pub(crate) fn start_bootloader(fd: RawFd, mode: i32) -> io::Result<()> {
    step_ptr(
        fd,
        IOCTL_START_CP_BOOTLOADER,
        &mode as *const i32 as *mut libc::c_void,
        "IOCTL_START_CP_BOOTLOADER",
    )
}

pub(crate) fn complete_bootup(fd: RawFd) -> io::Result<()> {
    step_none(
        fd,
        IOCTL_COMPLETE_NORMAL_BOOTUP,
        "IOCTL_COMPLETE_NORMAL_BOOTUP",
    )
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
pub(crate) fn dl_section<S: Read + Seek>(
    dev: &mut File,
    fd: RawFd,
    src: &mut S,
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

/// SIT finish terminator (0xa400 -> 0xc400) that ends the whole download.
pub(crate) fn finish(dev: &mut File, fd: RawFd) -> io::Result<()> {
    udl_req_resp(dev, fd, 0xa400, 0xc400)
}

pub(crate) fn put_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Copy a C string into a fixed field, null-padded (buffer is pre-zeroed, so the
/// field is always null-terminated as long as s is shorter than cap).
pub(crate) fn put_cstr(b: &mut [u8], off: usize, cap: usize, s: &[u8]) {
    let n = s.len().min(cap - 1);
    b[off..off + n].copy_from_slice(&s[..n]);
}

/// Read a device-tree string property, stripped of its null terminator + padding.
pub(crate) fn read_dt_string(path: &str) -> Option<Vec<u8>> {
    let raw = std::fs::read(path).ok()?;
    let end = raw.iter().position(|&c| c == 0).unwrap_or(raw.len());
    let trimmed = raw[..end].trim_ascii();
    (!trimmed.is_empty()).then(|| trimmed.to_vec())
}

/// Read a 4-byte big-endian device-tree cell (chosen/plat/*).
pub(crate) fn read_dt_u32_be(path: &str) -> Option<u32> {
    let raw = std::fs::read(path).ok()?;
    (raw.len() == 4).then(|| u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_info_version() {
        // "info" magic, u32 len at 0x10, version string at 0x14.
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
        // Bad magic / short buffer are unparseable.
        assert!(parse_info_version(b"xxxx\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0").is_none());
        assert!(parse_info_version(b"info").is_none());
    }
}
