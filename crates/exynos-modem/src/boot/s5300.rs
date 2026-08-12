//! s5300-specific CP boot: brings the cold Exynos-5300 to ONLINE on the boot
//! node, as a recipe over the shared std_dl transport in super::common.
//!
//! Ported from modem/cbd-lite.c (RE'd from the vendor `cbd`).  The sequence:
//! build the handover, verify the image is an s5300, then HANDOVER_BLOCK_INFO +
//! POWER_ON + LOAD_CP_IMAGE (PBL) + START_CP_BOOTLOADER, then a std_dl download
//! of TOC/MAIN/VSS/APM (from modem.bin) + NV_NORM/NV_PROT (from the efs
//! partition) + REPLAY (rebuilt in-process) as stages 1..7, then a 0xa400 finish
//! and COMPLETE_NORMAL_BOOTUP.
//!
//! Upstream-ideal is kernel-driven boot via request_firmware (like MHI); kept in
//! userspace for now so the driver stays transport-only (see exynos-modem-daemon.md §1.2).

use std::fs::File;
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::Path;
use std::time::Duration;

use super::common::*;

const HANDOVER_SIZE: usize = 161; // sizeof(t_handover_block_info)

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
/// Per-device sections streamed from vendor files after the modem.bin sections
/// (hw-captured cbd order): NV_NORM then NV_PROT, read straight from the RO efs
/// partition.  REPLAY follows as stage 7 but is rebuilt in-process (build_replay),
/// not read from a file.
const NV_SECS: [(&str, &str); 2] = [
    ("NV_NORM", "/mnt/vendor/efs/nv_normal.bin"),
    ("NV_PROT", "/mnt/vendor/efs/nv_protected.bin"),
];

/// The CP's anti-rollback REPLAY archive.  cbd keeps it at this RO path already
/// padded to the TOC section size (0x80000); the daemon reads that copy and pads
/// it in memory, never writing to the RO vendor partition.
const REPLAY_PATH: &str = "/mnt/vendor/modem_userdata/replay_region.bin";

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

/// Confirm modem.bin is an s5300 image (its INFO version names the s5300) before
/// streaming the hardcoded s5300 section/stage layout at the CP.
fn verify_modem_is_s5300(img: &mut File, toc: &[u8]) -> io::Result<String> {
    let info =
        toc_find(toc, "INFO").ok_or_else(|| err("no INFO section -- unrecognised modem image"))?;
    let mut buf = vec![0u8; info.size as usize];
    img.seek(SeekFrom::Start(info.offset as u64))?;
    img.read_exact(&mut buf)
        .map_err(|_| err("INFO read fail"))?;
    let version = parse_info_version(&buf)
        .ok_or_else(|| err("INFO unparseable -- unrecognised modem image"))?;
    if !version_is_s5300(&version) {
        return Err(err(format!(
            "modem image is '{}', not an s5300 -- refusing to stream it",
            version
        )));
    }
    Ok(version)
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
    let diffs: Vec<usize> = (0..HANDOVER_SIZE)
        .filter(|&i| built[i] != baked[i])
        .collect();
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

/// Assemble the REPLAY payload the CP expects at stage 7: the on-disk
/// anti-rollback archive padded to the TOC section size, which is exactly what
/// cbd streams (it keeps replay_region.bin padded to 0x80000 via
/// `lseek size-1; write 1B`).  A missing archive yields an all-zero padded block
/// -- the same fallback cbd uses -- which the CP accepts (REPLAY carries no TOC
/// CRC).
fn build_replay(size: usize) -> io::Result<Vec<u8>> {
    let buf = match std::fs::read(REPLAY_PATH) {
        Ok(b) => b,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            eprintln!("boot: no {} -- using empty (padded) REPLAY", REPLAY_PATH);
            Vec::new()
        }
        Err(e) => return Err(err(format!("cannot read {}: {}", REPLAY_PATH, e))),
    };
    Ok(pad_replay(buf, size))
}

/// Pad (or clamp) the archive to exactly `size` bytes: cbd streams the
/// TOC-declared REPLAY length regardless of the on-disk file's own size.
fn pad_replay(mut buf: Vec<u8>, size: usize) -> Vec<u8> {
    buf.resize(size, 0);
    buf
}

/// Where the full crash records land; tmpfs -- diagnostics, not an archive.
const CRASH_RECORD_DIR: &str = "/tmp";

/// Extract the decoded ASCII JSON record from a raw srinfo read: "SRINFO\0\0"
/// magic (8 bytes) + a 12-byte header whose last u32 is the JSON length, then
/// the JSON itself at +0x14.
fn srinfo_json(buf: &[u8]) -> io::Result<&[u8]> {
    if buf.len() < 0x14 || &buf[..6] != b"SRINFO" {
        return Err(err("srinfo not decoded (no SRINFO magic)"));
    }
    let jlen = le32(&buf[0x10..]) as usize;
    if jlen == 0 || 0x14 + jlen > buf.len() {
        return Err(err(format!("srinfo JSON length {} out of range", jlen)));
    }
    Ok(&buf[0x14..0x14 + jlen])
}

/// Pull a string field's value out of the record without a JSON parser -- the
/// record is flat ASCII `"name":"value"` pairs, matching how cbd reads it.
fn json_field<'a>(json: &'a [u8], name: &str) -> Option<&'a str> {
    let json = std::str::from_utf8(json).ok()?;
    let pat = format!("\"{}\":\"", name);
    let val = &json[json.find(&pat)? + pat.len()..];
    Some(val[..val.find('"')?].trim_end())
}

/// Read the decoded crash record (IOCTL_GET_SRINFO), log its crash cause and
/// persist the full JSON -- crash cause, call stack, blackbox, dumppc -- to
/// /tmp/modem_crash_<unix ts>.json for offline analysis (e.g. call-stack
/// addresses vs modem.bin).
fn save_crash_record(fd: RawFd) -> io::Result<()> {
    let mut buf = vec![0u8; 64 * 1024];
    let n = get_srinfo(fd, &mut buf)?;
    let json = srinfo_json(&buf[..n])?;

    match json_field(json, "crash cause") {
        Some(cause) => eprintln!("boot: CP crash reason: {}", cause),
        None => eprintln!("boot: crash record has no crash-cause field"),
    }

    let ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let path = format!("{}/modem_crash_{}.json", CRASH_RECORD_DIR, ts);
    std::fs::write(&path, json)?;
    eprintln!("boot: crash record saved to {}", path);
    Ok(())
}

/// cbd's crash-reason path: dump-boot the crashed CP so its ROM minidump agent
/// decodes the crash record into srinfo, then read it back, log the cause and
/// persist the record.  Only reset(dump) + LOAD PBL + START -- no handover,
/// POWER_ON or section download, since those would clobber the crash record
/// before it is decoded.  The ~1 s settle matches cbd's wait between
/// CP_BOOTLOADER_END and GET_SRINFO.
fn dump_crash_reason(fd: RawFd, pbl: &[u8], load: u32) -> io::Result<()> {
    eprintln!("boot: dump-boot to decode the crash reason");
    cp_reset(fd, ResetMode::Dump)?;
    load_cp_image(fd, pbl, load)?;
    start_bootloader(fd, CP_BOOT_MODE_DUMP)?;
    std::thread::sleep(Duration::from_millis(1000));
    save_crash_record(fd)
}

fn boot(dev_path: &Path, reset: Option<ResetMode>, dump_reason: bool) -> io::Result<File> {
    // Build the handover first so a missing device input (imei/cpsha/plat id)
    // fails fast, before touching the 100 MB image.
    let ho = build_handover()?;
    eprintln!("boot: built handover block from runtime sources");
    check_handover_against_baked(&ho);

    let mut img =
        File::open(MODEM_PATH).map_err(|e| err(format!("cannot open {}: {}", MODEM_PATH, e)))?;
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
    img.read_exact(&mut pbl)
        .map_err(|_| err("BOOT read fail"))?;
    eprintln!(
        "boot: BOOT {:#x} bytes @ file {:#x}",
        boot.size, boot.offset
    );

    let mut dev = open_boot_dev(dev_path)?;
    let fd = dev.as_raw_fd();
    eprintln!("boot: opened {}", dev_path.display());

    if let Some(mode) = reset {
        // After a supervised crash (once, not on retries -- cbd dump-boots a
        // crash exactly once): dump-boot the CP so its ROM minidump agent
        // decodes the crash record into srinfo and the kernel logs the reason.
        // Best-effort -- on failure we still recover below.
        if dump_reason {
            if let Err(e) = dump_crash_reason(fd, &pbl, boot.load) {
                eprintln!(
                    "boot: crash-reason dump-boot failed: {} (recovering anyway)",
                    e
                );
            }
        }
        // A re-boot without a CP reset stalls the PBL download at boot_stage 0
        // (the crashed CP never re-enters its ROM download server).  Reset it
        // first, as cbd does before every POWER_RESET-path boot.
        eprintln!("boot: {:?}-resetting the CP before re-boot", mode);
        cp_reset(fd, mode)?;
    }

    stage_handover(fd, &ho);
    power_on(fd)?;
    load_cp_image(fd, &pbl, boot.load)?;
    start_bootloader(fd, CP_BOOT_MODE_NORMAL)?;

    // The cold CP now runs its SIT download server.  cbd streams 7 sections with
    // a sequential stage nibble 1..7, then a 0xa400 finish: TOC(1)/MAIN(2)/
    // VSS(3)/APM(4) from modem.bin, then NV_NORM(5)/NV_PROT(6)/REPLAY(7).
    let mut frame = vec![0u8; 12 + MSS];
    let toc0 = toc_entry(&toc, 0).1;
    dl_section(
        &mut dev,
        fd,
        &mut img,
        toc0.offset,
        toc0.size,
        1,
        0,
        &mut frame,
    )?;
    for (s, name) in IMAGE_SECS.iter().enumerate() {
        let e = toc_find(&toc, name).ok_or_else(|| err(format!("missing TOC section {}", name)))?;
        let crc = if s == 0 { e.crc } else { 0 }; // CRC-verify MAIN only
        dl_section(
            &mut dev,
            fd,
            &mut img,
            e.offset,
            e.size,
            2 + s as u32,
            crc,
            &mut frame,
        )?;
    }
    for (s, (toc_name, path)) in NV_SECS.iter().enumerate() {
        let e = toc_find(&toc, toc_name)
            .ok_or_else(|| err(format!("missing TOC section {}", toc_name)))?;
        let mut nv = File::open(path).map_err(|e| err(format!("cannot open {}: {}", path, e)))?;
        dl_section(
            &mut dev,
            fd,
            &mut nv,
            0,
            e.size,
            5 + s as u32,
            0,
            &mut frame,
        )?;
    }

    // REPLAY (stage 7): the anti-rollback archive, rebuilt in-process from the RO
    // vendor copy and streamed from memory (build_replay / REPLAY_PATH).
    let e = toc_find(&toc, "REPLAY").ok_or_else(|| err("missing TOC section REPLAY"))?;
    let mut replay = Cursor::new(build_replay(e.size as usize)?);
    dl_section(&mut dev, fd, &mut replay, 0, e.size, 7, 0, &mut frame)?;

    // IOCTL_REQ_SECURITY is a SHMEM-modem step; on our LINKDEV_PCIE s5300 cpif
    // never assigns ld->security_req so cbd never calls it -- the discrete CP
    // self-verifies in BL1 (RSA + anti-rollback) and via the per-section CRC.

    finish(&mut dev, fd)?;
    eprintln!("boot: images streamed");

    complete_bootup(fd)?;
    // The CP transitions to ONLINE on its own from here; no need to poll status.
    // (A future crash monitor can poll IOCTL_GET_CP_STATUS and reload on a fault.)
    eprintln!("boot: CP boot complete, holding boot fd");
    Ok(dev)
}

/// Boot the CP, then supervise it: on a crash, reset the CP (dump mode first so
/// the kernel surfaces the crash reason from srinfo, then a plain reset) and
/// re-boot.  This is cbd's crash-reload loop; on mainline the GEMS root cause is
/// answered by the oem channel, so recovery fires only on genuine faults.
pub fn run(dev: &Path) {
    // Reset policy (downstream modem_ctrl_s5100.c parity): None only for the
    // cold boot right after the RC probe's own reset; Warm after a supervised
    // crash (power_reset_dump_cp); Cold everywhere else -- a daemon restart
    // that finds the CP mid-boot, and every failed-boot retry (a warm wreset
    // of a non-crashed CP leaves the endpoint half-alive and the retry loop
    // never converges, hw-observed).  The crash-reason dump-boot runs once per
    // supervised crash -- not on failed-boot retries, where there is no fresh
    // crash record to decode.
    let mut reset: Option<ResetMode> = None;
    let mut crashed = false;

    // A daemon restart is not a fresh CP.  Adopt an already-ONLINE CP instead
    // of re-booting it -- a boot on a live CP stalls at boot_stage 0, and a
    // reset would drop the bearers for nothing; the oem/rfs threads are
    // already draining its channels.  Any other non-OFFLINE state (a daemon
    // killed mid-boot) gets the cold reset before the first boot.
    match open_boot_dev(dev) {
        Ok(held) => match get_cp_status(held.as_raw_fd()) {
            CP_STATE_ONLINE => {
                eprintln!("boot: CP already ONLINE -- adopting it (daemon restart)");
                crashed = supervise(&held);
                eprintln!("boot: CP down, re-booting");
                reset = Some(ResetMode::Warm);
            }
            CP_STATE_OFFLINE => {}
            st => {
                eprintln!("boot: CP in state {} at startup -- cold-resetting", st);
                reset = Some(ResetMode::Cold);
            }
        },
        Err(e) => eprintln!("boot: startup status probe failed: {}", e),
    }

    eprintln!("boot: booting s5300 CP on {}", dev.display());
    loop {
        match boot(dev, reset, crashed) {
            Ok(held) => {
                crashed = supervise(&held);
                eprintln!("boot: CP down, re-booting");
                drop(held);
                reset = Some(ResetMode::Warm);
            }
            Err(e) => {
                eprintln!("boot: FAILED: {}; retrying in 5s", e);
                crashed = false;
                std::thread::sleep(Duration::from_secs(5));
                reset = Some(ResetMode::Cold);
            }
        }
    }
}

/// Block until the CP crashes: wait for it to reach ONLINE, then for it to leave
/// ONLINE.  Returns early if it never reaches ONLINE (a silently failed boot).
/// True = a supervised crash (there is a crash record to decode).
fn supervise(held: &File) -> bool {
    let fd = held.as_raw_fd();
    let mut online = false;
    let mut waited = 0u32;
    loop {
        let st = get_cp_status(fd);
        if st == CP_STATE_ONLINE {
            if !online {
                online = true;
                eprintln!("boot: CP ONLINE, supervising for crashes");
            }
        } else if online {
            eprintln!("boot: CP left ONLINE (status {}) -- crash", st);
            return true;
        } else {
            waited += 1;
            if waited > 30 {
                eprintln!("boot: CP never reached ONLINE (status {}), re-booting", st);
                return false;
            }
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::boot::common::le32;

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
    fn srinfo_record_parses() {
        // Layout from a live capture (research/re/modem-crash-2026-07-11):
        // "SRINFO\0\0" + 12-byte header (last u32 = JSON len) + flat ASCII JSON.
        let json: &[u8] = br#"[{"time ":"1-0 0:0:0","crash cause":"pal_msg.c,PAL_QUEUE_FULL(LTERRC, LTEL2LTx, LteRrc) ","call stack":"14_0_0"},{"dumppc":"41E165B4_"}]"#;
        let mut buf = Vec::new();
        buf.extend_from_slice(b"SRINFO\0\0");
        buf.extend_from_slice(&[0u8; 8]);
        buf.extend_from_slice(&(json.len() as u32).to_le_bytes());
        buf.extend_from_slice(json);
        buf.extend_from_slice(&[0u8; 32]); // trailing region bytes

        let got = srinfo_json(&buf).unwrap();
        assert_eq!(got, json);
        // The cause comes out whitespace-trimmed (the record pads it).
        assert_eq!(
            json_field(got, "crash cause"),
            Some("pal_msg.c,PAL_QUEUE_FULL(LTERRC, LTEL2LTx, LteRrc)")
        );
        assert_eq!(json_field(got, "dumppc"), Some("41E165B4_"));
        assert_eq!(json_field(got, "nope"), None);
        // Undecoded (no magic) and truncated records are rejected.
        assert!(srinfo_json(b"\x8a\x52\xcd\x30 encoded garbage").is_err());
        assert!(srinfo_json(&buf[..0x14 + json.len() - 1]).is_err());
    }

    #[test]
    fn replay_padded_and_clamped_to_toc_size() {
        // A short archive is zero-padded up to the TOC size...
        assert_eq!(pad_replay(vec![1, 2, 3], 8), vec![1, 2, 3, 0, 0, 0, 0, 0]);
        // ...an oversized one is clamped down to it...
        assert_eq!(pad_replay(vec![9; 12], 8), vec![9; 8]);
        // ...and a missing (empty) archive becomes an all-zero block.
        assert_eq!(pad_replay(Vec::new(), 4), vec![0, 0, 0, 0]);
    }

    #[test]
    fn model_token_gates_generation() {
        assert!(version_is_s5300("g5300t-251202-260127-B-14784800"));
        // A different generation is rejected...
        assert!(!version_is_s5300("g5400t-251202-260127-B-14784800"));
        assert!(!version_is_s5300("g5123-000"));
        // ...and a build number that merely contains 5300 does not false-accept
        // (only the model token before the first '-' is checked).
        assert!(!version_is_s5300("g5124-53000000"));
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
