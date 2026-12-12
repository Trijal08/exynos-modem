//! Remote File System server for the s5300 RFS port.
//!
//! Answers the modem's file requests: it read-serves the carrier config the CP
//! pulls after attach (/vendor/firmware/carrierconfig, path-whitelisted like
//! downstream rfsd) so SETUP_DATA_CALL stops failing with "no carrier config",
//! and it serves the NV images.
//!
//! NV writes used to go to tmpfs on the reasoning that the CP recompiles NV
//! every cold boot, so a volatile sink was "functionally correct". Hardware says
//! otherwise: the image the CP writes back is not the one it read -- 482,808
//! bytes against the factory 524,288, a declared-length field 22 bytes shorter,
//! and whole regions rewritten including one where the factory copy holds
//! readable APN strings. That is state, not a re-emission. So writes persist
//! now, and reads prefer our copy over the factory original (see store.rs).
//!
//! Wire framing (docs/subsystems/modem/reference/rfs-protocol.md, RE'd from downstream rfsd):
//!   u16 cmd @0, u16 token @2, u32 len @4 (payload bytes), then payload.
//! The kernel wraps/strips the 12-byte EXYNOS link header; we speak bare frames.
//! Ported from modem/rfs-server.c (freestanding C).

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::store::{Kind, Store};

const RFS_READ: u16 = 0x0001;
const RFS_WRITE: u16 = 0x0002;
const RFS_OP_STATUS: u16 = 0x0003;
const RFS_OPEN: u16 = 0x0004;
const RFS_CLOSE: u16 = 0x0005;
const RFS_IO_REQUEST: u16 = 0x0006;
const RFS_OPEN_FID: u16 = 0x0007;

const CHUNK: usize = 2012; // downstream rfsd's chunk size
const FRAME_MAX: usize = 4096;
const IO_READ: u32 = 1;
const IO_WRITE: u32 = 2;

fn le16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// NV files served read-only from the factory efs mount (init mounts it ro).
/// The NV image an RFS file id names.
fn nv_name(fid: u32) -> Option<&'static str> {
    match fid {
        1 => Some("nv_normal.bin"),
        2 => Some("nv_protected.bin"),
        3 => Some("nv_user.bin"),
        _ => None,
    }
}

/// Where a re-rooted carrier config may live, most specific first: the path the
/// firmware package installs to, then a bare staging directory.
const CC_ROOTS: &[&str] = &[
    "/lib/firmware/google/s5400/carrierconfig",
    "/carrierconfig",
];

/// Resolve + open an OPEN(path) request read-only, honouring the whitelist.
fn open_path(path: &str) -> Option<File> {
    if !path.contains("carrierconfig") && !path.contains("confpack") {
        eprintln!("rfs: reject (not whitelisted): {}", path);
        return None;
    }
    if let Ok(f) = File::open(path) {
        return Some(f);
    }
    // The CP asks for whatever path the AP named in CARRIER_CONFIG_MANIFEST, so
    // the open above is the normal case. A CP that instead fell back to the
    // built-in Android location is re-rooted: there is no /vendor on a mainline
    // rootfs, and refusing it would leave the CP with no carrier policy at all.
    const CCPATH: &str = "/vendor/firmware/carrierconfig";
    if let Some(rest) = path.strip_prefix(CCPATH) {
        for root in CC_ROOTS {
            if let Ok(f) = File::open(format!("{}{}", root, rest)) {
                return Some(f);
            }
        }
    }
    None
}

#[derive(Default)]
struct Fent {
    fd: Option<File>,  // open file (read source)
    wfd: Option<File>, // tmpfs write sink
    size: i64,         // file size reported at OPEN
    roff: i64,         // read cursor
    rremain: i64,      // bytes left to serve for the active read
    woff: i64,         // write cursor
    wremain: i64,      // bytes left to sink for the active write
    token: u16,        // active IO_REQUEST token, echoed in chunks
}

struct Rfs {
    dev: File,
    store: Store,
    verbose: bool,
    // FIDs are CP-assigned handles, not bounded slot numbers. They continue
    // increasing across carrier reloads; Saily requested fid 40 on hardware.
    // Track only open handles so a large/sparse ID does not allocate a vector.
    files: HashMap<u32, Fent>,
    txbuf: Vec<u8>,
}

impl Rfs {
    fn new(dev: File, store: Store, verbose: bool) -> Rfs {
        Rfs {
            dev,
            store,
            verbose,
            files: HashMap::new(),
            txbuf: vec![0u8; 0x14 + CHUNK + 8],
        }
    }

    /// Best-effort write to the port; a dead fd surfaces on the next read and
    /// triggers a reconnect (matches the freestanding server, which ignores
    /// write returns).
    fn send(&mut self, buf: &[u8]) {
        let _ = self.dev.write_all(buf);
    }

    fn op_status(&mut self, token: u16, fid: u32, extra: u32) {
        let mut r = [0u8; 20];
        r[0..2].copy_from_slice(&RFS_OP_STATUS.to_le_bytes());
        r[2..4].copy_from_slice(&token.to_le_bytes());
        r[4..8].copy_from_slice(&12u32.to_le_bytes()); // payload = status + fid + extra
        r[8..12].copy_from_slice(&0u32.to_le_bytes()); // status 0 = success
        r[12..16].copy_from_slice(&fid.to_le_bytes());
        r[16..20].copy_from_slice(&extra.to_le_bytes()); // OPEN: file size; else 0
        self.send(&r);
    }

    /// Send the next READ_RESP chunk for fid, or an OP_STATUS when done.
    fn read_step(&mut self, fid: u32) {
        let e = self.files.get_mut(&fid).unwrap();
        let clen = e.rremain.min(CHUNK as i64);
        if clen <= 0 || e.fd.is_none() {
            let token = e.token;
            self.op_status(token, fid, 0);
            return;
        }
        let roff = e.roff;
        let token = e.token;
        let f = e.fd.as_mut().unwrap();
        let n = match f
            .seek(SeekFrom::Start(roff as u64))
            .and_then(|_| f.read(&mut self.txbuf[0x14..0x14 + clen as usize]))
        {
            Ok(n) if n > 0 => n,
            _ => {
                self.op_status(token, fid, 0);
                return;
            }
        };
        self.txbuf[0..2].copy_from_slice(&RFS_READ.to_le_bytes());
        self.txbuf[2..4].copy_from_slice(&token.to_le_bytes());
        self.txbuf[4..8].copy_from_slice(&(12 + n as u32).to_le_bytes());
        self.txbuf[8..12].copy_from_slice(&fid.to_le_bytes());
        self.txbuf[12..16].copy_from_slice(&(roff as u32).to_le_bytes());
        self.txbuf[16..20].copy_from_slice(&(n as u32).to_le_bytes());
        let end = 0x14 + n;
        let frame = self.txbuf[..end].to_vec();
        self.send(&frame);
        if self.verbose {
            eprintln!("rfs:   >> READ_RESP off={} clen={}", roff, n);
        }
        let e = self.files.get_mut(&fid).unwrap();
        e.roff += n as i64;
        e.rremain -= n as i64;
    }

    /// Ask the modem for the next write chunk for fid.
    fn write_req(&mut self, fid: u32) {
        let e = &self.files[&fid];
        let clen = e.wremain.min(CHUNK as i64) as u32;
        let token = e.token;
        let woff = e.woff as u32;
        let mut r = [0u8; 20];
        r[0..2].copy_from_slice(&RFS_WRITE.to_le_bytes());
        r[2..4].copy_from_slice(&token.to_le_bytes());
        r[4..8].copy_from_slice(&12u32.to_le_bytes());
        r[8..12].copy_from_slice(&fid.to_le_bytes());
        r[12..16].copy_from_slice(&woff.to_le_bytes());
        r[16..20].copy_from_slice(&clen.to_le_bytes());
        self.send(&r);
    }

    fn open_fid(&mut self, fid: u32) {
        // Our copy if the CP has ever written one, else the factory image.
        let src = nv_name(fid)
            .and_then(|n| self.store.read_path(Kind::Efs, n))
            .and_then(|p| File::open(p).ok());
        let size = file_size(&src);
        self.files.insert(
            fid,
            Fent {
                fd: src,
                size,
                ..Fent::default()
            },
        );
    }

    fn handle(&mut self, f: &[u8]) {
        let n = f.len();
        let cmd = le16(f);
        let token = le16(&f[2..]);
        if self.verbose {
            eprintln!("rfs:   << rx cmd={:#x} token={:#x} n={}", cmd, token, n);
        }

        match cmd {
            RFS_OPEN => {
                // 4: open a path read-only
                if n < 0x10 {
                    return;
                }
                let fid = le32(&f[8..]);
                let mut plen = le32(&f[0xc..]) as usize;
                if 0x10 + plen > n {
                    plen = n - 0x10;
                }
                let path = String::from_utf8_lossy(&f[0x10..0x10 + plen]).into_owned();
                let src = open_path(&path);
                let size = file_size(&src);
                let served = src.is_some();
                self.files.insert(
                    fid,
                    Fent {
                        fd: src,
                        size,
                        ..Fent::default()
                    },
                );
                eprintln!(
                    "rfs: OPEN fid={} size={} {} {}",
                    fid,
                    size,
                    if served { "(served)" } else { "(NOT FOUND)" },
                    path
                );
                self.op_status(token, fid, size as u32);
            }
            RFS_OPEN_FID => {
                // 7: open an NV file by id
                if n < 0xc {
                    return;
                }
                let fid = le32(&f[8..]);
                self.open_fid(fid);
                let size = self.files[&fid].size;
                if self.verbose {
                    eprintln!("rfs: OPEN_FID fid={} size={}", fid, size);
                }
                self.op_status(token, fid, size as u32);
            }
            RFS_IO_REQUEST => {
                // 6: start a read or write
                if n < 0x18 {
                    return;
                }
                let fid = le32(&f[8..]);
                let off = le32(&f[0xc..]);
                let iolen = le32(&f[0x10..]);
                let iotype = le32(&f[0x14..]);
                if self.verbose {
                    eprintln!(
                        "rfs:   IO_REQ fid={} off={} len={} type={}",
                        fid, off, iolen, iotype
                    );
                }
                // NV files (1/2/3) are implicitly open in downstream rfsd, so
                // the CP may IO_REQUEST them without a preceding OPEN_FID.  Open
                // on demand (read source = factory RO nv_*.bin).
                if !self.files.contains_key(&fid) && nv_name(fid).is_some() {
                    self.open_fid(fid);
                }
                // Never leave a CP request unanswered: a silently dropped
                // IO_REQUEST makes the CP wait/time out and can stall its IPC
                // (seen blocking the SIT control channel).
                if !self.files.contains_key(&fid) {
                    eprintln!("rfs:   unopened fid -> OP_STATUS");
                    self.op_status(token, fid, 0);
                    return;
                }
                self.files.get_mut(&fid).unwrap().token = token;
                if iotype == IO_READ {
                    let e = self.files.get_mut(&fid).unwrap();
                    e.roff = off as i64;
                    e.rremain = iolen as i64;
                    if self.verbose {
                        eprintln!("rfs: IO read fid={} len={}", fid, iolen);
                    }
                    self.read_step(fid);
                } else if iotype == IO_WRITE {
                    // Into a .part; RFS_CLOSE renames it over our copy, so an
                    // interrupted write is never served back to the CP.
                    //
                    // Seeded with the image we would serve, because the CP
                    // writes the region it changed and not a whole file: it
                    // sends the first 99 KiB of a 512 KiB nv_normal, at offset
                    // 0, and the rest of the image has to survive. Truncating
                    // here produced a 99 KiB file that is not a valid NV image
                    // at all -- same header, missing four fifths of its body --
                    // so nothing the CP ever wrote could be given back to it.
                    let part = nv_name(fid).and_then(|n| self.store.part(Kind::Efs, n).ok());
                    if let (Some(p), Some(name)) = (part.as_ref(), nv_name(fid)) {
                        match self.store.read_path(Kind::Efs, name) {
                            Some(src) => {
                                if let Err(e) = std::fs::copy(&src, p) {
                                    eprintln!(
                                        "rfs: cannot seed the write sink from {}: {}",
                                        src.display(),
                                        e
                                    );
                                }
                            }
                            // No image to preserve: a first write lands on its
                            // own, which is what the old behaviour always did.
                            None => {}
                        }
                    }
                    let sink = part.as_ref().and_then(|p| {
                        OpenOptions::new().write(true).create(true).open(p).ok()
                    });
                    match sink.as_ref() {
                        // The CP names the offset it is writing at; honour it.
                        Some(f) => {
                            use std::io::Seek;
                            let mut f = f;
                            if let Err(e) = (&mut f).seek(std::io::SeekFrom::Start(off as u64)) {
                                eprintln!("rfs: cannot seek the write sink to {}: {}", off, e);
                            }
                        }
                        None => eprintln!("rfs: cannot open a write sink for fid={}", fid),
                    }
                    let e = self.files.get_mut(&fid).unwrap();
                    e.wfd = sink;
                    e.woff = off as i64;
                    e.wremain = iolen as i64;
                    if self.verbose {
                        eprintln!("rfs: IO write fid={} len={}", fid, iolen);
                    }
                    self.write_req(fid);
                } else {
                    self.op_status(token, fid, 0);
                }
            }
            RFS_READ => {
                // 1: modem ack -> next chunk
                if n < 0x10 {
                    return;
                }
                let fid = le32(&f[0xc..]);
                if !self.files.contains_key(&fid) {
                    return;
                }
                if self.files[&fid].rremain > 0 {
                    self.read_step(fid);
                } else {
                    let token = self.files[&fid].token;
                    self.op_status(token, fid, 0);
                }
            }
            RFS_WRITE => {
                // 2: modem data -> sink it
                if n < 0x14 {
                    return;
                }
                let fid = le32(&f[0xc..]);
                if !self.files.contains_key(&fid) {
                    return;
                }
                let mut clen = le32(&f[0x10..]) as usize;
                if 0x14 + clen > n {
                    clen = n - 0x14;
                }
                let e = self.files.get_mut(&fid).unwrap();
                if let Some(w) = e.wfd.as_mut() {
                    let _ = w.write_all(&f[0x14..0x14 + clen]);
                }
                e.woff += clen as i64;
                e.wremain -= clen as i64;
                if e.wremain > 0 {
                    self.write_req(fid);
                } else {
                    let woff = e.woff;
                    let token = e.token;
                    // Closing the sink flushes it before the rename below.
                    e.wfd = None;
                    // Publish here, not at RFS_CLOSE: the NV files are
                    // implicitly open in downstream rfsd and the CP never
                    // closes them, so a transfer ending is the only signal
                    // that the image is complete. (It closed on CLOSE first,
                    // and the .part files simply accumulated.)
                    match nv_name(fid) {
                        Some(name) => match self.store.commit(Kind::Efs, name) {
                            Ok(path) => eprintln!(
                                "rfs:   write done fid={} ({} bytes) -> {}",
                                fid,
                                woff,
                                path.display()
                            ),
                            Err(e) => eprintln!(
                                "rfs:   write done fid={} ({} bytes) but commit failed: {}",
                                fid, woff, e
                            ),
                        },
                        None => eprintln!("rfs:   write done fid={} ({} bytes)", fid, woff),
                    }
                    self.op_status(token, fid, 0);
                }
            }
            RFS_CLOSE => {
                // 5: close + ack
                if n < 0xc {
                    return;
                }
                let fid = le32(&f[8..]);
                self.files.remove(&fid);
                self.op_status(token, fid, 0);
            }
            RFS_OP_STATUS => {} // 3: modem ack -- consume
            _ => eprintln!("rfs: unknown cmd={}", cmd),
        }
    }
}

fn file_size(f: &Option<File>) -> i64 {
    match f {
        Some(f) => f.metadata().map(|m| m.len() as i64).unwrap_or(0),
        None => 0,
    }
}

/// poll(POLLIN, ms): >0 revents, 0 timeout, <0 error.
fn poll_in(fd: std::os::unix::io::RawFd, ms: i32) -> i32 {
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

/// Serve the RFS port forever, reopening on error (fresh CP => fresh fid table).
/// Serve the RFS port -- in practice, stand by on it.
///
/// The kernel driver answers RFS itself: the `S5XXX_CH_RFS` arm of its rx path
/// hands every frame that fits one ring slot to its own in-kernel server and
/// sets `port = NULL`, so only an oversized frame ever reaches user space, and
/// none has been seen. An idle server here is therefore the normal state and
/// not a fault.
///
/// It is kept whole rather than deleted for two reasons. The in-kernel server
/// cannot implement the write half at all -- drivers do not write files, so the
/// CP's NV writes are acked and dropped today -- and a mainline driver wants
/// this protocol in user space regardless: carrier config is a rootfs tree the
/// kernel's own documentation says only user space can know is ready
/// (`Documentation/driver-api/firmware/direct-fs-lookup.rst`). When the driver
/// stops answering, this is what answers.
///
/// Until then it says so at startup. Claiming to serve reads like the carrier
/// config is arriving here, which cost a long day of debugging exactly once.
pub fn run(dev: &Path, state_dir: PathBuf, verbose: bool) {
    eprintln!(
        "rfs: standing by on {} (the kernel driver answers RFS; only frames too \
         large for one ring slot reach here)",
        dev.display()
    );
    loop {
        match OpenOptions::new().read(true).write(true).open(dev) {
            Ok(f) => serve(Rfs::new(f, Store::new(state_dir.clone()), verbose)),
            Err(e) => eprintln!("rfs: {}: {}, retrying", dev.display(), e),
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

fn serve(mut rfs: Rfs) {
    let fd = rfs.dev.as_raw_fd();
    let mut frame = vec![0u8; FRAME_MAX];
    loop {
        let r = poll_in(fd, 5000);
        if r < 0 {
            break;
        }
        if r == 0 {
            continue;
        }
        match rfs.dev.read(&mut frame) {
            Ok(0) => break,
            Ok(got) if got >= 8 => rfs.handle(&frame[..got]),
            Ok(_) => {} // short frame, ignore
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Kind;

    fn frame(cmd: u16, token: u16, body: &[u8]) -> Vec<u8> {
        let mut f = Vec::new();
        f.extend(cmd.to_le_bytes());
        f.extend(token.to_le_bytes());
        f.extend((body.len() as u32).to_le_bytes());
        f.extend(body);
        f
    }

    #[test]
    fn carrier_reads_accept_large_fids_and_close_them() {
        use std::os::fd::OwnedFd;
        use std::os::unix::net::UnixStream;

        fn receive(peer: &mut UnixStream) -> Vec<u8> {
            let mut header = [0; 8];
            peer.read_exact(&mut header).unwrap();
            let mut response = header.to_vec();
            response.resize(8 + le32(&header[4..]) as usize, 0);
            peer.read_exact(&mut response[8..]).unwrap();
            response
        }

        let root = std::env::temp_dir().join(format!("rfs-large-fids-{}", std::process::id()));
        std::fs::create_dir_all(root.join("carrierconfig")).unwrap();
        let path = root.join("carrierconfig/fixture");
        let contents: Vec<u8> = (0..CHUNK + 37).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &contents).unwrap();
        let (local, mut peer) = UnixStream::pair().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let dev: OwnedFd = local.into();
        let mut rfs = Rfs::new(dev.into(), Store::new(root.clone()), false);

        // Include the old boundary, the observed failure, and a sparse u32 ID.
        for fid in [31u32, 32, 40, u32::MAX] {
            let path_bytes = path.to_str().unwrap().as_bytes();
            let mut body = fid.to_le_bytes().to_vec();
            body.extend((path_bytes.len() as u32).to_le_bytes());
            body.extend(path_bytes);
            rfs.handle(&frame(RFS_OPEN, 1, &body));
            let opened = receive(&mut peer);
            assert_eq!(
                opened,
                frame(
                    RFS_OP_STATUS,
                    1,
                    &[
                        0u32.to_le_bytes(),
                        fid.to_le_bytes(),
                        (contents.len() as u32).to_le_bytes()
                    ]
                    .concat()
                )
            );

            let request = [fid, 0, contents.len() as u32, IO_READ]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect::<Vec<_>>();
            rfs.handle(&frame(RFS_IO_REQUEST, 2, &request));
            let mut got: Vec<u8> = Vec::new();
            loop {
                let response = receive(&mut peer);
                assert_eq!(le16(&response[2..]), 2);
                if le16(&response) == RFS_OP_STATUS {
                    assert_eq!(le32(&response[8..]), 0);
                    assert_eq!(le32(&response[12..]), fid);
                    break;
                }
                assert_eq!(le16(&response), RFS_READ);
                assert_eq!(le32(&response[8..]), fid);
                assert_eq!(le32(&response[12..]) as usize, got.len());
                assert_eq!(le32(&response[16..]) as usize, response.len() - 20);
                got.extend(&response[20..]);
                rfs.handle(&frame(
                    RFS_READ,
                    2,
                    &[0u32.to_le_bytes(), fid.to_le_bytes()].concat(),
                ));
            }
            assert_eq!(got, contents);
            rfs.handle(&frame(RFS_CLOSE, 3, &fid.to_le_bytes()));
            assert_eq!(
                receive(&mut peer),
                frame(
                    RFS_OP_STATUS,
                    3,
                    &[0u32.to_le_bytes(), fid.to_le_bytes(), 0u32.to_le_bytes()].concat()
                )
            );
            assert!(rfs.files.is_empty());
        }
        std::fs::remove_dir_all(root).unwrap();
    }

    /// The CP never closes the NV files -- they are implicitly open in
    /// downstream rfsd -- so a completed transfer is the only signal that the
    /// image is whole. Committing on RFS_CLOSE instead left .part files piling
    /// up on the device while the CP's NV was silently discarded, exactly the
    /// bug this whole change set exists to fix.
    #[test]
    fn a_write_is_committed_without_any_close() {
        let root = std::env::temp_dir().join(format!("rfstest{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let dev = std::fs::File::create(root.with_extension("dev")).unwrap();
        let mut rfs = Rfs::new(dev, Store::new(root.clone()), false);

        // IO_REQUEST: fid 1, offset 0, 4 bytes, type WRITE.
        let mut body = Vec::new();
        body.extend(1u32.to_le_bytes()); // fid
        body.extend(0u32.to_le_bytes()); // off
        body.extend(4u32.to_le_bytes()); // len
        body.extend(IO_WRITE.to_le_bytes());
        rfs.handle(&frame(RFS_IO_REQUEST, 7, &body));

        // RFS_WRITE carries fid at 0xc and the chunk length at 0x10.
        let mut w = Vec::new();
        w.extend(0u32.to_le_bytes()); // pad to 0xc
        w.extend(1u32.to_le_bytes()); // fid
        w.extend(4u32.to_le_bytes()); // clen
        w.extend(b"NVNV");
        rfs.handle(&frame(RFS_WRITE, 7, &w));

        let store = Store::new(root.clone());
        let path = store
            .read_path(Kind::Efs, "nv_normal.bin")
            .expect("committed without a CLOSE");
        assert_eq!(std::fs::read(&path).unwrap(), b"NVNV");
        assert!(
            !store.part(Kind::Efs, "nv_normal.bin").unwrap().exists(),
            "the .part must be consumed by the rename"
        );
        std::fs::remove_dir_all(&root).ok();
        std::fs::remove_file(root.with_extension("dev")).ok();
    }
}
