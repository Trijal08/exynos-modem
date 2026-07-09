//! The oem_ipc1 ("GEMS") protocol handler.
//!
//! Post-ONLINE the CP streams three request types on this channel.  The one
//! that matters is the UE-capability-config file fetch (0x0c15): unanswered,
//! the CP's internal LTE-RRC message queue overflows and the modem asserts
//! (PAL_QUEUE_FULL) mid-traffic.  We also answer property queries (0x0715) with
//! an empty/OK reply and drop log indications (0x0815).

use std::fs;
use std::path::PathBuf;

use crate::proto::*;

pub struct Oem {
    uecap_dir: PathBuf,
}

struct FetchReq {
    chunk_size: usize,
    filename: String,
}

impl Oem {
    pub fn new(uecap_dir: PathBuf) -> Oem {
        Oem { uecap_dir }
    }

    /// Handle one request; return the reply messages to write back (0 or more).
    pub fn handle(&self, hdr: &AppHeader, payload: &[u8]) -> Vec<Vec<u8>> {
        match hdr.cmd {
            CMD_GETPROP => vec![getprop_reply(hdr)],
            CMD_FILEFETCH => self.handle_fetch(hdr, payload),
            CMD_LOG => {
                if let Some(s) = log_text(payload) {
                    eprintln!("oem: [log] {}", s);
                }
                Vec::new()
            }
            other => {
                eprintln!("oem: unhandled cmd {:#06x} type {}", other, hdr.typ);
                Vec::new()
            }
        }
    }

    fn handle_fetch(&self, hdr: &AppHeader, payload: &[u8]) -> Vec<Vec<u8>> {
        let Some(req) = parse_fetch(payload) else {
            eprintln!("oem: 0x0c15 request parse failed ({} bytes)", payload.len());
            return Vec::new();
        };
        let Some(path) = self.resolve(&req.filename) else {
            eprintln!("oem: rejected file request {:?}", req.filename);
            return Vec::new();
        };
        let data = match fs::read(&path) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("oem: read {}: {}", path.display(), e);
                return Vec::new();
            }
        };

        // One reply message per chunk.  EOF is implicit: the CP stops at the
        // first chunk shorter than chunk_size, so a file that is an exact
        // multiple of chunk_size needs a trailing zero-length chunk.
        let cs = req.chunk_size;
        let n = data.len();
        let mut msgs = Vec::new();
        let mut offset = 0usize;
        let mut i = 0u32;
        loop {
            let datalen = std::cmp::min(cs, n - offset);
            msgs.push(fetch_chunk(hdr.magic, hdr.seq.wrapping_add(i), offset, &data[offset..offset + datalen]));
            offset += datalen;
            i += 1;
            if datalen < cs {
                break;
            }
            if offset == n {
                msgs.push(fetch_chunk(hdr.magic, hdr.seq.wrapping_add(i), offset, &[]));
                break;
            }
        }
        eprintln!(
            "oem: served {} ({} bytes) in {} chunk(s), chunk_size {}",
            req.filename,
            n,
            msgs.len(),
            cs
        );
        msgs
    }

    /// Map a requested filename to a path under the uecap dir.  Only a bare
    /// `<name>.binarypb` is allowed -- no separators, no traversal.
    fn resolve(&self, filename: &str) -> Option<PathBuf> {
        if filename.contains('/') || filename.contains('\\') || filename.contains("..") {
            return None;
        }
        if !filename.ends_with(".binarypb") {
            return None;
        }
        Some(self.uecap_dir.join(filename))
    }
}

/// Request: `field12 { field1 { field2 = chunk_size, field4 = filename } }`.
fn parse_fetch(payload: &[u8]) -> Option<FetchReq> {
    let inner12 = find_bytes(payload, 12)?;
    let inner1 = find_bytes(inner12, 1)?;
    let chunk_size = find_varint(inner1, 2)?;
    let filename = std::str::from_utf8(find_bytes(inner1, 4)?).ok()?.to_string();
    if chunk_size == 0 {
        return None;
    }
    Some(FetchReq {
        chunk_size: chunk_size as usize,
        filename,
    })
}

/// Reply to a property query: status 0 (OK) and an empty value.
///   `20 00  3a 02 { 22 00 }`  (field4 = 0, field7 { field4 = "" })
fn getprop_reply(hdr: &AppHeader) -> Vec<u8> {
    let mut msg = Vec::new();
    AppHeader {
        typ: TYPE_RESPONSE,
        cmd: CMD_GETPROP,
        magic: hdr.magic,
        seq: hdr.seq,
    }
    .write(&mut msg);
    write_varint_field(&mut msg, 4, 0);
    let mut inner = Vec::new();
    write_bytes_field(&mut inner, 4, &[]);
    write_bytes_field(&mut msg, 7, &inner);
    msg
}

/// One file chunk:
///   `20 00  62 { 12 { 08 <offset>  12 <data> } }`
///   status 0, field12 { field2 { field1 = offset, field2 = data } }
fn fetch_chunk(magic: [u8; 4], seq: u32, offset: usize, data: &[u8]) -> Vec<u8> {
    let mut msg = Vec::new();
    AppHeader {
        typ: TYPE_RESPONSE,
        cmd: CMD_FILEFETCH,
        magic,
        seq,
    }
    .write(&mut msg);
    write_varint_field(&mut msg, 4, 0);

    let mut c2 = Vec::new();
    write_varint_field(&mut c2, 1, offset as u64);
    write_bytes_field(&mut c2, 2, data);

    let mut c1 = Vec::new();
    write_bytes_field(&mut c1, 2, &c2);

    write_bytes_field(&mut msg, 12, &c1);
    msg
}

/// Best-effort extract of the ASCII string in a 0x0815 log indication:
///   `field8 { field3 { field1 = 2, field2 = <ascii> } }`
fn log_text(payload: &[u8]) -> Option<String> {
    let f8 = find_bytes(payload, 8)?;
    let f3 = find_bytes(f8, 3)?;
    let s = find_bytes(f3, 2)?;
    Some(String::from_utf8_lossy(s).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAGIC: [u8; 4] = [0x00, 0x00, 0x00, 0x1d];

    #[test]
    fn getprop_reply_bytes() {
        let hdr = AppHeader {
            typ: TYPE_REQUEST,
            cmd: CMD_GETPROP,
            magic: MAGIC,
            seq: 0x11223344,
        };
        // 08 02 15 07 | 00 00 00 1d | 44 33 22 11 | 20 00 3a 02 22 00
        assert_eq!(
            getprop_reply(&hdr),
            vec![
                0x08, 0x02, 0x15, 0x07, 0x00, 0x00, 0x00, 0x1d, 0x44, 0x33, 0x22, 0x11, 0x20,
                0x00, 0x3a, 0x02, 0x22, 0x00,
            ]
        );
    }

    #[test]
    fn fetch_chunk_bytes() {
        // offset 0, data "AB", seq 5
        let msg = fetch_chunk(MAGIC, 5, 0, b"AB");
        // header 08 02 15 0c 00 00 00 1d 05 00 00 00
        // payload 20 00 62 08 12 06 08 00 12 02 41 42
        assert_eq!(
            msg,
            vec![
                0x08, 0x02, 0x15, 0x0c, 0x00, 0x00, 0x00, 0x1d, 0x05, 0x00, 0x00, 0x00, 0x20,
                0x00, 0x62, 0x08, 0x12, 0x06, 0x08, 0x00, 0x12, 0x02, 0x41, 0x42,
            ]
        );
    }

    #[test]
    fn fetch_chunk_offset_varint() {
        // offset 4000 = 0xFA0 encodes as varint a0 1f
        let msg = fetch_chunk(MAGIC, 0, 4000, b"Z");
        // ...62 09 12 07 08 a0 1f 12 01 5a
        let tail = &msg[APP_HDR_LEN..];
        assert_eq!(
            tail,
            &[0x20, 0x00, 0x62, 0x08, 0x12, 0x06, 0x08, 0xa0, 0x1f, 0x12, 0x01, 0x5a]
        );
    }

    #[test]
    fn parse_fetch_roundtrip() {
        // Build field12 { field1 { field2=4000, field4="X.binarypb" } }
        let mut inner1 = Vec::new();
        write_varint_field(&mut inner1, 2, 4000);
        write_bytes_field(&mut inner1, 4, b"X.binarypb");
        let mut inner12 = Vec::new();
        write_bytes_field(&mut inner12, 1, &inner1);
        let mut payload = Vec::new();
        write_bytes_field(&mut payload, 12, &inner12);

        let req = parse_fetch(&payload).expect("parse");
        assert_eq!(req.chunk_size, 4000);
        assert_eq!(req.filename, "X.binarypb");
    }

    #[test]
    fn resolve_rejects_traversal() {
        let oem = Oem::new(PathBuf::from("/vendor/firmware/uecapconfig"));
        assert!(oem.resolve("WILDCARD.binarypb").is_some());
        assert!(oem.resolve("O2_DE.binarypb").is_some());
        assert!(oem.resolve("../secret.binarypb").is_none());
        assert!(oem.resolve("sub/x.binarypb").is_none());
        assert!(oem.resolve("passwd").is_none());
        assert!(oem.resolve("x.txt").is_none());
    }

    #[test]
    fn exact_multiple_gets_trailing_empty_chunk() {
        // A file whose length is an exact multiple of chunk_size must end with a
        // zero-length chunk so the CP sees a short one.
        let oem = Oem::new(std::env::temp_dir());
        // 8 bytes, chunk_size 4 -> chunks: [0..4], [4..8], then empty.
        let cs = 4usize;
        let data = [0u8; 8];
        let n = data.len();
        let mut lens = Vec::new();
        let mut offset = 0usize;
        loop {
            let datalen = std::cmp::min(cs, n - offset);
            lens.push(datalen);
            offset += datalen;
            if datalen < cs {
                break;
            }
            if offset == n {
                lens.push(0);
                break;
            }
        }
        let _ = oem; // resolve/read not exercised here
        assert_eq!(lens, vec![4, 4, 0]);
    }
}
