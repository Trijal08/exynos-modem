//! The oem_ipc1 ("GEMS") wire format: the 12-byte app header plus the minimal
//! protobuf needed to parse requests and build replies.
//!
//! Every message on /dev/umts_oem1 is a 12-byte app header followed by a
//! protobuf payload.  The kernel strips/adds the 12-byte EXYNOS link header, so
//! these bytes are exactly what we read and write on the chardev.

pub const CMD_GETPROP: u16 = 0x0715; // CP asks the AP for an Android property
pub const CMD_FILEFETCH: u16 = 0x0c15; // CP fetches a UE-capability-config file
pub const CMD_LOG: u16 = 0x0815; // CP telemetry/log indication (no reply)

#[allow(dead_code)] // documents the wire type; used in tests
pub const TYPE_REQUEST: u8 = 0x01; // CP -> AP
pub const TYPE_RESPONSE: u8 = 0x02; // AP -> CP
#[allow(dead_code)] // documents the wire type
pub const TYPE_INDICATION: u8 = 0x03; // CP -> AP, no reply

pub const APP_HDR_LEN: usize = 12;
const APP_MARKER: u8 = 0x08;

/// The 12-byte app header prepended to every oem_ipc1 message.
///
/// ```text
/// off 0    u8    0x08          constant marker
/// off 1    u8    type          request / response / indication
/// off 2-3  u16le cmd
/// off 4-7  u8[4]               fixed magic (00 00 00 1d); echoed in replies
/// off 8-11 u32le seq           request id; file-fetch replies use seq + chunk
/// ```
#[derive(Clone, Copy)]
pub struct AppHeader {
    pub typ: u8,
    pub cmd: u16,
    pub magic: [u8; 4],
    pub seq: u32,
}

impl AppHeader {
    pub fn parse(buf: &[u8]) -> Option<AppHeader> {
        if buf.len() < APP_HDR_LEN || buf[0] != APP_MARKER {
            return None;
        }
        Some(AppHeader {
            typ: buf[1],
            cmd: u16::from_le_bytes([buf[2], buf[3]]),
            magic: [buf[4], buf[5], buf[6], buf[7]],
            seq: u32::from_le_bytes([buf[8], buf[9], buf[10], buf[11]]),
        })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.push(APP_MARKER);
        out.push(self.typ);
        out.extend_from_slice(&self.cmd.to_le_bytes());
        out.extend_from_slice(&self.magic);
        out.extend_from_slice(&self.seq.to_le_bytes());
    }
}

// --- protobuf primitives -------------------------------------------------

pub fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut result: u64 = 0;
    let mut shift = 0u32;
    while *pos < buf.len() {
        let b = buf[*pos];
        *pos += 1;
        result |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(result);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
    None
}

pub fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

/// Append a varint field: `tag(field, wire=0)` then the value.
pub fn write_varint_field(out: &mut Vec<u8>, field: u32, v: u64) {
    write_varint(out, ((field as u64) << 3) | 0);
    write_varint(out, v);
}

/// Append a length-delimited field: `tag(field, wire=2)`, length, then bytes.
pub fn write_bytes_field(out: &mut Vec<u8>, field: u32, data: &[u8]) {
    write_varint(out, ((field as u64) << 3) | 2);
    write_varint(out, data.len() as u64);
    out.extend_from_slice(data);
}

pub enum Field<'a> {
    Varint(u32, u64),
    Bytes(u32, &'a [u8]),
}

/// Walk the top-level protobuf fields in `buf`, calling `f` for each.  Stops
/// silently at the first malformed field (best-effort: callers only need the
/// handful of fields the CP actually sends).
pub fn walk<'a>(buf: &'a [u8], mut f: impl FnMut(Field<'a>)) {
    let mut pos = 0;
    while pos < buf.len() {
        let Some(key) = read_varint(buf, &mut pos) else { break };
        let field = (key >> 3) as u32;
        match key & 7 {
            0 => {
                let Some(v) = read_varint(buf, &mut pos) else { break };
                f(Field::Varint(field, v));
            }
            2 => {
                let Some(len) = read_varint(buf, &mut pos) else { break };
                let len = len as usize;
                if pos + len > buf.len() {
                    break;
                }
                f(Field::Bytes(field, &buf[pos..pos + len]));
                pos += len;
            }
            5 => {
                if pos + 4 > buf.len() {
                    break;
                }
                pos += 4;
            }
            1 => {
                if pos + 8 > buf.len() {
                    break;
                }
                pos += 8;
            }
            _ => break, // groups / unknown wire types: give up
        }
    }
}

pub fn find_bytes(buf: &[u8], field: u32) -> Option<&[u8]> {
    let mut res = None;
    walk(buf, |f| {
        if let Field::Bytes(n, b) = f {
            if n == field {
                res = Some(b);
            }
        }
    });
    res
}

pub fn find_varint(buf: &[u8], field: u32) -> Option<u64> {
    let mut res = None;
    walk(buf, |f| {
        if let Field::Varint(n, v) = f {
            if n == field {
                res = Some(v);
            }
        }
    });
    res
}
