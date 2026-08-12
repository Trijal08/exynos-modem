//! Rendering a decoded message for the log.
//!
//! The daemon compiles every schema recovered from the stock binaries, not just
//! the handful it acts on, so anything the CP sends can be printed with its real
//! field names. That only helps if the printing is safe to leave enabled: these
//! messages carry file contents and log blobs, and a naive `{:?}` would spill a
//! 196 KB write into the journal one byte at a time.
//!
//! So: derive-`Debug` output, with byte arrays elided and the whole line
//! bounded. Field names and every scalar survive; only the payload bytes are
//! replaced by their length, which is the one thing a reader cannot use anyway.

/// Longest rendered message we will put on one log line.
const MAX: usize = 600;

/// Format a decoded protobuf for the log: all fields, no raw bytes.
///
/// prost derives `Debug`, which prints a `Vec<u8>` as `[12, 34, ...]`. Those
/// runs are rewritten to `<N bytes>` before the line is bounded, so a big
/// payload cannot push the interesting fields off the end.
pub fn describe(m: &impl std::fmt::Debug) -> String {
    let s = elide_bytes(&format!("{:?}", m));
    if s.len() <= MAX {
        return s;
    }
    let cut = s
        .char_indices()
        .take_while(|(i, _)| *i < MAX)
        .last()
        .map(|(i, c)| i + c.len_utf8())
        .unwrap_or(0);
    format!("{}… ({} chars total)", &s[..cut], s.len())
}

/// Replace `[1, 2, 3, ...]` numeric runs of four or more with `<N bytes>`.
fn elide_bytes(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'[' {
            if let Some((end, count)) = numeric_run(s, i) {
                if count >= 4 {
                    out.push_str(&format!("<{} bytes>", count));
                    i = end;
                    continue;
                }
            }
        }
        out.push(s[i..].chars().next().unwrap());
        i += s[i..].chars().next().unwrap().len_utf8();
    }
    out
}

/// If a `[...]` list of bare integers starts at `open`, return (index past `]`,
/// element count).  Anything else -- nested brackets, strings, structs --
/// returns None, so only byte arrays are elided.
fn numeric_run(s: &str, open: usize) -> Option<(usize, usize)> {
    let rest = &s[open + 1..];
    let close = rest.find(']')?;
    let body = &rest[..close];
    if body.is_empty() {
        return None;
    }
    let mut count = 0;
    for part in body.split(", ") {
        if part.is_empty() || !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        count += 1;
    }
    Some((open + 1 + close + 1, count))
}

/// Render an arbitrary protobuf message without its schema: field numbers with
/// their values, nested messages recursively.
///
/// The GIPC envelope addresses its service by hash, so a payload from a service
/// we do not know cannot be decoded into a type -- but it is still protobuf, and
/// this recovers everything except the field names. Strings print as strings;
/// byte runs print as their length, same rule as [`describe`].
pub fn describe_raw(b: &[u8]) -> String {
    let mut out = String::new();
    if !walk(b, &mut out, 0) {
        return format!("<{} bytes, not protobuf>", b.len());
    }
    out
}

fn varint(b: &[u8], i: &mut usize) -> Option<u64> {
    let (mut v, mut shift) = (0u64, 0);
    loop {
        let c = *b.get(*i)?;
        *i += 1;
        v |= ((c & 0x7f) as u64) << shift;
        if c & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

/// Append a rendering of `b`; false if it is not a well-formed message.
fn walk(b: &[u8], out: &mut String, depth: usize) -> bool {
    if depth > 4 {
        return false;
    }
    let mut i = 0;
    let mut first = true;
    while i < b.len() {
        let Some(tag) = varint(b, &mut i) else {
            return false;
        };
        let (field, wire) = (tag >> 3, tag & 7);
        if field == 0 {
            return false;
        }
        if !first {
            out.push(' ');
        }
        first = false;
        match wire {
            0 => match varint(b, &mut i) {
                Some(v) => out.push_str(&format!("{}:{}", field, v)),
                None => return false,
            },
            1 | 5 => {
                let n = if wire == 1 { 8 } else { 4 };
                if i + n > b.len() {
                    return false;
                }
                let mut v = 0u64;
                for (k, c) in b[i..i + n].iter().enumerate() {
                    v |= (*c as u64) << (8 * k);
                }
                i += n;
                out.push_str(&format!("{}:{:#x}", field, v));
            }
            2 => {
                let Some(len) = varint(b, &mut i) else {
                    return false;
                };
                let len = len as usize;
                if i + len > b.len() {
                    return false;
                }
                let sub = &b[i..i + len];
                i += len;
                let mut nested = String::new();
                if !sub.is_empty() && walk(sub, &mut nested, depth + 1) {
                    out.push_str(&format!("{}:{{{}}}", field, nested));
                } else if let Ok(t) = std::str::from_utf8(sub) {
                    if t.chars().all(|c| !c.is_control()) {
                        out.push_str(&format!("{}:{:?}", field, t));
                    } else {
                        out.push_str(&format!("{}:<{} bytes>", field, len));
                    }
                } else {
                    out.push_str(&format!("{}:<{} bytes>", field, len));
                }
            }
            _ => return false,
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    #[allow(dead_code)]
    struct Write {
        path: String,
        size: u32,
        data: Vec<u8>,
        file_name: String,
    }

    #[test]
    fn elides_bytes_but_keeps_every_named_field() {
        let w = Write {
            path: "/data/vendor/radio/log".into(),
            size: 196274,
            data: vec![0xab; 4096],
            file_name: "modem.log".into(),
        };
        let s = describe(&w);
        assert!(s.contains("path: \"/data/vendor/radio/log\""), "{}", s);
        assert!(s.contains("size: 196274"), "{}", s);
        assert!(s.contains("file_name: \"modem.log\""), "{}", s);
        assert!(s.contains("<4096 bytes>"), "{}", s);
        assert!(!s.contains("171, 171"), "raw bytes leaked: {}", s);
    }

    #[test]
    fn short_lists_are_left_alone() {
        #[derive(Debug)]
        #[allow(dead_code)]
        struct Sensors {
            temps: Vec<u32>,
        }
        let s = describe(&Sensors {
            temps: vec![40000, 41000],
        });
        assert!(s.contains("40000, 41000"), "{}", s);
    }

    /// A GIPC payload from a service we cannot name is still protobuf.
    #[test]
    fn schema_free_dump_recovers_structure() {
        // The stock temperature payload: field5{ field1{1:idx 2:temp 3:changed} }
        let sensors = [0x0a, 0x08, 0x08, 0x00, 0x10, 0xc0, 0xb8, 0x02, 0x18, 0x01];
        let s = describe_raw(&sensors);
        assert!(s.contains("1:{1:0 2:40000 3:1}"), "{}", s);
    }

    #[test]
    fn schema_free_dump_shows_strings_and_hides_blobs() {
        let mut m = vec![0x0a, 0x09];
        m.extend(b"modem.log");
        m.extend([0x12, 0x40]);
        m.extend([0u8; 0x40]);
        let s = describe_raw(&m);
        assert!(s.contains("1:\"modem.log\""), "{}", s);
        assert!(s.contains("bytes>"), "{}", s);
    }

    #[test]
    fn a_huge_message_is_bounded() {
        #[derive(Debug)]
        #[allow(dead_code)]
        struct Big {
            names: Vec<String>,
        }
        let s = describe(&Big {
            names: (0..500).map(|i| format!("entry{}", i)).collect(),
        });
        assert!(s.len() < MAX + 40, "unbounded: {} chars", s.len());
        assert!(s.contains("chars total"), "{}", s);
    }
}
