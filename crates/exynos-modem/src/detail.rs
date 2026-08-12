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
