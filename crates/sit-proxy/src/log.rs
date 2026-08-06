// SPDX-License-Identifier: GPL-2.0-or-later
//
//! Raw-frame trace log, in the same JSONL record shape as the instrumented
//! downstream captures under `tmp/rild-trace/`.
//!
//! Matching that schema is the whole point: the existing replay harness
//! (`cargo run -p samsung-sit --example corpus-smoke -- trace.jsonl`) then reads
//! a *mainline* capture with no changes, so the scenarios in
//! `docs/subsystems/modem/reference/sit-capture-plan.md` stop requiring a downstream Android build to
//! collect. `corpus-smoke` reads only `data_b64` and re-derives the rest from
//! the frame; the other fields are here for parity with those captures and so
//! the log is usable with `jq` directly.
//!
//! One record per line, written with a single `write_all`, so a line is never
//! torn and a killed proxy still leaves a replayable file.
//!
//! **The trace carries subscriber data** -- IMSI, ICCID, phone numbers, SMS
//! bodies. It is a debugging artefact; keep it off the device's persistent
//! storage and out of git, exactly as the downstream captures are.

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use samsung_sit::HEADER_SIZE;

/// Which way a frame was travelling. `Tx` is AP to CP, matching the `"tx"`/
/// `"rx"` sense the downstream captures use.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Dir {
    Tx,
    Rx,
}

impl Dir {
    fn as_str(self) -> &'static str {
        match self {
            Dir::Tx => "tx",
            Dir::Rx => "rx",
        }
    }
}

/// Append-only JSONL sink for one port.
pub struct Trace {
    out: File,
    dev: String,
    port: usize,
    seq: u64,
}

impl Trace {
    pub fn create(path: &Path, dev: &str, port: usize) -> io::Result<Trace> {
        let out = OpenOptions::new().create(true).append(true).open(path)?;
        Ok(Trace {
            out,
            dev: sanitize(dev),
            port,
            seq: 0,
        })
    }

    /// Record one complete frame. Errors are the caller's to report and not
    /// worth aborting a session over -- losing the trace is better than losing
    /// the modem.
    pub fn record(&mut self, dir: Dir, client: &str, frame: &[u8]) -> io::Result<()> {
        self.seq += 1;

        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs_f64())
            .unwrap_or(0.0);

        // A frame this short cannot have been routed, but log it rather than
        // drop it: an unroutable frame is exactly what someone is debugging.
        let (ty, id, declared, token) = if frame.len() >= HEADER_SIZE {
            (
                frame[0],
                u16::from_le_bytes([frame[2], frame[3]]),
                u16::from_le_bytes([frame[4], frame[5]]),
                u16::from_le_bytes([frame[6], frame[7]]),
            )
        } else {
            (0xff, 0, 0, 0)
        };

        let mut line = String::with_capacity(160 + frame.len() * 4 / 3);
        line.push_str("{\"seq\":");
        line.push_str(&self.seq.to_string());
        line.push_str(",\"ts\":");
        line.push_str(&format!("{ts:.6}"));
        line.push_str(",\"dir\":\"");
        line.push_str(dir.as_str());
        line.push_str("\",\"dev\":\"");
        line.push_str(&self.dev);
        line.push_str("\",\"port\":");
        line.push_str(&self.port.to_string());
        line.push_str(",\"client\":\"");
        line.push_str(&sanitize(client));
        line.push_str("\",\"type\":");
        line.push_str(&ty.to_string());
        line.push_str(",\"msg\":");
        line.push_str(&id.to_string());
        line.push_str(&format!(",\"msg_hex\":\"0x{id:04x}\""));
        // The name, so a trace reads without a lookup table on the other side.
        // AIMS ids are absent -- that table is in a crate built on this one --
        // and a reader that needs them can map the hex itself.
        if let Some(name) = samsung_sit::message_name(id) {
            line.push_str(&format!(",\"name\":\"{}\"", sanitize(name)));
        }
        line.push_str(",\"len\":");
        line.push_str(&declared.to_string());
        line.push_str(",\"data_len\":");
        line.push_str(&frame.len().to_string());
        line.push_str(",\"length_valid\":");
        line.push_str(if declared as usize == frame.len() {
            "true"
        } else {
            "false"
        });
        line.push_str(",\"token\":");
        line.push_str(&token.to_string());
        line.push_str(&format!(",\"token_hex\":\"0x{token:04x}\""));
        line.push_str(",\"data_b64\":\"");
        b64_encode(frame, &mut line);
        line.push_str("\"}\n");

        self.out.write_all(line.as_bytes())
    }
}

/// Keep JSON string values to characters that need no escaping, so the writer
/// stays dependency-free and the naive field scanner in `corpus-smoke` cannot
/// be confused by a quote or a brace smuggled in through a process name.
fn sanitize(s: &str) -> String {
    let cleaned: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '/' | '+' | ':'))
        .collect();
    if cleaned.is_empty() {
        "?".to_string()
    } else {
        cleaned
    }
}

/// Standard-alphabet base64 with padding, appended to `out`.
///
/// Hand-rolled for the same reason `corpus-smoke` hand-rolls the decoder: one
/// short function beats a dependency in a crate this size.
fn b64_encode(data: &[u8], out: &mut String) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(ALPHABET[(n >> 18) as usize & 0x3f] as char);
        out.push(ALPHABET[(n >> 12) as usize & 0x3f] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[(n >> 6) as usize & 0x3f] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[n as usize & 0x3f] as char
        } else {
            '='
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enc(data: &[u8]) -> String {
        let mut s = String::new();
        b64_encode(data, &mut s);
        s
    }

    /// Decoder mirroring the one in `corpus-smoke`, to prove a round trip
    /// through the real consumer.
    fn dec(s: &str) -> Vec<u8> {
        let val = |c: u8| -> u8 {
            match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => unreachable!("unexpected base64 char {c}"),
            }
        };
        let s = s.trim_end_matches('=').as_bytes();
        let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0u32);
        for &c in s {
            acc = (acc << 6) | val(c) as u32;
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push((acc >> bits) as u8);
            }
        }
        out
    }

    #[test]
    fn base64_matches_the_known_corpus_vector() {
        // The first record of tmp/rild-trace/cs-call.jsonl: a 12-byte
        // GET_RADIO_STATE request with token 2.
        let frame = [
            0x00, 0x00, 0x01, 0x08, 0x0c, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(enc(&frame), "AAABCAwAAgAAAAAA");
    }

    #[test]
    fn base64_round_trips_at_every_padding_length() {
        for len in 0..=64usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 7 + 13) as u8).collect();
            assert_eq!(dec(&enc(&data)), data, "length {len}");
        }
    }

    #[test]
    fn sanitize_strips_what_would_break_the_field_scanner() {
        assert_eq!(sanitize("ModemManager"), "ModemManager");
        assert_eq!(sanitize("mm-sit-tool"), "mm-sit-tool");
        assert_eq!(sanitize("bad\"name\":{}"), "badname:");
        assert_eq!(sanitize(""), "?");
    }
}
