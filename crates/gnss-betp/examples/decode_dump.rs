//! Decode a raw /dev/gnss_dump[0] capture.
//!
//! This is deliberately a small corpus checker, not a second daemon: it feeds
//! odd-sized chunks through the same incremental decoder kepler-gnssd uses and
//! reports every observed record id. Pass --log to print LOG_TEXT records.

use gnss_betp::{dump_message_name, DumpDecoder};
use std::collections::BTreeMap;
use std::io::Read;

fn main() {
    let mut args = std::env::args().skip(1);
    let path = args
        .next()
        .unwrap_or_else(|| panic!("usage: decode_dump CAPTURE [--log]"));
    let print_log = args.any(|arg| arg == "--log");
    let mut input: Box<dyn Read> = if path == "-" {
        Box::new(std::io::stdin())
    } else {
        Box::new(std::fs::File::open(&path).unwrap_or_else(|e| panic!("open {path}: {e}")))
    };
    let mut decoder = DumpDecoder::new();
    let mut counts = BTreeMap::<u16, usize>::new();
    let mut frames = 0usize;
    let mut logs = 0usize;
    let mut bytes = 0usize;
    // An odd size makes boundaries in this test independent of the original
    // character-device read sizes.
    let mut buf = [0u8; 997];
    loop {
        let n = input
            .read(&mut buf)
            .unwrap_or_else(|e| panic!("read {path}: {e}"));
        if n == 0 {
            break;
        }
        bytes += n;
        decoder.push(&buf[..n]);
        while let Some(frame) = decoder.next_frame() {
            frames += 1;
            *counts.entry(frame.midsid).or_insert(0) += 1;
            if let Some(log) = frame.log_text() {
                logs += 1;
                if print_log {
                    println!("kepler[{:<10}] {}", log.receiver_ms, log.text);
                }
            }
        }
    }

    println!(
        "{bytes} bytes, {frames} frames, {logs} LOG_TEXT, {} buffered bytes",
        decoder.buffered_len()
    );
    for (id, count) in counts {
        println!(
            "{id:#06x} {:<26} {count}",
            dump_message_name(id).unwrap_or("unknown")
        );
    }
}
