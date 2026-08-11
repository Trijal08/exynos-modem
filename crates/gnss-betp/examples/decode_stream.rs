//! Decode a raw device->host `gnss_ipc` / `/dev/gnss0` byte stream.
//!
//! Cross-check tool: point it at a stream dumped from a capture and compare
//! against the Python decoder and, where available, ground truth.
//!
//!   cargo run -p gnss-betp --example decode_stream -- stream.bin
use gnss_betp::*;
use std::io::Read;

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: decode_stream <file>");
    let mut buf = Vec::new();
    std::fs::File::open(&path)
        .unwrap()
        .read_to_end(&mut buf)
        .unwrap();

    let frames = chpp_frames(&buf).count();
    let dgrams = chpp_datagrams(&buf);
    let mut records = 0usize;
    let mut shown = 0usize;
    let mut tx_records = Vec::new();
    for d in &dgrams {
        if let Some((app, inner)) = app_header(d) {
            if app.handle == BETP_HANDLE
                && (app.command == BETP_CMD_RX || app.command == BETP_CMD_TX)
            {
                let decoded = if app.command == BETP_CMD_RX {
                    betp_records(inner)
                } else {
                    betp_records_tx(inner)
                };
                let direction = if app.command == BETP_CMD_RX {
                    "RX"
                } else {
                    "TX"
                };
                if app.command == BETP_CMD_TX {
                    for record in &decoded {
                        tx_records.push((record.midsid, record.proto, record.data.to_vec()));
                    }
                }
                for record in decoded.iter().take(200usize.saturating_sub(shown)) {
                    println!(
                        "  {direction} record {:#06x} proto={} bytes={}",
                        record.midsid,
                        record.proto,
                        record.data.len()
                    );
                    shown += 1;
                }
                records += decoded.len();
            }
        }
    }
    let pos = positions(&buf);
    println!(
        "{} bytes: {frames} CHPP frames -> {} datagrams, {records} BETP records, {} positions",
        buf.len(),
        dgrams.len(),
        pos.len()
    );
    for g in pos.iter().take(3) {
        println!(
            "  {:04}-{:02}-{:02} {:02}:{:02} {:.7}, {:.7}  alt {:.2} m (msl {:.2})",
            g.year,
            g.month,
            g.day,
            g.hour,
            g.minute,
            g.lat_deg,
            g.lon_deg,
            g.alt_ellipsoid_m,
            g.alt_msl_m
        );
    }
    if let Some(g) = pos.last() {
        print!("last fix as NMEA:\n{}{}", g.to_gga(), g.to_rmc());
    }

    if let Some(output) = std::env::args().nth(2) {
        let skip = std::env::args()
            .nth(3)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0usize);
        let take = std::env::args()
            .nth(4)
            .and_then(|s| s.parse().ok())
            .unwrap_or(usize::MAX);
        let mut raw = Vec::new();
        for (midsid, proto, data) in tx_records.iter().skip(skip).take(take) {
            raw.extend_from_slice(&midsid.to_le_bytes());
            raw.extend_from_slice(&proto.to_le_bytes());
            raw.extend_from_slice(&(data.len() as u16).to_le_bytes());
            raw.extend_from_slice(data);
        }
        std::fs::write(&output, raw).unwrap();
    }
}
