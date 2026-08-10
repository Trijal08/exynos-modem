//! Decode a raw device->host `gnss_ipc` / `/dev/gnss0` byte stream.
//!
//! Cross-check tool: point it at a stream dumped from a capture and compare
//! against the Python decoder and, where available, ground truth.
//!
//!   cargo run -p gnss-betp --example decode_stream -- stream.bin
use gnss_betp::*;
use std::io::Read;

fn main() {
    let path = std::env::args().nth(1).expect("usage: decode_stream <file>");
    let mut buf = Vec::new();
    std::fs::File::open(&path).unwrap().read_to_end(&mut buf).unwrap();

    let frames = chpp_frames(&buf).count();
    let dgrams = chpp_datagrams(&buf);
    let mut records = 0usize;
    for d in &dgrams {
        if let Some((app, inner)) = app_header(d) {
            if app.handle == BETP_HANDLE && app.command == BETP_CMD_RX {
                records += betp_records(inner).len();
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
        println!("  {:04}-{:02}-{:02} {:02}:{:02} {:.7}, {:.7}  alt {:.2} m (msl {:.2})",
                 g.year, g.month, g.day, g.hour, g.minute,
                 g.lat_deg, g.lon_deg, g.alt_ellipsoid_m, g.alt_msl_m);
    }
    if let Some(g) = pos.last() {
        print!("last fix as NMEA:\n{}{}", g.to_gga(), g.to_rmc());
    }
}
