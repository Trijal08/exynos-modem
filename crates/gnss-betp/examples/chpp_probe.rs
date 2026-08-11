//! Drive the KEPLER receiver directly and see whether it streams.
//!
//! Opens the transport node, runs the CHPP reset handshake, sends the two
//! messages the stock daemon sends to start a position stream
//! (`PS_QOS_REQ` then `POS_REQ` with a time-between-fixes), and reports what
//! comes back.
//!
//! Works on either side of the port: `/dev/gnss_ipc` under Android with the
//! stock daemon stopped, or `/dev/gnss0` on mainline. Android is the faster
//! loop, because the receiver there is already codeloaded.
//!
//!   chpp-probe /dev/gnss_ipc 15
//!
//! A fix is not needed to call this a success. What is being tested is whether
//! the receiver starts *sending on its own*; position records with no valid
//! fix prove that just as well as good ones.
use gnss_betp::link::{Action, Link, State};
use gnss_betp::*;
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::io::AsRawFd;
use std::time::{Duration, Instant};

fn poll_in(fd: i32, ms: i32) -> bool {
    let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    unsafe { libc::poll(&mut p, 1, ms) > 0 && (p.revents & libc::POLLIN) != 0 }
}

fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().unwrap_or_else(|| "/dev/gnss_ipc".into());
    let secs: u64 = a.next().and_then(|s| s.parse().ok()).unwrap_or(15);

    let mut dev = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap_or_else(|e| panic!("open {path}: {e}"));
    let fd = dev.as_raw_fd();
    println!("opened {path}");

    let mut link = Link::new();
    if let Action::Send(b) = link.open() {
        dev.write_all(&b).expect("write RESET");
        println!("-> RESET ({} bytes)", b.len());
    }

    let mut acc: Vec<u8> = Vec::new();
    let mut handled = 0usize;
    let mut sent_discovery = false;
    let mut discovered = false;
    let mut sent_start = false;
    let mut records: BTreeMap<u16, usize> = BTreeMap::new();
    let mut positions = 0usize;
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut buf = [0u8; 4096];

    while Instant::now() < deadline {
        if poll_in(fd, 500) {
            match dev.read(&mut buf) {
                Ok(0) | Err(_) => {}
                Ok(n) => acc.extend_from_slice(&buf[..n]),
            }
        }

        // Re-scan from the start and skip frames already handled. Crude, but a
        // probe runs for seconds, and it avoids a second framing implementation
        // whose bugs would be confused with the receiver's behaviour.
        let frames: Vec<_> = chpp_frames(&acc).collect();
        for f in frames.iter().skip(handled) {
            // Print every frame: when the receiver stays quiet the question is
            // always "quiet, or answering something we are misreading?"
            // RESET/RESET_ACK carry a transport configuration, not an
            // application datagram; decoding it as one prints nonsense.
            let app = if gnss_betp::link::attr(f.packet_code) != 0 {
                String::new()
            } else {
                app_header(f.payload)
                    .map(|(a, _)| format!(" handle={} cmd={:#06x} type={:#04x} err={}",
                                          a.handle, a.command, a.msg_type, a.error))
                    .unwrap_or_default()
            };
            println!(
                "<- flags={:#04x} code={:#04x}(attr={:#04x} err={}) seq={} ack={} len={}{}",
                f.flags, f.packet_code,
                gnss_betp::link::attr(f.packet_code),
                gnss_betp::link::err(f.packet_code),
                f.seq, f.ack_seq, f.payload.len(), app
            );
            for act in link.on_frame(f) {
                match act {
                    Action::Send(b) => {
                        let _ = dev.write_all(&b);
                    }
                    Action::Deliver(d) => {
                        if let Some((app, inner)) = app_header(&d) {
                            if app.handle == CHPP_HANDLE_DISCOVERY {
                                discovered = true;
                                let name = inner
                                    .get(16..20)
                                    .map(|b| String::from_utf8_lossy(b).to_string())
                                    .unwrap_or_default();
                                println!("<- discovery response: service {name:?}");
                            }
                            if app.handle == BETP_HANDLE && app.command == BETP_CMD_RX {
                                for r in betp_records(inner) {
                                    *records.entry(r.midsid).or_insert(0) += 1;
                                    if r.midsid == MIDSID_GEODETIC {
                                        if let Some(g) = Geodetic::parse(r.data) {
                                            positions += 1;
                                            if positions <= 3 {
                                                println!(
                                                    "   FIX {:.7}, {:.7} spd {:.2} m/s",
                                                    g.lat_deg, g.lon_deg, g.speed_mps
                                                );
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        handled = frames.len();

        if !sent_discovery && link.state() == State::Open {
            sent_discovery = true;
            // Handle 16 is only addressable once discovery has assigned it.
            let dg = app_request(CHPP_HANDLE_DISCOVERY, CHPP_DISCOVERY_DISCOVER_ALL);
            if let Some(Action::Send(b)) = link.send(&dg) {
                dev.write_all(&b).expect("write discovery");
                println!("-> DISCOVER_ALL");
            }
        }

        // CHPP_NO_SETUP isolates the setup records from everything below them:
        // reset and discovery alone, so a following run says whether the
        // receiver was left responsive.
        if !sent_start && discovered && std::env::var_os("CHPP_NO_SETUP").is_none() {
            sent_start = true;
            // Two messages are enough in theory, but the stock daemon sends a
            // short run of setup records first and the receiver evidently
            // wants them: sending POS_REQ alone is acked and then ignored.
            // Replay the captured sequence verbatim when one is supplied.
            let replay = std::env::args().nth(3);
            let mut sent = 0usize;
            if let Some(f) = replay {
                let raw = std::fs::read(&f).unwrap_or_else(|e| panic!("read {f}: {e}"));
                let mut o = 0usize;
                while o + 6 <= raw.len() {
                    let midsid = u16::from_le_bytes([raw[o], raw[o + 1]]);
                    let proto = u16::from_le_bytes([raw[o + 2], raw[o + 3]]);
                    let len = u16::from_le_bytes([raw[o + 4], raw[o + 5]]) as usize;
                    o += 6;
                    if o + len > raw.len() { break; }
                    let dg = betp_encode_tx(&[(midsid, proto, &raw[o..o + len])]);
                    o += len;
                    if let Some(Action::Send(b)) = link.send(&dg) {
                        dev.write_all(&b).expect("write replay record");
                        sent += 1;
                        println!("-> replay {midsid:#06x} proto={proto} ({len} B)");
                        std::thread::sleep(Duration::from_millis(60));
                    }
                }
            } else {
                // Batched into one datagram, the way the daemon does it: it
                // logs "CHPP batching %u messages for AP->GNSS TX" and chains
                // everything it has. Sending them as separate datagrams is
                // acked at the transport and acted on at neither.
                let qos = PS_QOS_REQ_BYTES.to_vec();
                let pos = pos_req_bytes(1000).to_vec();
                let dg = betp_encode_tx(&[
                    (MIDSID_PS_QOS_REQ, 2, qos.as_slice()),
                    (MIDSID_POS_REQ, 2, pos.as_slice()),
                ]);
                if let Some(Action::Send(b)) = link.send(&dg) {
                    dev.write_all(&b).expect("write request");
                    sent += 2;
                    println!(
                        "-> PS_QOS_REQ ({} B) + POS_REQ ({} B), batched",
                        qos.len(),
                        pos.len()
                    );
                }
            }
            println!("sent {sent} setup records");
        }
    }

    // Keep the raw stream: when framing finds nothing, the question is
    // whether the device said nothing or whether we are misreading it.
    let dump = std::env::var("CHPP_DUMP").unwrap_or_else(|_| "/tmp/probe-rx.bin".into());
    let _ = std::fs::write(&dump, &acc);
    println!("\nraw {} bytes -> {dump}", acc.len());
    println!("{} CHPP frames, link {:?}", handled, link.state());
    println!("{positions} position records");
    if records.is_empty() {
        println!("no BETP records: the receiver said nothing");
    } else {
        println!("record ids seen:");
        for (id, n) in &records {
            println!("   {id:#06x} x{n}");
        }
    }
}
