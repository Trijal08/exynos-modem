//! Drive the KEPLER receiver directly and see whether it streams.
//!
//! Opens the transport node, reproduces stock's CHPP discovery, timesync and
//! BETP service-open handshake, optionally replays its six-record prologue,
//! sends the captured five-record session-open batch, and reports what comes
//! back. It also drains the receiver's diagnostic channel while it runs.
//!
//! Works on either side of the port: `/dev/gnss_ipc` under Android with the
//! stock daemon stopped, or `/dev/gnss0` on mainline. Android is the faster
//! loop, because the receiver there is already codeloaded.
//!
//!   chpp_probe /dev/gnss_ipc 30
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

#[derive(Clone, PartialEq, Eq)]
struct ReplayRecord {
    midsid: u16,
    proto: u16,
    data: Vec<u8>,
}

/// Replay length-prefixed writes captured from Android's `/dev/gnss_dump`.
///
/// Each record is `len u32le, payload[len]`. Keeping the original write
/// boundaries matters because the modem mux turns each write into one channel
/// 0xef packet rather than exposing a byte stream to KEPLER.
fn replay_dump_channel(path: &str, dev: &mut std::fs::File) -> std::io::Result<(usize, usize)> {
    let raw = std::fs::read(path)?;
    let mut records = 0usize;
    let mut bytes = 0usize;
    let mut off = 0usize;

    while off < raw.len() {
        if raw.len() - off < 4 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "truncated dump-replay length",
            ));
        }
        let len = u32::from_le_bytes(raw[off..off + 4].try_into().unwrap()) as usize;
        off += 4;
        if raw.len() - off < len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "truncated dump-replay record",
            ));
        }
        let written = dev.write(&raw[off..off + len])?;
        if written != len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                format!("short dump-channel write: {written} of {len} bytes"),
            ));
        }
        off += len;
        records += 1;
        bytes += len;
    }

    Ok((records, bytes))
}

fn open_and_drain_dump_channel(default_path: &str) -> std::io::Result<std::fs::File> {
    let path = std::env::var("GNSS_DUMP_DEVICE").unwrap_or_else(|_| default_path.into());
    let dev = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)?;
    let mut reader = dev.try_clone()?;
    std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        while reader.read(&mut buf).is_ok_and(|n| n != 0) {}
    });
    println!("draining {path}");
    Ok(dev)
}

fn load_stock_prologue(path: &str) -> Vec<ReplayRecord> {
    let raw = std::fs::read(path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let mut records = Vec::new();
    let mut o = 0usize;
    while o + 6 <= raw.len() {
        let midsid = u16::from_le_bytes([raw[o], raw[o + 1]]);
        let proto = u16::from_le_bytes([raw[o + 2], raw[o + 3]]);
        let len = u16::from_le_bytes([raw[o + 4], raw[o + 5]]) as usize;
        o += 6;
        assert!(o + len <= raw.len(), "truncated prologue record at {o}");
        records.push(ReplayRecord {
            midsid,
            proto,
            data: raw[o..o + len].to_vec(),
        });
        o += len;
    }
    assert_eq!(o, raw.len(), "trailing bytes in prologue");

    // Compatibility with the original extraction, which mistook one known
    // sequence-8 retransmission for a second application enqueue. Restrict the
    // repair to that exact adjacent 0x7304 pair; a repeated record elsewhere
    // may be a legitimate new enqueue.
    if records.get(4).is_some_and(|r| r.midsid == 0x7304)
        && records.get(5).is_some_and(|r| r == &records[4])
    {
        records.remove(5);
    }
    let ids: Vec<_> = records.iter().map(|r| r.midsid).collect();
    assert_eq!(
        ids,
        [0x00e4, 0x0edd, 0x08ad, 0x0d46, 0x7304, 0x09d3],
        "prologue is not the captured six-record stock sequence"
    );
    records
}

fn poll_in(fd: i32, ms: i32) -> bool {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    unsafe { libc::poll(&mut p, 1, ms) > 0 && (p.revents & libc::POLLIN) != 0 }
}

fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().unwrap_or_else(|| "/dev/gnss_ipc".into());
    let secs: u64 = a.next().and_then(|s| s.parse().ok()).unwrap_or(30);
    let replay = a.next().map(|path| load_stock_prologue(&path));

    let mut dev = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap_or_else(|e| panic!("open {path}: {e}"));
    let fd = dev.as_raw_fd();
    println!("opened {path}");
    let default_dump = if path == "/dev/gnss_ipc" {
        "/dev/gnss_dump"
    } else {
        "/dev/gnss_dump0"
    };
    let mut dump_dev = match open_and_drain_dump_channel(default_dump) {
        Ok(dev) => Some(dev),
        Err(e) => {
            eprintln!("warning: cannot drain GNSS dump channel: {e}");
            None
        }
    };

    let mut link = Link::new();
    if let Action::Send(b) = link.open() {
        dev.write_all(&b).expect("write RESET");
        println!("-> RESET ({} bytes)", b.len());
    }

    let mut acc: Vec<u8> = Vec::new();
    let mut handled = 0usize;
    let mut discoveries_sent = 0usize;
    let mut discovery_responses = 0usize;
    let mut discovered = false;
    let mut sent_timesync = false;
    let mut timesync_done = false;
    let mut sent_service_open = false;
    let mut service_open = false;
    let mut sent_start = false;
    let mut replay_step = 0usize;
    let mut replay_due: Option<Instant> = None;
    let dump_replay = std::env::var("GNSS_DUMP_REPLAY").ok();
    let mut dump_replayed = false;
    let mut records: BTreeMap<u16, usize> = BTreeMap::new();
    let mut positions = 0usize;
    let verbose_frames = std::env::var_os("CHPP_VERBOSE_FRAMES").is_some();
    let deadline = Instant::now() + Duration::from_secs(secs);
    let mut buf = [0u8; 4096];

    while Instant::now() < deadline {
        if poll_in(fd, 20) {
            match dev.read(&mut buf) {
                Ok(0) | Err(_) => {}
                Ok(n) => acc.extend_from_slice(&buf[..n]),
            }
        }

        // Re-scan from the start and skip frames already handled. Crude, but a
        // probe runs for seconds, and it avoids a second framing implementation
        // whose bugs would be confused with the receiver's behaviour.
        let frames: Vec<_> = chpp_frames(&acc).collect();
        for (frame_index, f) in frames.iter().skip(handled).enumerate() {
            if gnss_betp::link::attr(f.packet_code) == gnss_betp::link::ATTR_RESET {
                // CHPP resets the application layer together with transport.
                // Any discovery/open state from before this packet is stale.
                discoveries_sent = 0;
                discovery_responses = 0;
                discovered = false;
                sent_timesync = false;
                timesync_done = false;
                sent_service_open = false;
                service_open = false;
                sent_start = false;
                replay_step = 0;
                replay_due = None;
                dump_replayed = false;
            }
            // Keep the handshake and the first few stream frames visible, but
            // do not print every fragment of a sustained GNSS stream unless
            // explicitly requested. Application headers are decoded only
            // after Link has reassembled a complete datagram below.
            if verbose_frames || handled + frame_index < 32 {
                println!(
                    "<- flags={:#04x} code={:#04x}(attr={:#04x} err={}) seq={} ack={} len={}",
                    f.flags,
                    f.packet_code,
                    gnss_betp::link::attr(f.packet_code),
                    gnss_betp::link::err(f.packet_code),
                    f.seq,
                    f.ack_seq,
                    f.payload.len(),
                );
            }
            let mut transport_replies = Vec::new();
            for act in link.on_frame(f) {
                match act {
                    Action::Send(b) => {
                        transport_replies.push(b);
                    }
                    Action::Deliver(d) => {
                        if let Some((app, inner)) = app_header(&d) {
                            if app.handle == CHPP_HANDLE_DISCOVERY {
                                discovery_responses += 1;
                                discovered = discovery_responses >= 2;
                                let name = inner
                                    .get(16..20)
                                    .map(|b| String::from_utf8_lossy(b).to_string())
                                    .unwrap_or_default();
                                println!("<- discovery response: service {name:?}");
                            }
                            if app.handle == CHPP_HANDLE_TIMESYNC
                                && app.msg_type == 1
                                && app.command == CHPP_TIMESYNC_GET_TIME
                            {
                                timesync_done = true;
                                println!("<- TIMESYNC response ({} B)", inner.len());
                            }
                            if app.handle == BETP_HANDLE
                                && app.msg_type == 1
                                && app.command == CHPP_SERVICE_OPEN
                                && app.error == 0
                            {
                                service_open = true;
                                println!("<- BETP service OPEN");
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

            // CHPP acknowledgements ride on the next payload-bearing packet.
            // Do not issue a separate SPI write when processing this response
            // has made an immediate application follow-up ready; the stock
            // conversation likewise goes discovery -> timesync -> service
            // open without empty ACK writes between them.
            let application_follow_up = (discoveries_sent < 2
                && discovery_responses >= discoveries_sent
                && link.state() == State::Open)
                || (!sent_timesync && discovered)
                || (!sent_service_open && timesync_done)
                || (service_open
                    && !sent_start
                    && std::env::var_os("CHPP_NO_SETUP").is_none()
                    && replay_due.is_none());
            for b in transport_replies {
                let plain_ack = chpp_frames(&b).next().is_some_and(|reply| {
                    reply.payload.is_empty()
                        && gnss_betp::link::attr(reply.packet_code) == 0
                        && gnss_betp::link::err(reply.packet_code) == 0
                });
                if !(plain_ack && application_follow_up) {
                    dev.write_all(&b).expect("write transport reply");
                }
            }

            // Stock restores the encrypted SGEE file on modem channel 0xef
            // after GNSS_INIT (0x00e4) is acknowledged and before sending the
            // TCXO/DCXO configuration batch. Its 0x6538 status response is the
            // first application datagram returned by the receiver.
            if !dump_replayed
                && replay_step == 1
                && f.payload.is_empty()
                && gnss_betp::link::attr(f.packet_code) == 0
                && gnss_betp::link::err(f.packet_code) == 0
                && f.ack_seq == 6
            {
                if let Some(path) = dump_replay.as_deref() {
                    let dump = dump_dev
                        .as_mut()
                        .unwrap_or_else(|| panic!("GNSS_DUMP_REPLAY requires a dump channel"));
                    let (count, bytes) = replay_dump_channel(path, dump)
                        .unwrap_or_else(|e| panic!("replay {path} on dump channel: {e}"));
                    println!("-> SGEE dump-channel replay ({count} writes, {bytes} B)");
                }
                dump_replayed = true;
            }
        }
        handled = frames.len();

        if discoveries_sent < 2
            && discovery_responses >= discoveries_sent
            && link.state() == State::Open
        {
            discoveries_sent += 1;
            // Handle 16 is only addressable once discovery has assigned it.
            let dg = app_request(CHPP_HANDLE_DISCOVERY, CHPP_DISCOVERY_DISCOVER_ALL);
            if let Some(Action::Send(b)) = link.send(&dg) {
                dev.write_all(&b).expect("write discovery");
                println!("-> DISCOVER_ALL #{}", discoveries_sent);
            }
        }

        if !sent_timesync && discovered {
            sent_timesync = true;
            let dg = app_request(CHPP_HANDLE_TIMESYNC, CHPP_TIMESYNC_GET_TIME);
            if let Some(Action::Send(b)) = link.send(&dg) {
                dev.write_all(&b).expect("write TIMESYNC");
                println!("-> TIMESYNC");
            }
        }

        if !sent_service_open && timesync_done {
            sent_service_open = true;
            let dg = app_request(BETP_HANDLE, CHPP_SERVICE_OPEN);
            if let Some(Action::Send(b)) = link.send(&dg) {
                dev.write_all(&b).expect("write BETP OPEN");
                println!("-> BETP service OPEN");
            }
        }

        // CHPP_NO_SETUP isolates reset/discovery/timesync/service-open from
        // BETP setup. Otherwise reproduce the *application enqueues* in the
        // stock console, including the dd+ad batch and the short measured gaps.
        // Keep polling between sends so receiver replies are drained and
        // acknowledged instead of being blocked behind a sleep.
        if service_open && !sent_start && std::env::var_os("CHPP_NO_SETUP").is_none() {
            let now = Instant::now();
            let due = replay_due.get_or_insert(now);
            if now >= *due {
                if let Some(records) = &replay {
                    const STEPS: [(usize, usize, u64); 5] = [
                        (0, 1, 189),  // 0x00e4
                        (1, 3, 63),   // 0x0edd + 0x08ad, one batch
                        (3, 4, 3857), // 0x0d46
                        (4, 5, 9863), // 0x7304
                        // Stock waited about 75 s here while other work ran.
                        // 750 ms is intentionally shortened for the probe.
                        (5, 6, 750),
                    ];
                    if let Some(&(first, end, delay_ms)) = STEPS.get(replay_step) {
                        let batch: Vec<_> = records[first..end]
                            .iter()
                            .map(|r| (r.midsid, r.proto, r.data.as_slice()))
                            .collect();
                        let dg = betp_encode_tx(&batch);
                        if let Some(Action::Send(b)) = link.send(&dg) {
                            dev.write_all(&b).expect("write replay batch");
                            print!("-> replay batch:");
                            for (midsid, _, _) in &batch {
                                print!(" {midsid:#06x}");
                            }
                            println!(" ({} B)", dg.len());
                            replay_step += 1;
                            replay_due = Some(now + Duration::from_millis(delay_ms));
                        }
                        continue;
                    }
                }

                // The captured session-open batch, byte for byte: five records
                // in one datagram, of which POS_REQ is the third. PS_QOS_REQ is
                // not among them -- the stock daemon does not send it here.
                let dg = session_open_batch(1000);
                if let Some(Action::Send(b)) = link.send(&dg) {
                    dev.write_all(&b).expect("write request");
                    sent_start = true;
                    print!("-> session-open batch ({} B):", dg.len());
                    for (midsid, _) in SESSION_OPEN {
                        print!(" {midsid:#06x}");
                    }
                    println!();
                    let replay_records = replay.as_ref().map_or(0, Vec::len);
                    println!("sent {} setup records", replay_records + SESSION_OPEN.len());
                }
            }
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
