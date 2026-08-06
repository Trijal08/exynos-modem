// SPDX-License-Identifier: GPL-2.0-or-later
//
//! sit-tool: probe and decode the Exynos SIT control protocol.
//!
//! The protocol-facing half of what `mm-sit-tool` did, moved off the C/FFI path
//! so a new decoder is one layer of work instead of four (codec -> FFI export
//! -> C wrapper -> tool). `mm-sit-tool` keeps the commands whose value is that
//! they drive ModemManager's *own* client and port code -- `initialize`,
//! `connect`, `status` -- because those exercise the plugin's queueing and
//! token matching, which this tool deliberately does not share.
//!
//! Goes through sit-proxy by default, so it is safe to run while ModemManager
//! owns the port.

use std::path::PathBuf;
use std::process::exit;
use std::time::Duration;

use samsung_sit as sit;
use sit_client::SitClient;

mod ims;

const USAGE: &str = "\
sit-tool -- probe and decode the Exynos SIT control protocol

Usage: sit-tool [OPTIONS] COMMAND [ARGS]

Options:
  -d, --device PATH   proxy socket or device node (default: /run/sit-proxy/N,
                      falling back to /dev/wwan0sitN)
  -p, --port N        which SIT port, 0 or 1 (default: 0)
  -t, --timeout SEC   response timeout (default: 10)
      --payload       print full payloads; may expose subscriber data
  -h, --help          this

Commands:
  query ID                bare 12-byte query, no payload
  payload ID [HEX]        request carrying HEX as the payload at @12
  raw ID [HEX]            request with HEX written from @8 (expert; see below)
  monitor [SECONDS]       print unsolicited indications
  bands                   decode the per-RAT band bitmaps (0x0730)
  bands set BAND[,BAND]   use exactly these LTE bands; everything else,
                          including other RATs, is cleared (0x0731)
  bands clear             lift any band restriction (0x0731)
  ims status              is the CP's IMS stack configured, and is a PDN up?
  ims up [CID] [SECS]     bring up the ims PDN, provision the CP's IMS stack
                          and wait for it to report registration
  ims down [CID]          deregister, stop the stack, drop the PDN
  ims listen [SECS]       decode AIMS ring/call-state indications
  ims answer-next [SECS]  answer the first incoming AIMS call, then follow it
  ims answer              answer now
  ims hangup [ID] [REASON]
  ims dial NUMBER [SECS]  place a VoLTE call -- this rings a real phone

Frame offsets: a request is an 8-byte header, a 4-byte reserved word at @8,
then the payload at @12.  Every layout in docs/subsystems/modem/reference/sit-protocol.md is quoted as
a frame offset, so 'payload' is the one you want.  'raw' writes from @8, so it
puts your first four bytes in the reserved word and the CP answers a request
for nothing -- a plausible wrong answer, not an error.
";

fn die(msg: impl std::fmt::Display) -> ! {
    eprintln!("sit-tool: {msg}");
    exit(1)
}

fn parse_id(s: &str) -> u16 {
    let t = s.trim_start_matches("0x").trim_start_matches("0X");
    let radix = if t.len() == s.len() { 10 } else { 16 };
    u16::from_str_radix(t, radix).unwrap_or_else(|_| die(format!("bad message id {s:?}")))
}

fn parse_hex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace() && *c != ':').collect();
    if clean.len() % 2 != 0 {
        die("hex must have an even number of digits");
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| {
            u8::from_str_radix(&clean[i..i + 2], 16)
                .unwrap_or_else(|_| die(format!("bad hex {:?}", &clean[i..i + 2])))
        })
        .collect()
}

fn hexdump(label: &str, b: &[u8]) {
    println!("  {label}: {} bytes", b.len());
    for (i, chunk) in b.chunks(16).enumerate() {
        let hex: Vec<String> = chunk.iter().map(|x| format!("{x:02x}")).collect();
        println!("    {:04}: {}", i * 16, hex.join(" "));
    }
}

/// Print a response's header line, and its payload only when asked -- these
/// frames carry IMEIs, IMSIs and SMSCs.
fn show(frame: &[u8], payload: bool) {
    match sit::SitHeader::parse(frame) {
        Ok(h) => println!(
            "{} type={} id=0x{:04x} token=0x{:04x} length={}{}",
            sit::message_name(h.id).unwrap_or("UNKNOWN"),
            h.msg_type,
            h.id,
            h.token,
            h.length,
            match frame.get(sit::STATUS_OFFSET) {
                Some(s) if h.msg_type == sit::msg_type::RESPONSE => format!(" status={s}"),
                _ => String::new(),
            }
        ),
        Err(e) => println!("undecodable header: {e:?}"),
    }
    if payload && frame.len() > sit::HEADER_SIZE {
        hexdump("payload", &frame[sit::HEADER_SIZE..]);
    }
}

fn bands_show(m: &sit::ManualBandMode) {
    println!(
        "manual band mode: {}",
        if m.manual_mode {
            "ON -- the modem is restricted to the selection below"
        } else {
            "off -- unrestricted"
        }
    );
    let fmt = |v: &[u16]| {
        if v.is_empty() {
            "(none)".to_string()
        } else {
            v.iter().map(|b| b.to_string()).collect::<Vec<_>>().join(",")
        }
    };
    println!("  supported  LTE   {}", fmt(&m.supported.lte));
    println!("             WCDMA {}", fmt(&m.supported.wcdma));
    println!("  selected   LTE   {}", fmt(&m.selected.lte));
    println!("             WCDMA {}", fmt(&m.selected.wcdma));
    println!("  in use     LTE   {}", fmt(&m.current().lte));
    // Undecoded fields, printed raw so a change is visible rather than hidden.
    println!(
        "  raw        gsm={} nr?={} flags={:02x}/{:02x}",
        m.supported
            .gsm_raw
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect::<String>(),
        if m.supported.unidentified.iter().all(|&x| x == 0) {
            "all-zero".to_string()
        } else {
            m.supported
                .unidentified
                .iter()
                .map(|x| format!("{x:02x}"))
                .collect::<String>()
        },
        m.supported.flags,
        m.selected.flags
    );
}

fn read_bands(c: &mut SitClient, timeout: Duration) -> sit::ManualBandMode {
    let token = c.next_token();
    let req = sit::build_query(sit::msg_id::GET_MANUAL_BAND_MODE, token);
    let rsp = c
        .command(&req, timeout)
        .unwrap_or_else(|e| die(format!("GET_MANUAL_BAND_MODE: {e}")));
    sit::parse_manual_band_mode(&rsp).unwrap_or_else(|e| die(format!("decode 0x0730: {e:?}")))
}

/// Send a new band payload and report what actually changed, since the CP
/// accepting a write is not the same as the radio acting on it.
fn write_bands(c: &mut SitClient, timeout: Duration, payload: Vec<u8>, what: &str) {
    let token = c.next_token();
    let req = sit::build_set_manual_band_mode_raw(token, &payload)
        .unwrap_or_else(|e| die(format!("build 0x0731: {e:?}")));
    let rsp = c
        .command(&req, timeout)
        .unwrap_or_else(|e| die(format!("SET_MANUAL_BAND_MODE: {e}")));
    let status = rsp.get(sit::STATUS_OFFSET).copied().unwrap_or(0xff);
    let cause = rsp.get(12).copied();
    println!(
        "{what}: status={status}{}",
        cause.map(|c| format!(" cause={c}")).unwrap_or_default()
    );
    if status != 0 {
        exit(1);
    }
    println!("\nread back:");
    bands_show(&read_bands(c, timeout));
}

fn main() {
    let mut device: Option<PathBuf> = None;
    let mut port = 0usize;
    let mut timeout = Duration::from_secs(10);
    let mut payload = false;
    let mut args: Vec<String> = Vec::new();

    let mut p = lexopt::Parser::from_env();
    loop {
        match p.next() {
            Ok(None) => break,
            Ok(Some(arg)) => {
                use lexopt::prelude::*;
                match arg {
                    Short('d') | Long("device") => {
                        device = Some(p.value().unwrap_or_else(|e| die(e)).into())
                    }
                    Short('p') | Long("port") => {
                        port = p
                            .value()
                            .ok()
                            .and_then(|v| v.to_string_lossy().parse().ok())
                            .unwrap_or_else(|| die("bad --port"))
                    }
                    Short('t') | Long("timeout") => {
                        let s: u64 = p
                            .value()
                            .ok()
                            .and_then(|v| v.to_string_lossy().parse().ok())
                            .unwrap_or_else(|| die("bad --timeout"));
                        timeout = Duration::from_secs(s);
                    }
                    Long("payload") => payload = true,
                    Short('h') | Long("help") => {
                        print!("{USAGE}");
                        return;
                    }
                    Value(v) => args.push(v.to_string_lossy().into_owned()),
                    _ => die("unknown option; try --help"),
                }
            }
            Err(e) => die(e),
        }
    }

    let Some(command) = args.first().map(String::as_str) else {
        print!("{USAGE}");
        exit(1);
    };

    let mut c = sit_client::open(device.as_ref(), port)
        .unwrap_or_else(|e| die(format!("cannot reach the SIT port: {e}")));
    if !c.via_proxy() {
        eprintln!(
            "sit-tool: warning: talking to the device node directly. If ModemManager \
             is running it will lose frames to this process, and so will we."
        );
    }

    match command {
        "query" | "payload" | "raw" => {
            let Some(id) = args.get(1) else {
                die("expected a MESSAGE_ID")
            };
            let id = parse_id(id);
            let token = c.next_token();
            let req = match command {
                "query" => sit::build_query(id, token),
                _ => {
                    let mut body = args.get(2).map(|h| parse_hex(h)).unwrap_or_default();
                    if command == "payload" {
                        // The reserved word the layouts assume is already there.
                        let mut with = vec![0u8; 4];
                        with.append(&mut body);
                        body = with;
                    }
                    sit::frame_header(id, token, &body)
                }
            };
            let rsp = c
                .command(&req, timeout)
                .unwrap_or_else(|e| die(format!("0x{id:04x}: {e}")));
            show(&rsp, payload);
        }
        "monitor" => {
            let secs: u64 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(u64::MAX);
            let until = std::time::Instant::now() + Duration::from_secs(secs.min(86_400));
            println!("monitoring indications; ^C to stop");
            while std::time::Instant::now() < until {
                match c.read_frame(Duration::from_secs(1)) {
                    Ok(f) => match ims::describe(&f) {
                        Some(d) => {
                            println!("{d}");
                            if payload && f.len() > sit::HEADER_SIZE {
                                hexdump("payload", &f[sit::HEADER_SIZE..]);
                            }
                        }
                        None => show(&f, payload),
                    },
                    Err(sit_client::Error::Timeout) => continue,
                    Err(e) => die(e),
                }
            }
        }
        "bands" => match args.get(1).map(String::as_str) {
            None => bands_show(&read_bands(&mut c, timeout)),
            Some("clear") => {
                let m = read_bands(&mut c, timeout);
                write_bands(&mut c, timeout, m.payload_unrestricted(), "clear");
            }
            Some("set") => {
                let Some(list) = args.get(2) else {
                    die("expected BAND[,BAND...]")
                };
                let want: Vec<u16> = list
                    .split(',')
                    .map(|b| b.trim().parse().unwrap_or_else(|_| die(format!("bad band {b:?}"))))
                    .collect();
                let m = read_bands(&mut c, timeout);
                let p = m
                    .payload_with_selection(&want, &[])
                    .unwrap_or_else(|e| die(format!("{e:?} (supported: {:?})", m.supported.lte)));
                write_bands(&mut c, timeout, p, &format!("set LTE {want:?}"));
            }
            Some(other) => die(format!("unknown bands subcommand {other:?}")),
        },
        "ims" => ims::run(&mut c, timeout, port, &args[1..], payload),
        other => die(format!("unknown command {other:?}; try --help")),
    }
}
