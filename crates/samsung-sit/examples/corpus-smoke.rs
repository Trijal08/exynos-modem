//! Replay captured SIT frames through the codec and report what fails.
//!
//! The corpus is the instrumented downstream capture (`tmp/rild-trace/*.jsonl`
//! in the outer repo), which holds subscriber data and is not in git -- hence an
//! example taking paths on the command line rather than a test:
//!
//! ```text
//! cargo run -p samsung-sit --example corpus-smoke -- ../tmp/rild-trace/*.jsonl
//! ```
//!
//! Every record is a whole app-layer frame in `data_b64`. Each is routed to the
//! parser for its id and direction; a parser that rejects a frame the CP really
//! sent is a bug in us, so the run prints one line per distinct failure with a
//! sample. Requests are only header-checked -- the codec parses responses and
//! indications, not its own requests.

use std::collections::BTreeMap;
use std::process::ExitCode;

use samsung_sit as sit;

/// Minimal base64 decoder: the corpus is the only input and it is plain
/// standard-alphabet base64, so this avoids a dependency for one example.
fn b64(s: &str) -> Option<Vec<u8>> {
    let val = |c: u8| -> Option<u8> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        })
    };
    let s = s.trim().trim_end_matches('=').as_bytes();
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc = 0u32;
    let mut bits = 0u32;
    for &c in s {
        acc = (acc << 6) | val(c)? as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// Pull one `"key":"value"` or `"key":number` out of a JSONL record without a
/// JSON dependency. The corpus writer emits flat records with no escapes in the
/// fields used here.
fn field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{key}\":");
    let rest = &line[line.find(&pat)? + pat.len()..];
    let rest = rest.trim_start();
    if let Some(stripped) = rest.strip_prefix('"') {
        Some(&stripped[..stripped.find('"')?])
    } else {
        let end = rest
            .find(|c: char| c != '-' && !c.is_ascii_digit() && c != '.')
            .unwrap_or(rest.len());
        Some(&rest[..end])
    }
}

/// Run the parser that owns this (id, type), if any. `Ok(None)` means "no
/// parser claims it", which is not a failure.
fn parse(id: u16, frame: &[u8]) -> Option<Result<(), sit::SitError>> {
    use sit::msg_id as m;
    fn squash<T>(r: Result<T, sit::SitError>) -> Option<Result<(), sit::SitError>> {
        Some(r.map(|_| ()))
    }
    match id {
        m::GET_RADIO_POWER | m::RADIO_STATE_CHANGED => squash(sit::parse_radio_state(frame)),
        m::GET_SIM_STATUS => squash(sit::parse_sim_status(frame)),
        m::SIM_IO => squash(sit::parse_sim_io(frame)),
        m::SIM_OPEN_CHANNEL_WITH_P2 => squash(sit::parse_sim_open_channel(frame)),
        m::SIM_TRANSMIT_APDU_CHANNEL => squash(sit::parse_sim_transmit_apdu(frame)),
        m::SIM_CLOSE_CHANNEL => squash(sit::parse_sim_close_channel(frame)),
        m::GET_FACILITY_LOCK => squash(sit::parse_facility_lock(frame)),
        m::GET_SIM_SLOT_STATUS | m::SIM_SLOT_STATUS_CHANGED => {
            squash(sit::parse_sim_slot_status(frame))
        }
        m::SETUP_DATA_CALL => squash(sit::parse_data_call(frame)),
        m::DATA_CALL_LIST_CHANGED | m::GET_DATA_CALL_LIST => {
            squash(sit::parse_data_call_list(frame))
        }
        m::GET_VOICE_REGISTRATION | m::GET_DATA_REGISTRATION => {
            squash(sit::parse_registration(frame))
        }
        m::GET_OPERATOR | m::SERVING_NETWORK => squash(sit::parse_operator(frame)),
        m::QUERY_NETWORK_SELECTION_MODE => squash(sit::parse_network_selection_mode(frame)),
        m::SET_NETWORK_SELECTION_MANUAL => squash(sit::parse_network_selection_manual_ack(frame)),
        m::NET_SCAN_RESULT => squash(sit::parse_net_scan_result(frame)),
        m::GET_PS_SERVICE => squash(sit::parse_ps_service(frame)),
        m::GET_ALLOWED_NETWORK_TYPE_BITMAP => squash(sit::parse_allowed_network_type_bitmap(frame)),
        m::GET_CELL_INFO_LIST => squash(sit::parse_cell_info_list(frame)),
        m::GET_SIGNAL_STRENGTH | m::SIGNAL_STRENGTH_CHANGED => squash(sit::parse_signal(frame)),
        m::GET_CALL_LIST => squash(sit::parse_call_list(frame)),
        m::NEW_SMS | m::NEW_SMS_STATUS_REPORT | m::IMS_NEW_SMS => squash(sit::parse_new_sms(frame)),
        m::SEND_SMS | m::SEND_SMS_EXPECT_MORE | m::IMS_SEND_SMS => {
            squash(sit::parse_send_sms_result(frame))
        }
        m::GET_SMSC_ADDRESS => squash(sit::parse_smsc_address(frame)),
        m::GET_NITZ_TIME => squash(sit::parse_nitz_time(frame)),
        m::CARRIER_CONFIG_SIM_INFO => squash(sit::parse_carrier_sim_info(frame)),
        _ => None,
    }
}

fn main() -> ExitCode {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    if paths.is_empty() {
        eprintln!("usage: corpus-smoke <trace.jsonl>...");
        return ExitCode::FAILURE;
    }

    let mut total = 0usize;
    let mut parsed = 0usize;
    let mut unclaimed: BTreeMap<u16, usize> = BTreeMap::new();
    // (id, direction, error text) -> (count, one sample frame)
    let mut failures: BTreeMap<(u16, u8, String), (usize, Vec<u8>)> = BTreeMap::new();
    let mut header_bad = 0usize;
    let mut requests = 0usize;

    for path in &paths {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) => {
                eprintln!("{path}: {e}");
                return ExitCode::FAILURE;
            }
        };
        for line in text.lines() {
            let Some(data) = field(line, "data_b64").and_then(b64) else {
                continue;
            };
            total += 1;

            // Every frame must at least be a well-formed header of the declared
            // length -- that is the framing the transport relies on.
            match sit::SitHeader::parse(&data) {
                Ok(h) if h.length as usize == data.len() => {
                    // The codec parses what the CP sends, not what we send it.
                    if h.msg_type == sit::msg_type::REQUEST {
                        requests += 1;
                        continue;
                    }
                    let Some(result) = parse(h.id, &data) else {
                        *unclaimed.entry(h.id).or_default() += 1;
                        continue;
                    };
                    parsed += 1;
                    if let Err(e) = result {
                        let key = (h.id, h.msg_type, e.to_string());
                        let slot = failures.entry(key).or_insert((0, data.clone()));
                        slot.0 += 1;
                    }
                }
                _ => header_bad += 1,
            }
        }
    }

    println!(
        "frames {total}, header ok {}, requests skipped {requests}, parsed {parsed}",
        total - header_bad
    );
    if header_bad > 0 {
        println!("MALFORMED HEADERS: {header_bad}");
    }

    let mut ids: Vec<_> = unclaimed.iter().collect();
    ids.sort_by_key(|(_, n)| std::cmp::Reverse(**n));
    print!("no parser for {} ids:", ids.len());
    for (id, n) in ids.iter().take(12) {
        print!(" 0x{id:04x}({n})");
    }
    println!();

    if failures.is_empty() {
        println!("PASS: every claimed frame parsed");
        return ExitCode::SUCCESS;
    }

    println!("\nFAILURES ({} distinct):", failures.len());
    for ((id, ty, err), (count, sample)) in &failures {
        let kind = match *ty {
            0 => "req",
            1 => "resp",
            _ => "ind",
        };
        let head: Vec<String> = sample.iter().take(16).map(|b| format!("{b:02x}")).collect();
        println!(
            "  0x{id:04x} {kind} x{count}: {err}\n    {}",
            head.join(" ")
        );
    }
    ExitCode::FAILURE
}
