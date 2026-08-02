// SPDX-License-Identifier: GPL-2.0-only
//
// sit-call -- a minimal, hand-driven CS voice-call tester for the mainline
// s5300 SIT control port (drivers/net/wwan/s5300_modem.c, WWAN_PORT_SIT).
// It drives DIAL/ANSWER/HANGUP and the GET_CALL_LIST poll using the
// samsung-sit codec, with a tiny blocking transport: one read()/write() per
// frame, exactly as the kernel FMT-queue path delivers them (see
// exynos-modem oem.rs). Throwaway bring-up validation; the real orchestration
// belongs in the ModemManager samsung-sit plugin's Voice interface.
//
// Transport is sit-client, so this goes through sit-proxy and no longer races
// ModemManager (or itself) for frames on the shared rxq. It used to open the
// device node directly and work around that race by convention -- `dial` /
// `monitor` / `list` owned the reads while they ran. That convention is gone;
// several sit-call invocations and MM can now be up at once.
//
// It only prints call state and the dialled/connected number, which on a test
// device is the operator's own subscriber data.

mod voice_hold;

use std::io;
use std::path::PathBuf;
use std::process::exit;
use std::time::Duration;

use sit_client::SitClient;

use samsung_sit::{
    build_answer, build_dial, build_get_call_list, build_hangup, build_query,
    build_set_radio_power, frame_length, msg_id, msg_type, parse_call_list, parse_radio_state,
    parse_registration, RadioState, HEADER_SIZE,
};

/// How long to wait for a response before giving up.
const REPLY_TIMEOUT: Duration = Duration::from_secs(10);
/// Poll slice while following a call; a quiet port between events is normal,
/// so this is a heartbeat rather than a deadline.
const SESSION_POLL: Duration = Duration::from_secs(5);

/// Blocking SIT transport over a single WWAN SIT port.
fn frame_id(frame: &[u8]) -> Option<u16> {
    if frame.len() < HEADER_SIZE {
        return None;
    }
    Some(u16::from_le_bytes([frame[2], frame[3]]))
}

fn frame_type(frame: &[u8]) -> u8 {
    *frame.first().unwrap_or(&0xff)
}

/// Transport status word (low u16 at offset 8) carried by every response;
/// 0 = RCM_E_SUCCESS.
fn status_of(frame: &[u8]) -> Option<u16> {
    frame
        .get(HEADER_SIZE..HEADER_SIZE + 2)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
}

/// Send a request and wait for its response, printing any indications that
/// arrived in the meantime. The client matches on (id, token), where this used
/// to match on id alone.
fn request_response(sit: &mut SitClient, req: &[u8], _want_id: u16) -> io::Result<Vec<u8>> {
    let rsp = sit
        .command(req, REPLY_TIMEOUT)
        .map_err(|e| io::Error::other(e.to_string()))?;
    for ind in sit.take_indications() {
        report(&ind);
    }
    Ok(rsp)
}

/// Print the decoded call list, or a compact line for anything else.
fn report(frame: &[u8]) {
    let id = frame_id(frame).unwrap_or(0xffff);
    if id == samsung_sit::msg_id::GET_CALL_LIST
        && frame_type(frame) == samsung_sit::msg_type::RESPONSE
    {
        match parse_call_list(frame) {
            Ok(calls) if calls.is_empty() => println!("  calls: (none)"),
            Ok(calls) => {
                for c in calls {
                    let dir = if c.incoming { "MT" } else { "MO" };
                    println!("  call[{}] {} {:?} {}", c.index, dir, c.state, c.number);
                }
            }
            Err(e) => println!("  call-list decode error: {:?}", e),
        }
    } else if frame_type(frame) == msg_type::RESPONSE {
        println!(
            "  <- id=0x{:04x} response status={} len={}",
            id,
            status_of(frame).map_or(-1, |s| s as i32),
            frame.len()
        );
    } else {
        println!("  <- id=0x{:04x} indication len={}", id, frame.len());
    }
}

/// Own the port's reads: print every frame, and re-poll GET_CALL_LIST whenever
/// the CP announces a state change (CALL_STATE_CHANGED, 0x0009). Runs until the
/// port closes or the process is killed.
fn session(sit: &mut SitClient) -> io::Result<()> {
    loop {
        let frame = match sit.read_frame(SESSION_POLL) {
            Ok(f) => f,
            // A quiet port is the normal state between call events.
            Err(sit_client::Error::Timeout) => continue,
            Err(e) => return Err(io::Error::other(e.to_string())),
        };
        if frame_length(&frame).is_err() {
            continue;
        }
        report(&frame);
        if frame_id(&frame) == Some(samsung_sit::msg_id::CALL_STATE_CHANGED) {
            let tok = sit.next_token();
            sit.send(&build_get_call_list(tok))
                .map_err(|e| io::Error::other(e.to_string()))?;
        }
    }
}

fn usage() -> ! {
    eprintln!(
        "usage: sit-call [--port PATH] <command>\n\
         commands:\n  \
           dial <number>   place a call, then follow its state (owns reads)\n  \
           monitor         watch call state / incoming calls (owns reads)\n  \
           list            print the current call list once\n  \
           answer          answer the current incoming call (fire-and-forget)\n  \
           hangup [id]     hang up call id (default 0) (fire-and-forget)\n  \
           radio-on        power the radio on (SET_RADIO_POWER)\n  \
           reg             print voice (CS) registration state\n  \
           voice-hold [PCM] open+prepare the AoC telephony PCM (device 4) and\n                  \
                       hold it so MODEM_START stays active (Ctrl-C releases);\n                  \
                       does not use the SIT port\n\
         --port takes a sit-proxy socket or a device node; the default is\n         \
         /run/sit-proxy/0, falling back to {}.   default PCM: /dev/snd/pcmC0D4p",
        sit_client::DEFAULT_DEVS[0]
    );
    exit(2);
}

fn main() {
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    let mut port: Option<PathBuf> = None;
    if let Some(i) = args.iter().position(|a| a == "--port") {
        port = Some(args.get(i + 1).cloned().unwrap_or_else(|| usage()).into());
        args.drain(i..=i + 1);
    }
    let cmd = args.first().cloned().unwrap_or_else(|| usage());

    // voice-hold drives the ALSA PCM, not the SIT port -- handle it before
    // opening the modem port so it works standalone (e.g. during a call placed
    // from another shell).
    if cmd == "voice-hold" {
        if let Err(e) = voice_hold::hold(args.get(1).map(|s| s.as_str())) {
            eprintln!("sit-call: voice-hold: {}", e);
            exit(1);
        }
        return;
    }

    let mut sit = match sit_client::open(port.as_ref(), 0) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("sit-call: cannot reach the SIT port: {}", e);
            exit(1);
        }
    };
    if !sit.via_proxy() {
        eprintln!(
            "sit-call: warning: talking to the device node directly; frames will \
             be lost if ModemManager is also running."
        );
    }

    let r = (|| -> io::Result<()> {
        match cmd.as_str() {
            "dial" => {
                let num = args.get(1).cloned().unwrap_or_else(|| usage());
                let tok = sit.next_token();
                let req =
                    build_dial(tok, &num).map_err(|e| io::Error::other(format!("{:?}", e)))?;
                println!("dial {} (token 0x{:04x})", num, tok);
                sit.send(&req).map_err(|e| io::Error::other(e.to_string()))?;
                session(&mut sit)
            }
            "monitor" => {
                let tok = sit.next_token();
                sit.send(&build_get_call_list(tok))
                    .map_err(|e| io::Error::other(e.to_string()))?;
                println!("monitoring (Ctrl-C to stop)");
                session(&mut sit)
            }
            "list" => {
                let tok = sit.next_token();
                let rsp = request_response(
                    &mut sit,
                    &build_get_call_list(tok),
                    samsung_sit::msg_id::GET_CALL_LIST,
                )?;
                report(&rsp);
                Ok(())
            }
            "answer" => {
                let tok = sit.next_token();
                sit.send(&build_answer(tok))
                    .map_err(|e| io::Error::other(e.to_string()))?;
                println!("answer sent (token 0x{:04x})", tok);
                Ok(())
            }
            "hangup" => {
                let id: u32 = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
                let tok = sit.next_token();
                sit.send(&build_hangup(tok, id))
                    .map_err(|e| io::Error::other(e.to_string()))?;
                println!("hangup call {} sent (token 0x{:04x})", id, tok);
                Ok(())
            }
            "radio-on" => {
                let tok = sit.next_token();
                let resp = request_response(
                    &mut sit,
                    &build_set_radio_power(tok, RadioState::On),
                    msg_id::SET_RADIO_POWER,
                )?;
                match parse_radio_state(&resp) {
                    Ok(s) => println!("radio: {:?}", s),
                    Err(e) => println!("radio (status {}): {:?}", status_of(&resp).unwrap_or(0), e),
                }
                Ok(())
            }
            "reg" => {
                let tok = sit.next_token();
                let resp = request_response(
                    &mut sit,
                    &build_query(msg_id::GET_VOICE_REGISTRATION, tok),
                    msg_id::GET_VOICE_REGISTRATION,
                )?;
                match parse_registration(&resp) {
                    Ok(r) => println!(
                        "voice reg: {} (state={} rat={})",
                        if r.registered {
                            "REGISTERED"
                        } else {
                            "not registered"
                        },
                        r.state,
                        r.radio_technology
                    ),
                    Err(e) => println!("voice reg decode error: {:?}", e),
                }
                Ok(())
            }
            _ => usage(),
        }
    })();

    if let Err(e) = r {
        eprintln!("sit-call: {}", e);
        exit(1);
    }
}
