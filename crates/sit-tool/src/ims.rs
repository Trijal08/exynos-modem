// SPDX-License-Identifier: GPL-2.0-or-later
//
//! Drive the CP's own IMS stack far enough to find out whether it will register.
//!
//! The sequence here is the one downstream performs, in the order the capture
//! shows it: bring up the `ims` PDN, start the IMS stack, push the
//! configuration it cannot invent, hand it the address and proxies the PDN was
//! granted, then wait for the CP to say whether it registered.
//!
//! Everything is hand-driven on purpose. Wiring this into the ModemManager
//! plugin before the CP has answered would mean committing plugin code against
//! an unproven hypothesis; the answer belongs on hardware first.

use std::time::{Duration, Instant};

use samsung_aims as aims;
use samsung_sit as sit;
use sit_client::SitClient;

use crate::{die, show};

/// The context id the IMS PDN takes. Downstream uses 3 next to the default
/// APN's 2; ours has to differ from ModemManager's, which is 1.
pub const IMS_CID: u8 = 3;

/// The configuration the CP needs before it can register.
///
/// Two groups, concatenated into one push because the CP applies a hidden-menu
/// set when the `more_expected` run ends: the device identity that makes up the
/// SIP `User-Agent`, and the carrier's IMS parameters. Values are the ones
/// decoded from the captured frames for this device on o2 -- 1300-byte SIP MTU,
/// 32 s timers F and J, the conference factory URI and the AMR/EVS payload
/// descriptions are that carrier's overrides, and the rest are AOSP defaults.
///
/// `TRACE NEEDED`: this is a fixed set, so it is right for exactly one carrier.
/// The real source is Android's per-carrier `CarrierSettings` protobuf, which is
/// where a plugin implementation has to read it from.
fn ims_config() -> aims::HiddenMenu {
    use aims::hidden_menu::tag as t;
    aims::HiddenMenu::new()
        // --- device identity; the CP builds its User-Agent from these ---
        .int(t::SIP_TIMER_TA_MS, 30)
        .int(t::SIP_TIMER_TE_MS, 30)
        .int(t::SIP_TIMER_TG_MS, 30)
        .int(t::SIP_TIMER_TI_MS, 30)
        .int(t::SIP_TIMER_TK_MS, 30)
        .string(t::UA_MANUFACTURER, "Google")
        .string(t::UA_MODEL, "Pixel9a")
        .string(t::UA_SOFTWARE_VERSION, "CP2A.260705.006")
        .string(t::UA_PRODUCT_LINE, "SH000000")
        .string(t::UA_OS_VERSION, "17")
        .string(
            t::USER_AGENT,
            "Google Pixel9a Android 17 CP2A.260705.006 EU01454",
        )
        .int(1044, 1) // geolocation PIDF, VoWiFi emergency
        .int(1045, 0) // geolocation PIDF, VoLTE emergency
        .int(t::RTT_SUPPORTED, 1)
        // --- carrier IMS parameters ---
        .int(t::SESSION_EXPIRES_TIMER_SEC, 1800)
        .string(t::PHONE_CONTEXT_URI, "")
        .int(t::SIP_URI_TYPE, 1)
        .int(t::MINIMUM_SESSION_EXPIRES_TIMER_SEC, 600)
        .int(t::IPV4_MTU_SIZE, 1300)
        .int(t::IPV6_MTU_SIZE, 1300)
        .int(t::PRACK_ENABLED_FOR_18X, 1)
        .int(t::SIP_OVER_IPSEC_ENABLED, 1)
        .string(
            t::CONFERENCE_FACTORY_URI,
            "teleconferenceuri-factory@telefonica.de",
        )
        .int(t::CONFERENCE_SUBSCRIBE_TYPE, 1)
        .int(t::FLASH_SIP_TIMER_TQOS_MS, 8000)
        .int(t::AUDIO_RTP_INACTIVITY_TIMER_MS, 10000)
        .int(t::RINGBACK_TIMER_MS, 180000)
        .int(t::RINGING_TIMER_MS, 180000)
        .string(t::XCAP_AS_SERVER_FQDN, "")
        .int(t::XCAP_AS_SERVER_PORT, 80)
        .int(t::XCAP_AS_TRANSPORT_TYPE, 0)
        .string(t::XCAP_BSF_SERVER_FQDN, "")
        .int(t::XCAP_BSF_SERVER_PORT, 80)
        .int(t::XCAP_BSF_TRANSPORT_TYPE, 0)
        .int(t::SIP_SERVER_PORT_NUMBER, 5060)
        .int(t::SIP_TIMER_T1_MS, 2000)
        .int(t::SIP_TIMER_T2_MS, 16000)
        .int(t::SIP_TIMER_T4_MS, 17000)
        .int(t::SIP_TIMER_TB_MS, 128000)
        .int(t::SIP_TIMER_TC_MS, 210000)
        .int(t::SIP_TIMER_TD_MS, 130000)
        .int(t::SIP_TIMER_TF_MS, 32000)
        .int(t::SIP_TIMER_TH_MS, 128000)
        .int(t::SIP_TIMER_TJ_MS, 32000)
        .int(t::GRUU_ENABLED, 0)
        .int(t::IPSEC_AUTHENTICATION_ALGORITHM, 6)
        .int(t::IPSEC_ENCRYPTION_ALGORITHM, 7)
        .int(t::REGISTRATION_EXPIRY_TIMER_SEC, 600000)
        .int(t::REGISTRATION_RETRY_BASE_TIMER_MS, 30000)
        .int(t::REGISTRATION_RETRY_MAX_TIMER_MS, 1800000)
        .int(t::REGISTRATION_SUBSCRIBE_EXPIRY_TIMER_SEC, 600000)
        .int(t::SESSION_REFRESHER_TYPE, 255)
        .int(t::SESSION_PRIVACY_TYPE, 0)
        .int(t::VOICE_QOS_PRECONDITION_ENABLED, 15)
        .int(t::MEDIA_ALLOWED_ON_DEFAULT_BEARER, 0)
        .int(t::SRVCC_SUPPORT_ENABLED, 15)
        .int(t::AUDIO_INACTIVITY_HANDLING, 21)
        .int(t::AUDIO_RTCP_INACTIVITY_TIMER_MS, 20000)
        .int(t::TIMER_MO_REQUEST_TIMEOUT_MS, 5000)
        .int(t::OIP_SOURCE_FROM_HEADER, 1)
        .int(t::AUDIO_CODEC_CAPABILITY, 5)
        .bytes(t::AMR_WB_PAYLOAD_DESCRIPTION, &[0x68, 0x01, 0xff, 0x00])
        .bytes(t::AMR_NB_PAYLOAD_DESCRIPTION, &[0x66, 0x01, 0xff, 0x00])
        .bytes(
            t::EVS_PAYLOAD_DESCRIPTION,
            &[
                0x7e, 0x06, 0x01, 0x00, 0x07, 0x00, 0x02, 0x00, 0x0f, 0x01, 0x00, 0x00, 0x01, 0xff,
                0xff, 0xff,
            ],
        )
        .int(t::AUDIO_AS_BANDWIDTH, 41)
        .int(t::AUDIO_RR_BANDWIDTH, 2000)
        .int(t::AUDIO_RS_BANDWIDTH, 600)
        .bytes(t::TEXT_CODEC_CAPABILITY, &[0x6f, 0x70])
        .int(t::TEXT_AS_BANDWIDTH, 4)
        .int(t::TEXT_RR_BANDWIDTH, 51)
        .int(t::TEXT_RS_BANDWIDTH, 153)
        .int(t::NETWORK_INITIATED_USSD_SUPPORTED, 0)
        .bytes(t::DTMF_PAYLOAD_DESCRIPTION, &[0x60, 0x61])
        .int(t::EPSFB_SILENT_RETRY_ERROR, 0)
        .int(t::VOLTE_VOWIFI_SILENT_RETRY, 0)
        .int(t::VOLTE_VOWIFI_RETRY_ERROR_CODE, 0)
        .int(t::SIPMSG_MTU_CHECK, 1)
}

/// Send a request and report the CP's status byte, dying on anything but 0.
fn expect_ok(c: &mut SitClient, timeout: Duration, req: &[u8], what: &str) -> Vec<u8> {
    let rsp = c
        .command(req, timeout)
        .unwrap_or_else(|e| die(format!("{what}: {e}")));
    let status = rsp.get(sit::STATUS_OFFSET).copied().unwrap_or(0xff);
    println!("  {what}: status={status}");
    if status != 0 {
        die(format!(
            "{what} refused: {}",
            sit::status_name(status)
        ));
    }
    rsp
}

/// Bring up the `ims` PDN and report what the network granted.
fn ims_pdn(c: &mut SitClient, timeout: Duration, cid: u8) -> sit::DataCall {
    let token = c.next_token();
    let req = sit::build_setup_data_call(
        token,
        cid,
        "ims",
        sit::PdpType::Ipv4v6,
        sit::apn_type::IMS,
        &sit::ApnAuth::default(),
    )
    .unwrap_or_else(|e| die(format!("build SETUP_DATA_CALL: {e:?}")));
    let rsp = expect_ok(c, timeout.max(Duration::from_secs(30)), &req, "SETUP_DATA_CALL(ims)");
    let dc = sit::parse_data_call(&rsp).unwrap_or_else(|e| die(format!("decode 0x0600: {e:?}")));
    println!(
        "  ims PDN: cid={} active={} cause={} v6={:?} mtu={}",
        dc.cid, dc.active, dc.cause, dc.address.v6, dc.mtu
    );
    println!(
        "  P-CSCF: v4={:?} v6={:?}",
        dc.pcscf.v4, dc.pcscf.v6
    );
    dc
}

/// Watch for the CP's verdict, printing every AIMS indication on the way.
fn await_registration(c: &mut SitClient, secs: u64) {
    let until = Instant::now() + Duration::from_secs(secs);
    println!("\nwatching for AIMS_REGISTRATION (0x0d05) for {secs}s...");
    while Instant::now() < until {
        let frame = match c.read_frame(Duration::from_secs(1)) {
            Ok(f) => f,
            Err(sit_client::Error::Timeout) => continue,
            Err(e) => die(e),
        };
        let Ok(h) = sit::SitHeader::parse(&frame) else {
            continue;
        };
        if !(0x0d00..=0x0dff).contains(&h.id) {
            continue;
        }
        match aims::parse_registration(&frame) {
            Ok(r) => {
                println!(
                    "  {} state={:?} feature={} status={}",
                    aims::message_name(h.id).unwrap_or("AIMS"),
                    r.state,
                    r.feature,
                    r.status_code
                );
                if !r.uris.is_empty() {
                    println!("  P-Associated-URI: {}", r.uris);
                }
                if !r.reason.is_empty() {
                    println!("  reason: {}", r.reason);
                }
                if r.state == aims::RegState::Registered {
                    println!("\nREGISTERED -- the CP's IMS stack is up.");
                    return;
                }
            }
            Err(_) => println!(
                "  {} (0x{:04x}) len={}",
                aims::message_name(h.id).unwrap_or("unnamed AIMS"),
                h.id,
                h.length
            ),
        }
    }
    println!("\nno registration within {secs}s.");
}

/// Follow AIMS call indications, optionally answering the first ring.
///
/// The MT path is the interesting one: an incoming call arriving here as
/// `CALL_RING` rather than on the CS group is the network's own statement that
/// it believes this UE does voice over IMS.
fn follow_call(c: &mut SitClient, timeout: Duration, secs: u64, answer: bool) {
    let until = Instant::now() + Duration::from_secs(secs);
    println!("following AIMS call indications for {secs}s...");
    let mut answered = false;
    while Instant::now() < until {
        let f = match c.read_frame(Duration::from_secs(1)) {
            Ok(f) => f,
            Err(sit_client::Error::Timeout) => continue,
            Err(e) => die(e),
        };
        let Ok(h) = sit::SitHeader::parse(&f) else { continue };
        match h.id {
            aims::ind_id::CALL_RING => match aims::parse_call_ring(&f) {
                Ok(r) => {
                    println!(
                        "  RING  id={} type={} from={:?} name={:?}",
                        r.call_id, r.call_type, r.number, r.display_name
                    );
                    if answer && !answered {
                        answered = true;
                        let token = c.next_token();
                        expect_ok(c, timeout, &aims::build_answer(token), "ANSWER");
                    }
                }
                Err(e) => println!("  RING (undecodable: {e:?})"),
            },
            aims::ind_id::CALL_STATUS => match aims::parse_call_status(&f) {
                Ok(s) => {
                    println!(
                        "  STATE id={} {:?} reason={} media={}{}",
                        s.call_id,
                        s.state,
                        s.state_reason,
                        s.media_direction,
                        if s.state == aims::CallState::Released {
                            format!(" end-cause={}", s.end_cause)
                        } else {
                            String::new()
                        }
                    );
                    if s.state == aims::CallState::Released {
                        return;
                    }
                }
                Err(e) => println!("  STATE (undecodable: {e:?})"),
            },
            // The CS group, which is where a call lands if the network did not
            // believe we do IMS voice. Worth seeing rather than filtering out.
            sit::msg_id::CALL_STATE_CHANGED => println!("  CS CALL_STATE_CHANGED (0x0009)"),
            id if (0x0d00..=0x0dff).contains(&id) => println!(
                "  {} (0x{id:04x}) len={}",
                aims::message_name(id).unwrap_or("unnamed AIMS"),
                h.length
            ),
            _ => {}
        }
    }
    println!("done.");
}

pub fn run(c: &mut SitClient, timeout: Duration, port: usize, args: &[String], payload: bool) {
    let stack = aims::Stack::for_port(port as u8);
    match args.first().map(String::as_str) {
        Some("status") | None => {
            // An unprovisioned CP answers success with an all-zero value, so
            // this distinguishes "no IMS config" from "cannot ask".
            let token = c.next_token();
            let req = aims::build_get_hidden_menu_item(token, aims::hidden_menu::tag::USER_AGENT);
            let rsp = c
                .command(&req, timeout)
                .unwrap_or_else(|e| die(format!("GET_HIDDEN_MENU_ITEM: {e}")));
            show(&rsp, payload);
            let body = &rsp[14.min(rsp.len())..];
            println!(
                "  hidden menu: {}",
                if body.iter().all(|&b| b == 0) {
                    "empty -- the CP holds no IMS configuration"
                } else {
                    "populated"
                }
            );
            let token = c.next_token();
            let list = c
                .command(&sit::build_get_data_call_list(token), timeout)
                .unwrap_or_else(|e| die(format!("GET_DATA_CALL_LIST: {e}")));
            show(&list, payload);
        }
        Some("up") => {
            let cid = args
                .get(1)
                .map(|s| s.parse().unwrap_or_else(|_| die("bad cid")))
                .unwrap_or(IMS_CID);
            println!("bringing up IMS on stack {} (cid {cid})", stack.stack_type);

            let dc = ims_pdn(c, timeout, cid);
            let Some(v6) = dc.address.v6 else {
                die("the ims PDN came up without an IPv6 address; nothing to register from")
            };
            if dc.pcscf.v4.is_empty() && dc.pcscf.v6.is_empty() {
                eprintln!(
                    "sit-tool: warning: the network sent no P-CSCF addresses. The CP has \
                     nowhere to send REGISTER, so this will not register."
                );
            }

            let token = c.next_token();
            expect_ok(c, timeout, &aims::build_stack_start(token, stack), "STACK_START");

            let menu = ims_config();
            let frames = aims::build_hidden_menu(c.next_token(), &menu)
                .unwrap_or_else(|e| die(format!("build hidden menu: {e:?}")));
            println!("  hidden menu: {} entries in {} frame(s)", menu.entries.len(), frames.len());
            for (i, f) in frames.iter().enumerate() {
                expect_ok(c, timeout, f, &format!("HIDDEN_MENU[{i}]"));
            }

            let mut info = aims::PdnInfo::for_ims(v6, dc.pcscf.v6.clone());
            info.pcscf_v4 = dc.pcscf.v4.clone();
            if let Some(v4) = dc.address.v4 {
                info.address_v4 = v4;
                info.ip_type = 3;
            }
            for (slot, d) in info.dns_v4.iter_mut().zip(&dc.dns) {
                if let Some(a) = d.v4 {
                    *slot = a;
                }
            }
            for (slot, d) in info.dns_v6.iter_mut().zip(&dc.dns) {
                if let Some(a) = d.v6 {
                    *slot = a;
                }
            }
            let token = c.next_token();
            let req = aims::build_add_pdn_info(token, &info)
                .unwrap_or_else(|e| die(format!("build ADD_PDN_INFO: {e:?}")));
            expect_ok(c, timeout, &req, "ADD_PDN_INFO");

            await_registration(c, args.get(2).and_then(|s| s.parse().ok()).unwrap_or(30));
        }
        Some("down") => {
            let cid = args
                .get(1)
                .map(|s| s.parse().unwrap_or_else(|_| die("bad cid")))
                .unwrap_or(IMS_CID);
            // Deregister before the stack goes, so the network sees a clean
            // REGISTER with Expires: 0 rather than a silent disappearance.
            let token = c.next_token();
            let req = aims::frame(aims::msg_id::DEREGISTRATION, token, &[2, 0x7e, 0, 0]);
            let _ = c.command(&req, timeout);
            println!("  DEREGISTRATION sent");
            let token = c.next_token();
            let _ = c.command(&aims::build_stack_stop(token, stack), timeout);
            println!("  STACK_STOP sent");
            let token = c.next_token();
            let req = sit::build_deactivate_data_call(token, cid, sit::DeactReason::Normal);
            let _ = c.command(&req, timeout);
            println!("  DEACTIVATE_DATA_CALL(cid {cid}) sent");
        }
        Some("listen") => {
            let secs = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(120);
            follow_call(c, timeout, secs, false);
        }
        Some("answer-next") => {
            let secs = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(120);
            follow_call(c, timeout, secs, true);
        }
        Some("answer") => {
            let token = c.next_token();
            expect_ok(c, timeout, &aims::build_answer(token), "ANSWER");
        }
        Some("hangup") => {
            let id = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(0);
            let reason = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(0);
            let token = c.next_token();
            expect_ok(c, timeout, &aims::build_hangup(token, id, reason), "HANGUP");
        }
        Some("dial") => {
            let Some(number) = args.get(1) else { die("expected a NUMBER") };
            let token = c.next_token();
            let req = aims::build_dial(token, number, aims::Clir::NetworkDefault)
                .unwrap_or_else(|e| die(format!("build DIAL: {e:?}")));
            expect_ok(c, timeout, &req, "DIAL");
            follow_call(c, timeout, args.get(2).and_then(|s| s.parse().ok()).unwrap_or(120), false);
        }
        Some(other) => die(format!("unknown ims subcommand {other:?}")),
    }
}

/// The registration indication, for anyone watching the wire rather than
/// driving it. Used by `monitor`.
pub fn describe(frame: &[u8]) -> Option<String> {
    let h = sit::SitHeader::parse(frame).ok()?;
    let name = aims::message_name(h.id)?;
    if h.id != aims::ind_id::REGISTRATION {
        return Some(name.to_string());
    }
    let r = aims::parse_registration(frame).ok()?;
    Some(format!(
        "{name} state={:?} status={} {}",
        r.state, r.status_code, r.uris
    ))
}
