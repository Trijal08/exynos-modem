//! Tests against bytes actually seen on the wire.
//!
//! The CHPP fixtures are lifted verbatim from the 2026-08-10 capture of the
//! stock `gnssd`, and specifically from the run that never achieved a fix --
//! so they exercise the framing without carrying anyone's location into the
//! repository. The position path is tested with a synthetic record instead,
//! for the same reason; its field offsets are the ones validated on hardware
//! against `dumpsys location`.

use super::*;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

// Real frames, device->host unless noted.
const F_TX: &str = "6843001000000a0000000100000000050100e803de274d32";
const F_RX: &str = "6843002001000a0000000100000000050100e803c81dd7a5";
/// CHPP discovery response: the service descriptor naming "BETP".
const F_DISCOVERY: &str = "6843000002012a0000000f0100000100b434c14d9c6646c78ff9\
f5d910a4d2bd424554500000000000000000000000000100000062c5a56d";

#[test]
fn crc32_matches_the_reference_vector() {
    // The canonical IEEE CRC-32 check value; if this drifts, every frame below
    // would still agree with itself and silently accept a wrong polynomial.
    assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
}

#[test]
fn real_frames_parse_and_crc_check() {
    for (name, raw) in [("tx", F_TX), ("rx", F_RX), ("discovery", F_DISCOVERY)] {
        let buf = hex(raw);
        let frames: Vec<_> = chpp_frames(&buf).collect();
        assert_eq!(frames.len(), 1, "{name}: expected exactly one frame");
        // Framing consumed the whole buffer: preamble + header + payload + CRC.
        assert_eq!(2 + 8 + frames[0].payload.len() + 4, buf.len(), "{name}");
    }
}

#[test]
fn frames_round_trip_through_the_encoder() {
    let buf = hex(F_RX);
    let f = chpp_frames(&buf).next().unwrap();
    // Re-encoding a captured frame must reproduce it byte for byte, which
    // pins the header layout and the CRC span together.
    assert_eq!(chpp_encode(&f), buf);
}

#[test]
fn a_corrupted_crc_is_rejected() {
    let mut buf = hex(F_RX);
    let n = buf.len();
    buf[n - 1] ^= 0xFF;
    assert_eq!(chpp_frames(&buf).count(), 0);
}

#[test]
fn framing_resynchronises_across_burst_padding() {
    // Reads are 64-byte bursts zero-padded between frames, so a parser that
    // assumes back-to-back framing desynchronises on the first short frame.
    let mut buf = hex(F_RX);
    buf.extend_from_slice(&[0u8; 40]);
    buf.extend_from_slice(&hex(F_TX));
    assert_eq!(chpp_frames(&buf).count(), 2);
}

#[test]
fn incremental_chpp_decoder_handles_split_reads_and_discards_consumed_bytes() {
    let frame = hex(F_RX);
    let mut decoder = ChppDecoder::new();

    decoder.push(&[0, 0, CHPP_PREAMBLE[0]]);
    assert!(decoder.next_frame().is_none());
    assert_eq!(decoder.buffered_len(), 1, "retain a split preamble only");

    decoder.push(&frame[1..9]);
    assert!(
        decoder.next_frame().is_none(),
        "header without body is partial"
    );
    decoder.push(&frame[9..]);
    let got = decoder.next_frame().expect("complete frame");
    assert_eq!(got.as_frame(), chpp_frames(&frame).next().unwrap());
    assert_eq!(decoder.buffered_len(), 0, "valid input is consumed");
}

#[test]
fn incremental_chpp_decoder_skips_a_bad_frame_and_resynchronises() {
    let mut bad = hex(F_RX);
    *bad.last_mut().unwrap() ^= 0x80;
    let good = hex(F_DISCOVERY);
    let mut decoder = ChppDecoder::new();
    decoder.push(&bad);
    decoder.push(&[0; 19]);
    decoder.push(&good);
    let got = decoder.next_frame().expect("frame after corrupt candidate");
    assert_eq!(got.as_frame(), chpp_frames(&good).next().unwrap());
    assert!(decoder.next_frame().is_none());
}

fn framed_dump(flags: u16, midsid: u16, data: &[u8], trailer: Option<u32>) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&BETP_STREAM_PREAMBLE);
    out.extend_from_slice(&(data.len() as u16).to_le_bytes());
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&midsid.to_le_bytes());
    out.extend_from_slice(data);
    if let Some(value) = trailer {
        out.extend_from_slice(&value.to_le_bytes());
    }
    out.extend_from_slice(&BETP_STREAM_TERMINATOR);
    out
}

#[test]
fn dump_decoder_recovers_sequence_framed_log_text() {
    let mut body = vec![2, 7, 0, 0, 0, 0];
    body.extend_from_slice(&13_566u32.to_le_bytes());
    body.extend_from_slice(b"Start time set back by 0 ms\0");
    let frame = framed_dump(0x4002, MIDSID_LOG_TEXT, &body, Some(0x1234));

    let mut decoder = DumpDecoder::new();
    decoder.push(&[0xff, 0xa0]);
    assert!(decoder.next_frame().is_none());
    decoder.push(&frame[1..12]);
    assert!(decoder.next_frame().is_none());
    decoder.push(&frame[12..]);

    let got = decoder.next_frame().expect("complete dump frame");
    assert_eq!(got.protocol(), 2);
    assert_eq!(got.sequence(), Some(0x1234));
    assert_eq!(dump_message_name(got.midsid), Some("LOG_TEXT"));
    let log = got.log_text().expect("LOG_TEXT body");
    assert_eq!(log.prefix, &[2, 7, 0, 0, 0, 0]);
    assert_eq!(log.receiver_ms, 13_566);
    assert_eq!(log.text, "Start time set back by 0 ms");
    assert_eq!(decoder.buffered_len(), 0);
}

#[test]
fn dump_decoder_validates_crc_framing_and_keeps_unknown_ids() {
    let body = b"opaque binary";
    let mut covered = Vec::new();
    covered.extend_from_slice(&(body.len() as u16).to_le_bytes());
    covered.extend_from_slice(&0x8002u16.to_le_bytes());
    covered.extend_from_slice(&0x7777u16.to_le_bytes());
    covered.extend_from_slice(body);
    let good = framed_dump(0x8002, 0x7777, body, Some(crc32(&covered)));
    let mut bad = good.clone();
    let trailer = 8 + body.len();
    bad[trailer] ^= 1;

    let mut decoder = DumpDecoder::new();
    decoder.push(&bad);
    decoder.push(&good);
    let got = decoder.next_frame().expect("valid frame after bad CRC");
    assert_eq!(got.midsid, 0x7777);
    assert_eq!(got.data, body);
    assert_eq!(dump_message_name(got.midsid), None);
}

#[test]
fn discovery_names_the_betp_service() {
    let buf = hex(F_DISCOVERY);
    let f = chpp_frames(&buf).next().unwrap();
    let (app, inner) = app_header(f.payload).unwrap();
    assert_eq!(app.command, 1);
    // ChppServiceDescriptor: 16-byte uuid, then a 16-byte name.
    assert_eq!(
        &inner[..16],
        &hex("b434c14d9c6646c78ff9f5d910a4d2bd")[..],
        "service uuid"
    );
    assert_eq!(&inner[16..20], b"BETP");
}

/// Build a geodetic record with known values at the validated offsets.
fn synthetic_geodetic() -> Vec<u8> {
    let mut d = vec![0u8; 160];
    d[22..24].copy_from_slice(&2026u16.to_le_bytes());
    d[24] = 8;
    d[25] = 10;
    d[26] = 16;
    d[27] = 1;
    d[28..30].copy_from_slice(&23456u16.to_le_bytes());
    d[30..32].copy_from_slice(&18u16.to_le_bytes());
    d[48..52].copy_from_slice(&123_456_789i32.to_le_bytes()); // 12.3456789
    d[52..56].copy_from_slice(&(-987_654_321i32).to_le_bytes()); // -98.7654321
    d[56..60].copy_from_slice(&58_173i32.to_le_bytes()); // 581.73 m
    d[60..64].copy_from_slice(&53_410i32.to_le_bytes()); // 534.10 m
    d[64..66].copy_from_slice(&31u16.to_le_bytes()); // 0.31 m/s
    d[66..68].copy_from_slice(&22_480u16.to_le_bytes()); // 224.80 deg
    d[80..84].copy_from_slice(&5_320u32.to_le_bytes()); // 53.20 m
    d[84..88].copy_from_slice(&962u32.to_le_bytes()); // 9.62 m
    d
}

#[test]
fn geodetic_decodes_its_verified_fields() {
    let g = Geodetic::parse(&synthetic_geodetic()).unwrap();
    assert_eq!(
        (g.year, g.month, g.day, g.hour, g.minute),
        (2026, 8, 10, 16, 1)
    );
    assert_eq!(g.ms_in_minute, 23456);
    assert_eq!(g.leap_seconds, 18);
    assert!((g.lat_deg - 12.345_678_9).abs() < 1e-9);
    assert!((g.lon_deg - -98.765_432_1).abs() < 1e-9);
    assert!((g.alt_ellipsoid_m - 581.73).abs() < 1e-9);
    assert!((g.alt_msl_m - 534.10).abs() < 1e-9);
    // The geoid separation is what identified the altitude pair in the first
    // place, and it is what $GPGGA needs alongside MSL altitude.
    assert!((g.geoid_separation_m() - 47.63).abs() < 1e-9);
    // The tail, confirmed against dumpsys on the matching fix.
    assert!((g.speed_mps - 0.31).abs() < 1e-9);
    assert!((g.course_deg - 224.80).abs() < 1e-9);
    assert!((g.h_acc_m - 53.20).abs() < 1e-9);
    assert!((g.v_acc_m - 9.62).abs() < 1e-9);
}

#[test]
fn geodetic_rejects_a_short_or_impossible_record() {
    assert!(Geodetic::parse(&[0u8; 16]).is_none());
    let mut d = synthetic_geodetic();
    d[48..52].copy_from_slice(&1_000_000_000i32.to_le_bytes()); // 100 degrees
    assert!(Geodetic::parse(&d).is_none());
}

/// Recompute an NMEA checksum, i.e. read the sentence back the way a consumer
/// would, so the test does not merely re-run the code under test.
fn nmea_checksum_ok(s: &str) -> bool {
    let s = s.trim_end_matches("\r\n");
    let (body, sum) = match (s.strip_prefix('$'), s.rfind('*')) {
        (Some(_), Some(star)) => (&s[1..star], &s[star + 1..]),
        _ => return false,
    };
    let want = u8::from_str_radix(sum, 16).unwrap();
    body.bytes().fold(0u8, |a, b| a ^ b) == want
}

#[test]
fn nmea_sentences_are_well_formed() {
    let g = Geodetic::parse(&synthetic_geodetic()).unwrap();
    let gga = g.to_gga();
    let rmc = g.to_rmc();

    assert!(
        gga.starts_with("$GPGGA,160123.46,1220.7407,N,09845.9259,W,1,,10.6,534.1,M,47.6,M,,*"),
        "got {gga}"
    );
    // 0.31 m/s is 0.6 knots.
    assert!(
        rmc.starts_with("$GPRMC,160123.46,A,1220.7407,N,09845.9259,W,0.6,224.8,100826,,,A*"),
        "got {rmc}"
    );
    for s in [&gga, &rmc] {
        assert!(s.ends_with("\r\n"), "sentences are CRLF terminated");
        assert!(nmea_checksum_ok(s), "bad checksum in {s:?}");
    }
}

#[test]
fn nmea_hemispheres_and_zero_padding() {
    let mut d = synthetic_geodetic();
    d[48..52].copy_from_slice(&(-12_345_678i32).to_le_bytes()); // -1.2345678
    d[52..56].copy_from_slice(&12_345_678i32.to_le_bytes()); // 1.2345678
    let g = Geodetic::parse(&d).unwrap();
    // Degrees are fixed width -- 2 for latitude, 3 for longitude -- so a
    // single-digit degree must keep its leading zeros or consumers mis-parse.
    assert!(g.to_gga().contains(",0114.0741,S,00114.0741,E,"));
}

#[test]
fn positions_walks_a_whole_stream() {
    // A stream carrying only the position-free capture frames yields nothing,
    // which is the same answer the Python decoder gave for that capture.
    let mut buf = hex(F_RX);
    buf.extend_from_slice(&hex(F_DISCOVERY));
    assert!(positions(&buf).is_empty());
}

#[test]
fn records_carry_proto_alongside_midsid() {
    // Layout confirmed in the gnssd decompilation: SingleRawBetpToDecodedOSP
    // forms the codec's id as midsid | (proto << 16).
    let mut inner = vec![0u8; 16 + 4];
    inner[0..2].copy_from_slice(&MIDSID_GEODETIC.to_le_bytes());
    inner[2..4].copy_from_slice(&2u16.to_le_bytes());
    inner[12..14].copy_from_slice(&16u16.to_le_bytes());
    inner[14..16].copy_from_slice(&4u16.to_le_bytes());
    let recs = betp_records(&inner);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].midsid, MIDSID_GEODETIC);
    assert_eq!(recs[0].proto, 2);
    assert_eq!(recs[0].osp_id(), 0x0002_0143);
}

#[test]
fn uplink_records_follow_the_next_offset_chain() {
    // Layout from chppBetpClientSendGnssMessage: 20-byte header, declared
    // length at [16..18], data length at [18..20], offset-to-next at [12..14].
    // Two chained records, the second terminating with next = 0.
    let mut u = vec![0u8; 20 + 4 + 20 + 2];
    // record 0: midsid 0x3348, proto 2, 4 bytes of data, next at +24
    u[0..2].copy_from_slice(&0x3348u16.to_le_bytes());
    u[2..4].copy_from_slice(&2u16.to_le_bytes());
    u[12..14].copy_from_slice(&24u16.to_le_bytes());
    u[16..18].copy_from_slice(&20u16.to_le_bytes());
    u[18..20].copy_from_slice(&4u16.to_le_bytes());
    // record 1 at offset 24: midsid 0x06d7, 2 bytes, end of chain
    u[24..26].copy_from_slice(&0x06d7u16.to_le_bytes());
    u[26..28].copy_from_slice(&2u16.to_le_bytes());
    u[40..42].copy_from_slice(&20u16.to_le_bytes()); // 24 + 16
    u[42..44].copy_from_slice(&2u16.to_le_bytes()); // 24 + 18

    let recs = betp_records_tx(&u);
    assert_eq!(recs.len(), 2);
    assert_eq!((recs[0].midsid, recs[0].data.len()), (0x3348, 4));
    assert_eq!((recs[1].midsid, recs[1].data.len()), (0x06d7, 2));
    // The downlink parser must not silently "work" on an uplink datagram.
    assert!(betp_records(&u).is_empty());
}

#[test]
fn fragmented_datagrams_are_reassembled() {
    // Two packets carrying one datagram: the first sets the unfinished flag,
    // the second clears it.  Parsing them as two datagrams is what silently
    // lost 45% of the fixes in the capture before reassembly existed.
    let a = chpp_encode(&ChppFrame {
        flags: CHPP_FLAG_UNFINISHED,
        packet_code: 0,
        ack_seq: 0,
        seq: 0,
        payload: &[0x10, 0x02, 0x00, 0x00, 0x03, 0x00], // app header, split here
    });
    let mut rec = vec![0u8; 16 + 2];
    rec[0..2].copy_from_slice(&0x1234u16.to_le_bytes());
    rec[12..14].copy_from_slice(&16u16.to_le_bytes());
    rec[14..16].copy_from_slice(&2u16.to_le_bytes());
    let b = chpp_encode(&ChppFrame {
        flags: 0,
        packet_code: 0,
        ack_seq: 0,
        seq: 1,
        payload: &rec,
    });

    let mut stream = a.clone();
    stream.extend_from_slice(&b);
    stream.extend_from_slice(&b); // transport retransmission at the same seq
    let dgrams = chpp_datagrams(&stream);
    assert_eq!(dgrams.len(), 1, "two packets plus retransmit, one datagram");

    let (app, inner) = app_header(&dgrams[0]).unwrap();
    assert_eq!((app.handle, app.command), (BETP_HANDLE, BETP_CMD_RX));
    let recs = betp_records(inner);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].midsid, 0x1234);

    // Without reassembly the first packet is a 6-byte "datagram" whose record
    // area is empty, and the second has no app header at all.
    assert!(app_header(&rec).is_none() || betp_records(&rec[6..]).is_empty());
}

mod link_tests {
    use super::{hex, F_TX};
    use crate::link::*;
    use crate::*;

    fn first_frame(bytes: &[u8]) -> ChppFrame<'_> {
        chpp_frames(bytes).next().expect("encodes to a valid frame")
    }

    #[test]
    fn packet_code_splits_into_attribute_and_error() {
        // The capture's codes: 16 = reset, 32 = reset-ack, 5 = out-of-order.
        assert_eq!(attr(16), ATTR_RESET);
        assert_eq!(attr(32), ATTR_RESET_ACK);
        assert_eq!((attr(5), err(5)), (ATTR_NONE, ERR_ORDER));
    }

    #[test]
    fn open_sends_reset_and_completes_on_reset_ack() {
        let mut l = Link::new();
        let Action::Send(bytes) = l.open() else {
            panic!()
        };
        assert_eq!(l.state(), State::Resetting);
        assert_eq!(attr(first_frame(&bytes).packet_code), ATTR_RESET);
        assert_eq!(
            bytes,
            hex(F_TX),
            "RESET must carry the captured transport configuration"
        );

        let ack = chpp_encode(&ChppFrame {
            flags: 0,
            packet_code: ATTR_RESET_ACK,
            ack_seq: 0,
            seq: 0,
            payload: &[],
        });
        assert!(l.on_frame(&first_frame(&ack)).is_empty());
        assert_eq!(l.state(), State::Open);
    }

    /// RESET_ACK is sequence zero, and application payload must remain blocked
    /// until the peer acknowledges that reset packet.
    #[test]
    fn a_device_reset_blocks_application_traffic_until_acknowledged() {
        let mut l = Link::new();
        let config = hex("0100000000050100e803");
        let reset = chpp_encode(&ChppFrame {
            flags: 0,
            packet_code: ATTR_RESET,
            ack_seq: 1,
            seq: 0,
            payload: &config,
        });

        let acts = l.on_frame(&first_frame(&reset));
        let Some(Action::Send(bytes)) = acts.into_iter().next() else {
            panic!("a device RESET must be acknowledged")
        };
        let ack = first_frame(&bytes);
        assert_eq!(attr(ack.packet_code), ATTR_RESET_ACK);
        assert_eq!(ack.seq, 0, "RESET_ACK restarts the sequence space");
        assert_eq!(
            ack.payload, config,
            "RESET_ACK must carry the local captured configuration"
        );
        assert_eq!(l.state(), State::Resetting);
        assert!(l.send(b"too early").is_none());

        let stale_ack = chpp_encode(&ChppFrame {
            flags: 0,
            packet_code: ATTR_NONE,
            ack_seq: 0,
            seq: 0,
            payload: &[],
        });
        assert!(l.on_frame(&first_frame(&stale_ack)).is_empty());
        assert_eq!(l.state(), State::Resetting);

        let peer_ack = chpp_encode(&ChppFrame {
            flags: 0,
            packet_code: ATTR_NONE,
            ack_seq: 1,
            seq: 0,
            payload: &[],
        });
        assert!(l.on_frame(&first_frame(&peer_ack)).is_empty());
        assert_eq!(l.state(), State::Open);

        let Some(Action::Send(bytes)) = l.send(b"application") else {
            panic!()
        };
        assert_eq!(
            first_frame(&bytes).seq,
            1,
            "the first application packet adopts the peer's ackSeq"
        );
    }

    #[test]
    fn nothing_is_sent_before_the_link_is_open() {
        let mut l = Link::new();
        assert!(l.send(b"payload").is_none());
    }

    /// Drive a link to Open so the data-path tests start from a real state.
    fn opened() -> Link {
        let mut l = Link::new();
        l.open();
        let ack = chpp_encode(&ChppFrame {
            flags: 0,
            packet_code: ATTR_RESET_ACK,
            ack_seq: 0,
            seq: 0,
            payload: &[],
        });
        l.on_frame(&first_frame(&ack));
        l
    }

    #[test]
    fn a_fragmented_datagram_is_delivered_once_complete() {
        let mut l = opened();
        let a = chpp_encode(&ChppFrame {
            flags: CHPP_FLAG_UNFINISHED,
            packet_code: 0,
            ack_seq: 0,
            seq: 1,
            payload: b"hello ",
        });
        let acts = l.on_frame(&first_frame(&a));
        assert!(
            !acts.iter().any(|a| matches!(a, Action::Deliver(_))),
            "an unfinished fragment must not be delivered"
        );

        let b = chpp_encode(&ChppFrame {
            flags: 0,
            packet_code: 0,
            ack_seq: 0,
            seq: 2,
            payload: b"world",
        });
        let acts = l.on_frame(&first_frame(&b));
        let delivered: Vec<_> = acts
            .iter()
            .filter_map(|a| match a {
                Action::Deliver(d) => Some(d.clone()),
                _ => None,
            })
            .collect();
        assert_eq!(delivered, vec![b"hello world".to_vec()]);
    }

    #[test]
    fn an_out_of_order_packet_is_not_consumed() {
        let mut l = opened();
        // Expecting seq 1; seq 7 arrives.
        let bad = chpp_encode(&ChppFrame {
            flags: 0,
            packet_code: 0,
            ack_seq: 0,
            seq: 7,
            payload: b"jumped",
        });
        let acts = l.on_frame(&first_frame(&bad));
        assert!(!acts.iter().any(|a| matches!(a, Action::Deliver(_))));
        let Action::Send(reply) = &acts[0] else {
            panic!()
        };
        assert_eq!(err(first_frame(reply).packet_code), ERR_ORDER);

        // The expected packet still lands afterwards, proving the out-of-order
        // one did not advance the sequence.
        let good = chpp_encode(&ChppFrame {
            flags: 0,
            packet_code: 0,
            ack_seq: 0,
            seq: 1,
            payload: b"in order",
        });
        assert!(l
            .on_frame(&first_frame(&good))
            .iter()
            .any(|a| matches!(a, Action::Deliver(d) if d == b"in order")));
    }

    #[test]
    fn acknowledgements_advertise_the_next_expected_sequence() {
        let mut l = opened();
        let f = chpp_encode(&ChppFrame {
            flags: 0,
            packet_code: 0,
            ack_seq: 0,
            seq: 1,
            payload: b"x",
        });
        let acts = l.on_frame(&first_frame(&f));
        let Action::Send(ack) = acts.last().unwrap() else {
            panic!()
        };
        // ackSeq is the *next* expected, so receiving seq 1 acknowledges with 2.
        assert_eq!(first_frame(ack).ack_seq, 2);
        assert_eq!(first_frame(ack).seq, 0, "bare ACK does not consume seq");
    }

    #[test]
    fn a_duplicate_payload_is_reacked_without_redelivery() {
        let mut l = opened();
        let f = chpp_encode(&ChppFrame {
            flags: 0,
            packet_code: 0,
            ack_seq: 0,
            seq: 1,
            payload: b"once",
        });
        assert!(l
            .on_frame(&first_frame(&f))
            .iter()
            .any(|a| matches!(a, Action::Deliver(d) if d == b"once")));

        let acts = l.on_frame(&first_frame(&f));
        assert!(!acts.iter().any(|a| matches!(a, Action::Deliver(_))));
        let Action::Send(ack) = &acts[0] else {
            panic!()
        };
        assert_eq!(err(first_frame(ack).packet_code), ERR_NONE);
        assert_eq!(first_frame(ack).ack_seq, 2);
    }
}

#[test]
fn a_reset_ack_adopts_the_peers_sequence_number() {
    use crate::link::*;
    // Observed on hardware: the receiver's RESET_ACK carries ack=1, because
    // our RESET consumed sequence 0. Assuming our own numbering instead makes
    // the device answer every later packet with ERR_ORDER and send nothing --
    // a silence that looks like an unresponsive receiver rather than a bug.
    let mut l = Link::new();
    l.open();
    let ack = chpp_encode(&ChppFrame {
        flags: 0,
        packet_code: ATTR_RESET_ACK,
        ack_seq: 1,
        seq: 0,
        payload: &[],
    });
    l.on_frame(&chpp_frames(&ack).next().unwrap());
    let Some(Action::Send(next)) = l.send(b"x") else {
        panic!()
    };
    assert_eq!(chpp_frames(&next).next().unwrap().seq, 1);
}

/// The chain carries two sizes: this record's at +12 and the *next*
/// record's at +14, both zero only on the last. A single-record datagram
/// cannot tell a correct encoder from one that always writes zero, so pin
/// it with a batch -- which is also the shape the daemon actually sends.
#[test]
fn a_batched_uplink_chains_this_size_and_the_next() {
    let a = [0u8; 11];
    let b = [0u8; 13];
    let dg = betp_encode_tx(&[(0x0365, 2, &a[..]), (0x0465, 2, &b[..])]);

    let r0 = 6; // after the 6-byte application header
    let at = |o: usize| u16::from_le_bytes([dg[o], dg[o + 1]]);
    assert_eq!(at(r0 + 12), (20 + a.len()) as u16, "record 0: own size");
    assert_eq!(at(r0 + 14), (20 + b.len()) as u16, "record 0: next size");

    let r1 = r0 + 20 + a.len();
    assert_eq!(at(r1), 0x0465, "record 1 follows immediately");
    assert_eq!(at(r1 + 12), 0, "last record ends the chain");
    assert_eq!(at(r1 + 14), 0, "last record has no next");
    // N * 20 + 26 + data, the daemon's own allocation: 6 of that 26 is the
    // application header, the remaining 20 is slack it sends on every datagram.
    assert_eq!(dg.len(), 2 * 20 + 26 + a.len() + b.len());
}

/// The captured session-open datagram, byte for byte. This is the strongest
/// test in the crate: it pins the application header, both chain fields, the
/// record order, every payload and the trailing slack against what the stock
/// daemon actually wrote on a boot that fixed in twenty seconds.
#[test]
fn session_open_reproduces_the_captured_datagram() {
    let want = hex(
        "10020000020084ff0200010000000000000015001d001400010000de10020009000000000000001d00210014000900002f60000000000000650402000d0000000000000021002b0014000d00e803000001e60500000a000000d706020017000000000000002b00140014001700010001645f000000030000000000000000000000000003de120200000000000000000000000000140000000000000000000000000000000000000000000000",
    );
    assert_eq!(session_open_batch(1000), want);
    assert_eq!(want.len(), 172, "5 * 20 + 26 + 46");
}
