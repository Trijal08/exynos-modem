//! SMS, over both transports the CP uses.
//!
//! Which one carries a message depends on whether IMS is up, and the capture
//! shows both: on LTE with IMS registered the messages ride the AIMS group
//! (`0x0d1b` send, `0x0d1e` deliver, `0x0d1d` ack), and on 2G/3G -- or with IMS
//! down -- they ride the classic group (`0x0100`/`0x0101` send, `0x010c`
//! deliver, `0x0102` ack). The payloads are nearly the same, which is why one
//! parser and one ack builder serve both.
//!
//! In every direction the TS 23.040 TPDU is passed through untouched, so all
//! the encoding, decoding and multi-part reassembly stays with the caller --
//! ModemManager already does it, and none of it is Samsung-specific.

use crate::{expect_message, expect_ok_response, le32, msg_id, msg_type, SitError};

/// Fixed request body sizes (frames are 271 / 272 bytes).
const SEND_BODY_LEN: usize = 263;
const IMS_SEND_BODY_LEN: usize = 264;
/// The SMSC slot both send requests carry.
const SMSC_SLOT: usize = 13;
/// Offset of the SMSC slot inside the body (i.e. from `@8`).
const SEND_SMSC_AT: usize = 5;
const IMS_SEND_SMSC_AT: usize = 4;

/// Longest TPDU each send request has room for, after its SMSC slot and the
/// length byte that follows it.
pub const MAX_TPDU_LEN: usize = SEND_BODY_LEN - SEND_SMSC_AT - SMSC_SLOT - 1;
const _: () = assert!(MAX_TPDU_LEN < IMS_SEND_BODY_LEN - IMS_SEND_SMSC_AT - SMSC_SLOT);
/// Longest SMSC field (its own length byte plus the address) that fits.
pub const MAX_SMSC_LEN: usize = SMSC_SLOT - 1;

/// A message the network delivered, from `NEW_SMS` (0x010c) or its IMS
/// counterpart (0x0d1e).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SmsDeliver {
    /// 1 in every captured frame; the RIL 3GPP/3GPP2 format selector.
    pub format: u8,
    /// The TS 23.040 TPDU exactly as it arrived, SMSC included.
    pub pdu: Vec<u8>,
    /// Whether it came over IMS rather than the CS group. Only decides which
    /// ack to send back.
    pub over_ims: bool,
    /// Whether this is a delivery report rather than a message. The PDU says so
    /// too (it is an SMS-STATUS-REPORT); this just saves the caller decoding it
    /// to find out which indication arrived.
    pub status_report: bool,
}

/// Write the SMSC into a send request's fixed slot. `smsc` is the TS 23.040
/// field -- its own length byte, then the type-of-address and the digits --
/// exactly as [`parse_smsc_address`] returns it. It may be empty, which asks
/// the CP to use the SMSC the card configured.
fn put_smsc(body: &mut [u8], at: usize, smsc: &[u8], outer_length: bool) -> Result<(), SitError> {
    if smsc.len() > MAX_SMSC_LEN {
        return Err(SitError::ArgTooLong("SMSC address"));
    }
    if smsc.is_empty() {
        return Ok(());
    }
    if outer_length {
        // The classic send repeats the field behind a total-length byte, which
        // is the shape GET_SMSC_ADDRESS hands back.
        body[at] = smsc.len() as u8;
        body[at + 1..at + 1 + smsc.len()].copy_from_slice(smsc);
    } else {
        body[at..at + smsc.len()].copy_from_slice(smsc);
    }
    Ok(())
}

/// Build a `SEND_SMS` (0x0100) request, or `SEND_SMS_EXPECT_MORE` (0x0101) when
/// more parts of the same message follow.
///
/// The two are the same 271-byte frame and differ only in the id: a captured
/// ten-part message went out as nine `EXPECT_MORE` and one plain `SEND_SMS`,
/// with the CP's message reference running on across all ten.
pub fn build_send_sms(
    token: u16,
    smsc: &[u8],
    tpdu: &[u8],
    expect_more: bool,
) -> Result<Vec<u8>, SitError> {
    if tpdu.is_empty() || tpdu.len() > MAX_TPDU_LEN {
        return Err(SitError::ArgTooLong("SMS TPDU"));
    }
    let mut body = vec![0u8; SEND_BODY_LEN];
    // body[4] is a flag byte, zero in every captured frame.
    put_smsc(&mut body, SEND_SMSC_AT, smsc, true)?;
    let len_at = SEND_SMSC_AT + SMSC_SLOT;
    body[len_at] = tpdu.len() as u8;
    body[len_at + 1..len_at + 1 + tpdu.len()].copy_from_slice(tpdu);

    let id = if expect_more {
        msg_id::SEND_SMS_EXPECT_MORE
    } else {
        msg_id::SEND_SMS
    };
    Ok(crate::frame_header(id, token, &body))
}

/// Build an IMS `SEND_SMS` (0x0d1b) request. Same fields as the classic one,
/// minus the leading flag byte and the SMSC's repeated length.
pub fn build_ims_send_sms(token: u16, smsc: &[u8], tpdu: &[u8]) -> Result<Vec<u8>, SitError> {
    if tpdu.is_empty() || tpdu.len() > MAX_TPDU_LEN {
        return Err(SitError::ArgTooLong("SMS TPDU"));
    }
    let mut body = vec![0u8; IMS_SEND_BODY_LEN];
    put_smsc(&mut body, IMS_SEND_SMSC_AT, smsc, false)?;
    let len_at = IMS_SEND_SMSC_AT + SMSC_SLOT;
    body[len_at] = tpdu.len() as u8;
    body[len_at + 1..len_at + 1 + tpdu.len()].copy_from_slice(tpdu);
    Ok(crate::frame_header(msg_id::IMS_SEND_SMS, token, &body))
}

/// Parse the reply to any of the three send requests: the CP's message
/// reference for the message it accepted.
///
/// RIL's `RIL_SMS_Response` also carries an ack PDU and an error code; both
/// slots are zero in every captured reply, so only the reference is returned.
pub fn parse_send_sms_result(frame: &[u8]) -> Result<u32, SitError> {
    expect_message(
        frame,
        &[
            (msg_id::SEND_SMS, msg_type::RESPONSE),
            (msg_id::SEND_SMS_EXPECT_MORE, msg_type::RESPONSE),
            (msg_id::IMS_SEND_SMS, msg_type::RESPONSE),
        ],
    )?;
    le32(frame, 12)
}

/// Parse a delivered message or a delivery report, from either transport.
///
/// An indication carries no status word, so its payload starts right after the
/// header: `u8 format @8`, `u8 pdu_len @9`, then the TPDU. Only the fixed frame
/// size differs between the two ids (254 vs 255 bytes). Every part
/// of a concatenated message arrives as its own indication and needs its own
/// ack -- the reassembly header is inside the TPDU, where the caller handles it.
///
/// A delivery report (`0x010d`) arrives in the same shape and the same size, so
/// it is decoded here too. The corpus has no status report at all -- the
/// Android messaging app never asked for one -- so acknowledging it was
/// inferred from RIL; hardware since confirmed the CP accepts that ack and that
/// the report carries the message reference the send returned.
pub fn parse_new_sms(frame: &[u8]) -> Result<SmsDeliver, SitError> {
    let hdr = expect_message(
        frame,
        &[
            (msg_id::NEW_SMS, msg_type::INDICATION),
            (msg_id::NEW_SMS_STATUS_REPORT, msg_type::INDICATION),
            (msg_id::IMS_NEW_SMS, msg_type::INDICATION),
        ],
    )?;
    let format = *frame.get(8).ok_or(SitError::Truncated)?;
    let len = *frame.get(9).ok_or(SitError::Truncated)? as usize;
    let pdu = frame.get(10..10 + len).ok_or(SitError::Truncated)?.to_vec();
    if pdu.is_empty() {
        return Err(SitError::Malformed("empty SMS PDU"));
    }
    Ok(SmsDeliver {
        format,
        pdu,
        over_ims: hdr.id == msg_id::IMS_NEW_SMS,
        status_report: hdr.id == msg_id::NEW_SMS_STATUS_REPORT,
    })
}

/// Build the acknowledgement a delivered message has to be answered with --
/// `0x0102` for the CS group, `0x0d1d` for the IMS one, with identical bodies.
///
/// Both words read 1 in all fifteen captured acks, and there is no failure
/// sample anywhere in the corpus, so which of them is the result and which the
/// cause is unknown and only the success case can be built. Skipping the ack is
/// not an option: the CP holds the message until it is answered.
pub fn build_sms_ack(token: u16, over_ims: bool) -> Vec<u8> {
    let mut body = vec![0u8; 13];
    body[4..8].copy_from_slice(&1u32.to_le_bytes());
    body[8..12].copy_from_slice(&1u32.to_le_bytes());
    let id = if over_ims {
        msg_id::IMS_SMS_ACK
    } else {
        msg_id::SMS_ACK
    };
    crate::frame_header(id, token, &body)
}

/// Build a `GET_SMSC_ADDRESS` (0x0108) query: a bare 12-byte frame.
pub fn build_get_smsc_address(token: u16) -> Vec<u8> {
    crate::build_query(msg_id::GET_SMSC_ADDRESS, token)
}

/// Parse a `GET_SMSC_ADDRESS` (0x0108) reply: `u8 len @12` then the TS 23.040
/// service-centre field, which is returned whole (its own length byte, the
/// type-of-address, and the digits) because that is what a send request wants
/// back.
pub fn parse_smsc_address(frame: &[u8]) -> Result<Vec<u8>, SitError> {
    expect_ok_response(frame, msg_id::GET_SMSC_ADDRESS)?;
    let len = *frame.get(12).ok_or(SitError::Truncated)? as usize;
    if len > MAX_SMSC_LEN {
        return Err(SitError::FieldTooLong("SMSC address"));
    }
    Ok(frame.get(13..13 + len).ok_or(SitError::Truncated)?.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic service centre and a synthetic destination, both in the
    /// 001/01 test network: never a real subscriber's.
    const SMSC: [u8; 7] = [0x06, 0x91, 0x00, 0x10, 0x00, 0x00, 0x00];
    /// SMS-SUBMIT, no user-data header, four septets of text.
    const TPDU: [u8; 17] = [
        0x01, 0x00, 0x0b, 0x91, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0xf0, 0x00, 0x00, 0x04, 0xd4,
        0xf2, 0x9c,
    ];

    #[test]
    fn send_sms_and_expect_more_share_one_frame() {
        let plain = build_send_sms(0x0284, &SMSC, &TPDU, false).unwrap();
        assert_eq!(plain.len(), 271);
        assert_eq!(&plain[..6], &[0x00, 0x00, 0x00, 0x01, 0x0f, 0x01]);
        assert_eq!(plain[12], 0); // the flag byte the CP always gets as zero
        assert_eq!(plain[13], SMSC.len() as u8); // the repeated total length
        assert_eq!(&plain[14..14 + SMSC.len()], &SMSC);
        assert_eq!(plain[26], TPDU.len() as u8);
        assert_eq!(&plain[27..27 + TPDU.len()], &TPDU);

        // Only the id changes when more parts follow.
        let more = build_send_sms(0x0284, &SMSC, &TPDU, true).unwrap();
        assert_eq!(&more[2..4], &msg_id::SEND_SMS_EXPECT_MORE.to_le_bytes());
        assert_eq!(&more[8..], &plain[8..]);

        // The IMS frame drops the flag byte and the repeated length.
        let ims = build_ims_send_sms(0x0284, &SMSC, &TPDU).unwrap();
        assert_eq!(ims.len(), 272);
        assert_eq!(&ims[12..12 + SMSC.len()], &SMSC);
        assert_eq!(ims[25], TPDU.len() as u8);
        assert_eq!(&ims[26..26 + TPDU.len()], &TPDU);

        // An SMSC-less request asks the CP to use the card's own.
        let bare = build_send_sms(1, &[], &TPDU, false).unwrap();
        assert!(bare[13..26].iter().all(|b| *b == 0));
        assert_eq!(bare[26], TPDU.len() as u8);
    }

    #[test]
    fn send_sms_rejects_what_will_not_fit() {
        let long = vec![0u8; MAX_TPDU_LEN + 1];
        assert!(matches!(
            build_send_sms(1, &SMSC, &long, false),
            Err(SitError::ArgTooLong("SMS TPDU"))
        ));
        assert!(matches!(
            build_ims_send_sms(1, &SMSC, &long),
            Err(SitError::ArgTooLong("SMS TPDU"))
        ));
        assert!(matches!(
            build_send_sms(1, &SMSC, &[], false),
            Err(SitError::ArgTooLong("SMS TPDU"))
        ));
        let wide = [0u8; MAX_SMSC_LEN + 1];
        assert!(matches!(
            build_send_sms(1, &wide, &TPDU, false),
            Err(SitError::ArgTooLong("SMSC address"))
        ));
    }

    #[test]
    fn send_result_is_the_message_reference() {
        for id in [
            msg_id::SEND_SMS,
            msg_id::SEND_SMS_EXPECT_MORE,
            msg_id::IMS_SEND_SMS,
        ] {
            let mut resp = vec![0u8; 265];
            resp[..2].copy_from_slice(&[msg_type::RESPONSE, 0]);
            resp[2..4].copy_from_slice(&id.to_le_bytes());
            resp[4..6].copy_from_slice(&265u16.to_le_bytes());
            resp[12] = 0xb1;
            assert_eq!(parse_send_sms_result(&resp).unwrap(), 0xb1);
        }
    }

    /// One deliver frame per transport, differing only in id and total size.
    fn deliver(id: u16, total: usize, pdu: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; total];
        f[..2].copy_from_slice(&[msg_type::INDICATION, 0]);
        f[2..4].copy_from_slice(&id.to_le_bytes());
        f[4..6].copy_from_slice(&(total as u16).to_le_bytes());
        f[8] = 1; // 3GPP
        f[9] = pdu.len() as u8;
        f[10..10 + pdu.len()].copy_from_slice(pdu);
        f
    }

    /// The prefix of a captured deliver frame, with a synthetic service centre
    /// and sender: an indication has no status word, so the payload starts at
    /// `@8` and the PDU's own length byte is the third payload byte.
    #[test]
    fn new_sms_decodes_on_both_transports() {
        let pdu = [0x07u8, 0x91, 0x00, 0x10, 0x04, 0x0b, 0x91, 0x00, 0x10];

        let frame = deliver(msg_id::NEW_SMS, 254, &pdu);
        // The layout the live frames pinned down: format, length, then a PDU
        // that starts with its own service-centre length byte.
        assert_eq!(&frame[8..11], &[1, pdu.len() as u8, 0x07]);

        let cs = parse_new_sms(&frame).unwrap();
        assert_eq!(cs.format, 1);
        assert_eq!(cs.pdu, pdu);
        assert!(!cs.over_ims);

        let ims = parse_new_sms(&deliver(msg_id::IMS_NEW_SMS, 255, &pdu)).unwrap();
        assert_eq!(ims.pdu, pdu);
        assert!(ims.over_ims);
        assert!(!ims.status_report);

        // A delivery report arrives in the same shape on the CS transport.
        let report = parse_new_sms(&deliver(msg_id::NEW_SMS_STATUS_REPORT, 254, &pdu)).unwrap();
        assert!(report.status_report);
        assert!(!report.over_ims);
        assert_eq!(report.pdu, pdu);

        // A length past the end of the frame is refused, and so is an empty PDU.
        let mut cut = deliver(msg_id::NEW_SMS, 20, &pdu);
        cut[9] = 200;
        assert!(matches!(parse_new_sms(&cut), Err(SitError::Truncated)));
        let mut empty = deliver(msg_id::NEW_SMS, 254, &pdu);
        empty[9] = 0;
        assert!(matches!(parse_new_sms(&empty), Err(SitError::Malformed(_))));
    }

    /// The ack is the same 21 bytes on both transports, only the id differs.
    #[test]
    fn ack_matches_the_captured_bytes() {
        let cs = build_sms_ack(0x0282, false);
        assert_eq!(cs.len(), 21);
        assert_eq!(&cs[..8], &[0x00, 0x00, 0x02, 0x01, 0x15, 0x00, 0x82, 0x02]);
        assert_eq!(&cs[12..21], &[1, 0, 0, 0, 1, 0, 0, 0, 0]);

        let ims = build_sms_ack(0x0282, true);
        assert_eq!(&ims[2..4], &msg_id::IMS_SMS_ACK.to_le_bytes());
        assert_eq!(&ims[8..], &cs[8..]);
    }

    #[test]
    fn smsc_address_round_trip() {
        let req = build_get_smsc_address(0x13);
        assert_eq!(req.len(), 12);
        assert_eq!(&req[..8], &[0x00, 0x00, 0x08, 0x01, 0x0c, 0x00, 0x13, 0x00]);

        let mut resp = vec![0u8; 25];
        resp[..2].copy_from_slice(&[msg_type::RESPONSE, 0]);
        resp[2..4].copy_from_slice(&msg_id::GET_SMSC_ADDRESS.to_le_bytes());
        resp[4..6].copy_from_slice(&25u16.to_le_bytes());
        resp[12] = SMSC.len() as u8;
        resp[13..13 + SMSC.len()].copy_from_slice(&SMSC);
        assert_eq!(parse_smsc_address(&resp).unwrap(), SMSC);

        // The address the reply hands back is what a send request wants.
        let sent = build_send_sms(1, &parse_smsc_address(&resp).unwrap(), &TPDU, false).unwrap();
        assert_eq!(&sent[13..14 + SMSC.len()], &resp[12..13 + SMSC.len()]);

        resp[12] = (MAX_SMSC_LEN + 1) as u8;
        assert!(matches!(
            parse_smsc_address(&resp),
            Err(SitError::FieldTooLong(_))
        ));
    }
}
