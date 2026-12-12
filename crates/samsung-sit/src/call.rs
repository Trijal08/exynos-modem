//! CS voice call control: `DIAL` (0x0001), `ANSWER` (0x0004),
//! `HANGUP` (0x0008) requests and the `GET_CALL_LIST` (0x0000) poll that the
//! CP drives via the content-free `CALL_STATE_CHANGED` (0x0009) indication.
//!
//! Wire layouts reverse-engineered from `ProtocolCallBuilder::Build*` in
//! `vendor.radio.protocol.sit.stream.so` and byte-validated against a live
//! forced-2G capture (docs/subsystems/modem/reference/ims.md): `InitRequestHeader(..., id)` writes the
//! id as the SIT message number, so unlike the AIMS/IMS group these are native
//! SIT messages with typed builders. The request `id` byte is the SIT id
//! directly; `ConvertRilDefineToSitDefine` maps the RIL call-type and CLIR
//! enums to the SIT values pinned below (voice call type -> 1, default CLIR
//! -> 0).

use crate::{expect_ok_response, frame_header, le32, msg_id, SitError, HEADER_SIZE, STATUS_SIZE};

/// SIT call type for a normal voice call (`ConvertRilDefineToSitDefine(4, ...)`
/// for the RIL "voice" type; confirmed on the wire).
const CALL_TYPE_VOICE: u8 = 1;
/// Type-of-number byte: international (leading `+`) vs unknown/national.
const TON_INTERNATIONAL: u8 = 0x10;
const TON_UNKNOWN: u8 = 0x20;
/// The DIAL number field is a fixed 82-byte slot (frame 0x0f..0x61).
const DIAL_NUM_CAP: usize = 82;

/// RIL call state as carried in the `GET_CALL_LIST` records (stock
/// `RIL_CallState`; confirmed by the observed MO/MT transitions).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallState {
    Active,
    Holding,
    Dialing,
    Alerting,
    Incoming,
    Waiting,
    Unknown(u32),
}

impl CallState {
    fn from_wire(v: u32) -> Self {
        match v {
            0 => CallState::Active,
            1 => CallState::Holding,
            2 => CallState::Dialing,
            3 => CallState::Alerting,
            4 => CallState::Incoming,
            5 => CallState::Waiting,
            other => CallState::Unknown(other),
        }
    }

    /// The wire value this state came from; round-trips `from_wire`, including
    /// codes we do not model.
    pub fn to_wire(self) -> u32 {
        match self {
            CallState::Active => 0,
            CallState::Holding => 1,
            CallState::Dialing => 2,
            CallState::Alerting => 3,
            CallState::Incoming => 4,
            CallState::Waiting => 5,
            CallState::Unknown(other) => other,
        }
    }
}

/// One entry of the `GET_CALL_LIST` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Call {
    pub state: CallState,
    pub index: u32,
    /// True for a mobile-terminated (incoming) call.
    pub incoming: bool,
    pub number: String,
}

/// Build a `DIAL` (0x0001) request: 104 bytes. The number is copied verbatim
/// (a leading `+` is kept and selects the international TON); the call type is
/// fixed to voice.
pub fn build_dial(token: u16, number: &str) -> Result<Vec<u8>, SitError> {
    let num = number.as_bytes();
    if num.len() > DIAL_NUM_CAP {
        return Err(SitError::FieldTooLong("dial number"));
    }
    // body = frame[8..]: a 4-byte reserved word then the DIAL params.
    let mut body = vec![0u8; 96];
    body[4] = CALL_TYPE_VOICE; // frame 0x0c
    body[5] = 0; // flags (CUG/UUS present) -- unused for a basic call
    body[6] = num.len() as u8; // frame 0x0e: number length
    body[7..7 + num.len()].copy_from_slice(num); // frame 0x0f..
    body[89] = if number.starts_with('+') {
        TON_INTERNATIONAL
    } else {
        TON_UNKNOWN
    }; // frame 0x61
    body[90] = 1; // frame 0x62 (constant)
    body[91] = 0; // frame 0x63: CLIR = default
    Ok(frame_header(msg_id::DIAL, token, &body))
}

/// Build an `ANSWER` (0x0004) request: header + reserved word only, 12 bytes.
pub fn build_answer(token: u16) -> Vec<u8> {
    frame_header(msg_id::ANSWER, token, &[0u8; 4])
}

/// Build a `HANGUP` (0x0008) request for `call_id`: 20 bytes
/// (`u32 reserved, u32 call_id, u32 = 1`).
pub fn build_hangup(token: u16, call_id: u32) -> Vec<u8> {
    let mut body = [0u8; 12];
    body[4..8].copy_from_slice(&call_id.to_le_bytes()); // frame 0x0c
    body[8..12].copy_from_slice(&1u32.to_le_bytes()); // frame 0x10
    frame_header(msg_id::HANGUP, token, &body)
}

/// The `DTMF` digit field is a fixed 64-byte slot (frame 0x0d..0x4d), and the
/// builder clamps the count to it.
const DTMF_CAP: usize = 64;

/// The sixteen keys a DTMF keypad can send: RFC 4733's digits, letters and the
/// two symbols. The CP has no encoding for anything else.
fn is_dtmf_digit(digit: char) -> bool {
    digit.is_ascii_digit() || matches!(digit, 'A'..='D' | '*' | '#')
}

/// Build a `DTMF` (0x0003) request: 77 bytes.
///
/// This is the self-timed burst form -- it carries the whole run of digits and
/// the CP times each tone itself, so there is no release to pair with it.
///
/// Layout from `ProtocolCallBuilder::BuildDtmf(int, char *)`, which calls
/// `InitRequestHeader(..., 3, 77)` and then writes `min(count, 64)` as one byte
/// at frame 0x0c before copying the digits to frame 0x0d. Digits go on the wire
/// as their ASCII characters -- the vendor's parameter is a `char *` -- so '2'
/// is 0x32, not 2.
///
/// The other two ids in this group are deliberately not built. `DTMF_START`
/// (0x0005, 15 bytes) is `ProtocolCallBuilder::BuildDtmfStart(bool, unsigned
/// short)`, which writes that bool at frame 0x0c, a constant 1 at 0x0d and the
/// digit at 0x0e; nothing in any library we have calls it, so what the bool
/// selects is unknown and guessing it would put an undefined byte on the wire.
/// `DTMF_STOP` (0x0006) is header-only and would be meaningless after a burst
/// that is already finished.
pub fn build_dtmf(token: u16, digits: &str) -> Result<Vec<u8>, SitError> {
    if digits.is_empty() {
        return Err(SitError::Malformed("DTMF with no digits"));
    }
    if digits.len() > DTMF_CAP {
        return Err(SitError::ArgTooLong("DTMF digits"));
    }

    let mut body = [0u8; 4 + 1 + DTMF_CAP];
    let mut n = 0;
    for d in digits.chars() {
        let d = d.to_ascii_uppercase();
        if !is_dtmf_digit(d) {
            return Err(SitError::Malformed("not a DTMF digit"));
        }
        body[5 + n] = d as u8; // frame 0x0d onwards
        n += 1;
    }
    body[4] = n as u8; // frame 0x0c
    Ok(frame_header(msg_id::DTMF, token, &body))
}

/// Build a `GET_CALL_LIST` (0x0000) request: header + reserved word, 12 bytes.
pub fn build_get_call_list(token: u16) -> Vec<u8> {
    frame_header(msg_id::GET_CALL_LIST, token, &[0u8; 4])
}

/// Parse a `GET_CALL_LIST` (0x0000) response into its call records.
///
/// Layout after the 8-byte header + 4-byte status: `u32 count`, then `count`
/// fixed-stride records. Per record (offsets relative to the record start):
/// `u32 state`, `u32 index`, `u8 incoming @0x0a`, `u8 num_len @0x0e`,
/// `char number[] @0x0f`.
///
/// **Limitation:** only a single concurrent call was available to pin the
/// per-record stride, so multi-call frames (count > 1) are reported truncated
/// to the first record. That is sufficient for the current one-call-at-a-time
/// bring-up; the stride is TRACE NEEDED for conference/waiting scenarios.
pub fn parse_call_list(frame: &[u8]) -> Result<Vec<Call>, SitError> {
    expect_ok_response(frame, msg_id::GET_CALL_LIST)?;
    let base = HEADER_SIZE + STATUS_SIZE; // 12
    let count = le32(frame, base)?;
    if count == 0 {
        return Ok(Vec::new());
    }
    let rec = base + 4; // first record
    let state = CallState::from_wire(le32(frame, rec)?);
    let index = le32(frame, rec + 4)?;
    let incoming = *frame.get(rec + 0x0a).ok_or(SitError::Truncated)? != 0;
    let num_len = *frame.get(rec + 0x0e).ok_or(SitError::Truncated)? as usize;
    let num_start = rec + 0x0f;
    let num = frame
        .get(num_start..num_start + num_len)
        .ok_or(SitError::Truncated)?;
    let number = num.iter().map(|&b| b as char).collect();
    Ok(vec![Call {
        state,
        index,
        incoming,
        number,
    }])
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A burst is 77 bytes with an ASCII digit field; the bug worth guarding is
    /// sending 2 where the CP wants '2'.
    #[test]
    fn dtmf_is_a_counted_ascii_burst() {
        let f = build_dtmf(1, "2012").unwrap();
        assert_eq!(f.len(), 77);
        assert_eq!(f[12], 4); // count
        assert_eq!(&f[13..17], b"2012");
        assert!(f[17..].iter().all(|&b| b == 0));

        // Letter keys are the same keys either way.
        let f = build_dtmf(1, "b#").unwrap();
        assert_eq!(f[12], 2);
        assert_eq!(&f[13..15], b"B#");

        assert!(build_dtmf(1, "").is_err());
        assert!(build_dtmf(1, &"9".repeat(65)).is_err());
        assert!(build_dtmf(1, "1e3").is_err());
    }
    use crate::msg_type;

    // Synthetic numbers only -- these tests pin wire *structure*, never PII.

    #[test]
    fn dial_layout_is_byte_pinned() {
        let f = build_dial(0x02ac, "012345").unwrap();
        assert_eq!(f.len(), 104);
        // header: type=request, id=0x0001, len=104, token=0x02ac
        assert_eq!(f[0], msg_type::REQUEST);
        assert_eq!(u16::from_le_bytes([f[2], f[3]]), msg_id::DIAL);
        assert_eq!(u16::from_le_bytes([f[4], f[5]]), 104);
        assert_eq!(u16::from_le_bytes([f[6], f[7]]), 0x02ac);
        // reserved word @8
        assert_eq!(&f[8..12], &[0, 0, 0, 0]);
        assert_eq!(f[0x0c], CALL_TYPE_VOICE); // call type
        assert_eq!(f[0x0e], 6); // num_len
        assert_eq!(&f[0x0f..0x0f + 6], b"012345"); // number
        assert_eq!(f[0x61], TON_UNKNOWN); // no leading '+'
        assert_eq!(f[0x62], 1);
        assert_eq!(f[0x63], 0); // CLIR default
    }

    #[test]
    fn dial_international_sets_ton_and_keeps_plus() {
        let f = build_dial(1, "+491234").unwrap();
        assert_eq!(f[0x0e], 7); // '+' counts toward the length
        assert_eq!(&f[0x0f..0x0f + 7], b"+491234");
        assert_eq!(f[0x61], TON_INTERNATIONAL);
    }

    #[test]
    fn dial_number_over_slot_is_rejected() {
        let long = "0".repeat(DIAL_NUM_CAP + 1);
        assert!(matches!(
            build_dial(1, &long),
            Err(SitError::FieldTooLong(_))
        ));
    }

    #[test]
    fn answer_is_header_only() {
        let f = build_answer(0x02f9);
        assert_eq!(f.len(), 12);
        assert_eq!(u16::from_le_bytes([f[2], f[3]]), msg_id::ANSWER);
        assert_eq!(&f[8..12], &[0, 0, 0, 0]);
    }

    #[test]
    fn hangup_carries_call_id_and_constant() {
        let f = build_hangup(0x0301, 0);
        assert_eq!(f.len(), 20);
        assert_eq!(u16::from_le_bytes([f[2], f[3]]), msg_id::HANGUP);
        assert_eq!(&f[8..12], &[0, 0, 0, 0]); // reserved
        assert_eq!(u32::from_le_bytes([f[12], f[13], f[14], f[15]]), 0); // call_id
        assert_eq!(u32::from_le_bytes([f[16], f[17], f[18], f[19]]), 1); // constant
    }

    #[test]
    fn get_call_list_request_is_a_bare_query() {
        let f = build_get_call_list(1);
        assert_eq!(f.len(), 12);
        assert_eq!(u16::from_le_bytes([f[2], f[3]]), msg_id::GET_CALL_LIST);
    }

    // Build a synthetic GET_CALL_LIST response with one record.
    fn call_list_response(state: u32, incoming: u8, number: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 64];
        f[2..4].copy_from_slice(&msg_id::GET_CALL_LIST.to_le_bytes());
        f[0] = msg_type::RESPONSE;
        // status @8 = 0
        f[12..16].copy_from_slice(&1u32.to_le_bytes()); // count = 1
        let rec = 16;
        f[rec..rec + 4].copy_from_slice(&state.to_le_bytes());
        f[rec + 0x0a] = incoming;
        f[rec + 0x0e] = number.len() as u8;
        f[rec + 0x0f..rec + 0x0f + number.len()].copy_from_slice(number);
        let len = f.len() as u16;
        f[4..6].copy_from_slice(&len.to_le_bytes());
        f
    }

    #[test]
    fn call_list_decodes_an_incoming_call() {
        let f = call_list_response(4, 1, b"+491234");
        let calls = parse_call_list(&f).unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].state, CallState::Incoming);
        assert!(calls[0].incoming);
        assert_eq!(calls[0].number, "+491234");
    }

    #[test]
    fn call_list_decodes_an_outgoing_active_call() {
        let f = call_list_response(0, 0, b"012345");
        let calls = parse_call_list(&f).unwrap();
        assert_eq!(calls[0].state, CallState::Active);
        assert!(!calls[0].incoming);
        assert_eq!(calls[0].number, "012345");
    }

    #[test]
    fn empty_call_list_is_no_calls() {
        let mut f = call_list_response(0, 0, b"0");
        f[12..16].copy_from_slice(&0u32.to_le_bytes()); // count = 0
        assert!(parse_call_list(&f).unwrap().is_empty());
    }
}
