// SPDX-License-Identifier: GPL-2.0-or-later
//
//! AIMS call control -- dial, answer, hang up, and the two indications that
//! report what the call is doing.
//!
//! This is the VoLTE analogue of the CS group in `samsung-sit`, and it is a
//! different protocol despite doing the same job: `DIAL` is 691 bytes against
//! CS's 104, `ANSWER` carries media parameters where CS's is header-only, and
//! the state machine arrives as an indication rather than a poll.
//!
//! Layouts from `RilReqDial` / `RilReqAnswer` / `RilReqHangup` /
//! `RilIndCallRing` / `RilIndCallStatus` in `ShannonIms.apk`, each checked
//! against the captured VoLTE call: the MO leg plays out as
//! `DIALING -> ALERTING -> ACTIVE -> RELEASED` and the MT leg as
//! `RING -> ACTIVE -> RELEASED`, with the caller's number in the ring.
//!
//! Both indications carry trailing optional fields the vendor appends over
//! time. Everything through the fields modelled here is fixed, so a longer
//! frame is parsed rather than rejected -- but a *shorter* one is an error,
//! because that means the layout moved.

use samsung_sit::SitError;

use crate::{frame, ind_id, msg_id, payload_of};

/// `DialCallType`'s `mCallTypeValue`. An ordinary voice call is 1; the emergency
/// variant is 9 and takes the same shape.
pub const CALL_TYPE_VOICE: u16 = 1;
pub const CALL_TYPE_EMERGENCY: u16 = 9;

/// `MediaDirection::MD_AUDIO_SR` -- audio, send and receive. What every
/// captured answer asks for.
pub const MEDIA_AUDIO_SEND_RECV: u16 = 1;

/// The vendor's fixed number field, and its cap.
const NUM_FIELD: usize = 513;
/// eCall minimum-set-of-data slot, always empty on an ordinary call.
const MSD_FIELD: usize = 140;
/// `mDialogInfoId` is 0xffff on every captured dial: no dialog to attach to.
const NO_DIALOG: u16 = 0xffff;

/// Where a call is in its life, in the CP's own numbering
/// (`RilIndCallStatus.CallStateEventType`). The first six values coincide with
/// Android's `RIL_CallState`, which is what the CS group uses -- the last three
/// are AIMS's own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallState {
    Active,
    Holding,
    Dialing,
    Alerting,
    Incoming,
    Waiting,
    Released,
    HeldByMo,
    HeldByMt,
    Unknown(u8),
}

impl From<u8> for CallState {
    fn from(v: u8) -> Self {
        match v {
            0 => CallState::Active,
            1 => CallState::Holding,
            2 => CallState::Dialing,
            3 => CallState::Alerting,
            4 => CallState::Incoming,
            5 => CallState::Waiting,
            6 => CallState::Released,
            7 => CallState::HeldByMo,
            8 => CallState::HeldByMt,
            other => CallState::Unknown(other),
        }
    }
}

/// Whether the caller's number may be shown, in the CP's numbering: 0 lets the
/// network decide, which is what downstream sends for an ordinary call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum Clir {
    #[default]
    NetworkDefault = 0,
    Invocation = 1,
    Suppression = 2,
}

/// `DIAL` (0x0d00) -- place a call.
///
/// The number goes in as dialled: unlike the CS `DIAL`, there is no type-of-
/// number byte, so a leading `+` is just part of the string.
pub fn build_dial(token: u16, number: &str, clir: Clir) -> Result<Vec<u8>, SitError> {
    if number.is_empty() {
        return Err(SitError::Malformed("dial with no number"));
    }
    if number.len() > NUM_FIELD {
        return Err(SitError::ArgTooLong("dialled number"));
    }
    let mut p = Vec::with_capacity(679);
    p.extend_from_slice(&CALL_TYPE_VOICE.to_le_bytes());
    p.push(clir as u8);
    p.extend_from_slice(&(number.len() as u16).to_le_bytes());
    let mut num = [0u8; NUM_FIELD];
    num[..number.len()].copy_from_slice(number.as_bytes());
    p.extend_from_slice(&num);
    // Closed user group (three bytes), TTY, emergency category, and the USSD
    // language/length pair -- none of which an ordinary call uses.
    p.extend_from_slice(&[0u8; 7]);
    p.extend_from_slice(&0u16.to_le_bytes()); // video RTP port
    p.extend_from_slice(&NO_DIALOG.to_le_bytes());
    p.extend_from_slice(&[0u8; 3]); // is-pulled-call, eCall variant, MSD length
    p.extend_from_slice(&[0u8; MSD_FIELD]);
    p.extend_from_slice(&[0u8; 3]); // geolocation support, pad, eCall UI
    p.extend_from_slice(&0u32.to_le_bytes()); // emergency URN length
    Ok(frame(msg_id::DIAL, token, &p))
}

/// `ANSWER` (0x0d02) -- accept the ringing call.
///
/// Unlike CS, this names the media it is accepting; the CP has already
/// negotiated SDP by the time it rings us, so this is an acceptance rather than
/// an offer.
pub fn build_answer(token: u16) -> Vec<u8> {
    let mut p = Vec::with_capacity(6);
    p.extend_from_slice(&CALL_TYPE_VOICE.to_le_bytes());
    p.extend_from_slice(&MEDIA_AUDIO_SEND_RECV.to_le_bytes());
    p.extend_from_slice(&0u16.to_le_bytes()); // video RTP port
    frame(msg_id::ANSWER, token, &p)
}

/// `HANGUP` (0x0d03).
///
/// `reason` is the CP's release reason -- 0 for an ordinary local hang-up, and
/// 2 in the capture where the user declined a ringing call.
pub fn build_hangup(token: u16, call_id: u8, reason: u8) -> Vec<u8> {
    frame(
        msg_id::HANGUP,
        token,
        &[call_id, CALL_TYPE_VOICE as u8, reason],
    )
}

/// What `CALL_MANAGE` (0x0d09) is being asked to do, in the CP's numbering.
///
/// Decoded from a capture of this device's own Android, one pressed button at
/// a time against a baseline with no `CALL_MANAGE` in it at all, so each value
/// is attributable to one action rather than inferred from the APK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallManageOp {
    /// Put the named call on hold.
    Hold = 1,
    /// Take the named call off hold.
    Resume = 2,
    /// Merge everything into a multiparty call. Takes [`CALL_ID_ALL`].
    Conference = 6,
}

/// The call id `Conference` is addressed to: every call, not a particular one.
pub const CALL_ID_ALL: u8 = 0xff;

/// `CALL_MANAGE` (0x0d09) -- hold, resume, or merge into a conference.
///
/// Two bytes: the operation, then the call it applies to.
///
/// **A merge is two frames, not one.** The captured dialler holds the active
/// call and only then sends `Conference`, 0.38 s later; a bare `Conference`
/// was never seen on the wire. Callers should reproduce the pair.
pub fn build_call_manage(token: u16, op: CallManageOp, call_id: u8) -> Vec<u8> {
    frame(msg_id::CALL_MANAGE, token, &[op as u8, call_id])
}

/// What `CONF_CALL_ADD_REMOVE_USER` (0x0d12) does to the named participants,
/// from `RilReqConfCallAddRemoveUser$OperationType` in `ShannonIms.apk`.
///
/// The enum has a third value, `NULL_OPERATION` (0xf), which nothing in the
/// APK ever sets -- so it is not modelled here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfCallOp {
    /// Invite a participant into an established conference.
    Add = 0,
    /// Drop a participant, leaving the conference up for everybody else.
    Remove = 1,
}

/// One participant of a `CONF_CALL_ADD_REMOVE_USER`: a call id *and* the
/// number. The CP is given both; `RilReqConfCallAddRemoveUser$Participant`
/// has no way to name one without the other.
#[derive(Debug, Clone, Copy)]
pub struct ConfParticipant<'a> {
    pub call_id: u8,
    pub number: &'a str,
}

/// `CONF_CALL_ADD_REMOVE_USER` (0x0d12) -- add or drop conference members
/// without disturbing the rest of the call.
///
/// Layout from `RilReqConfCallAddRemoveUser.getBytes()`: the operation and the
/// *conference's* call id one byte each, then a `u16` count, then one record
/// per participant of `u32 number_len`, `u8 call_id` and the number in the
/// same fixed 513-byte field a dial uses.
///
/// This is how a member is hung up one at a time. A plain [`build_hangup`]
/// aimed at a swallowed leg is silently dropped by the CP -- the leg is no
/// longer a call it will take orders about -- and one aimed at the conference
/// ends the whole thing. The captured dialler dropped a single member of a
/// two-party conference with exactly one of these, and the CP answered
/// `status 0` and then republished the conference with its party count down
/// by one.
pub fn build_conf_call_add_remove_user(
    token: u16,
    op: ConfCallOp,
    conf_call_id: u8,
    participants: &[ConfParticipant<'_>],
) -> Result<Vec<u8>, SitError> {
    if participants.is_empty() {
        return Err(SitError::Malformed("conference change with no participant"));
    }
    if participants.len() > u16::MAX as usize {
        return Err(SitError::ArgTooLong("conference participant list"));
    }
    let mut p = Vec::with_capacity(4 + participants.len() * (5 + NUM_FIELD));
    p.push(op as u8);
    p.push(conf_call_id);
    p.extend_from_slice(&(participants.len() as u16).to_le_bytes());
    for member in participants {
        if member.number.is_empty() {
            return Err(SitError::Malformed("conference participant with no number"));
        }
        if member.number.len() > NUM_FIELD {
            return Err(SitError::ArgTooLong("conference participant number"));
        }
        p.extend_from_slice(&(member.number.len() as u32).to_le_bytes());
        p.push(member.call_id);
        let mut num = [0u8; NUM_FIELD];
        num[..member.number.len()].copy_from_slice(member.number.as_bytes());
        p.extend_from_slice(&num);
    }
    Ok(frame(msg_id::CONF_CALL_ADD_REMOVE_USER, token, &p))
}

/// Which half of a key press `SEND_DTMF` carries, in the CP's own numbering.
///
/// `ImsCall` picks between them: `sendDtmf` sends [`DtmfType::Burst`] and lets
/// the CP time the tone, while the dialler's key handler sends
/// [`DtmfType::Start`] on key-down and [`DtmfType::Stop`] on key-up. The
/// captured call uses the second pair, about 60 ms apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum DtmfType {
    /// One complete tone, the CP choosing how long to hold it.
    Burst = 0,
    /// Key down. The tone runs until a [`DtmfType::Stop`] arrives.
    Start = 1,
    /// Key up.
    Stop = 2,
}

/// The sixteen keys a DTMF keypad can send: RFC 4733's digits, letters and
/// the two symbols. Anything else is not a tone and the CP has no encoding
/// for it.
fn is_dtmf_digit(digit: char) -> bool {
    digit.is_ascii_digit() || matches!(digit, 'A'..='D' | '*' | '#')
}

/// `SEND_DTMF` (0x0d0a) -- press or release a DTMF key on an established call.
///
/// Layout from `RilReqSendDtmf.getBytes()` in `ShannonIms.apk`: call id, type
/// and digit, one byte each. The digit field is a Java `char` written with
/// `writeByte`, so it goes out as its *ASCII* value -- `'2'` is 0x32, not 2.
/// The captured call confirms it: the keys typed into a voicemail prompt were
/// logged as their characters, and the prompt acted on them.
pub fn build_send_dtmf(
    token: u16,
    call_id: u8,
    kind: DtmfType,
    digit: char,
) -> Result<Vec<u8>, SitError> {
    // A/B/C/D are the same keys either way, and the interface above does not
    // normalise them.
    let digit = digit.to_ascii_uppercase();
    if !is_dtmf_digit(digit) {
        return Err(SitError::Malformed("not a DTMF digit"));
    }
    Ok(frame(
        msg_id::SEND_DTMF,
        token,
        &[call_id, kind as u8, digit as u8],
    ))
}

/// An incoming call, from `CALL_RING` (0x0d01).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallRing {
    pub call_type: u16,
    pub call_id: u8,
    /// The caller's number as the network presented it, `+`-prefixed when it is
    /// international. Empty when withheld.
    pub number: String,
    pub display_name: String,
}

/// Parse `CALL_RING` (0x0d01).
pub fn parse_call_ring(f: &[u8]) -> Result<CallRing, SitError> {
    let p = indication_payload(f, ind_id::CALL_RING)?;
    let mut r = Reader::new(p);
    let call_type = r.u16()?;
    let call_id = r.u8()?;
    let number = r.string16()?;
    let _sdp = r.bytes16()?;
    let _ussd_language = r.u8()?;
    let ussd_len = r.u8()? as usize;
    r.skip(ussd_len)?;
    let _ussd_alerting_pattern = r.u8()?;
    let _ussd_server_initiated = r.u8()?;
    let _is_focus = r.u8()?;
    // Everything from here is a later addition; an older CP simply stops.
    let display_name = if r.left() > 0 { r.string8()? } else { String::new() };
    Ok(CallRing {
        call_type,
        call_id,
        number,
        display_name,
    })
}

/// A call-state change, from `CALL_STATUS` (0x0d04).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallStatus {
    pub call_type: u16,
    pub call_id: u8,
    pub state: CallState,
    pub state_reason: u8,
    /// Q.850 release cause once the call is [`CallState::Released`]; 16 is
    /// normal clearing. The CP leaves 31 in it while a call is up, so it only
    /// means anything on a release.
    pub end_cause: u8,
    pub media_direction: u16,
    /// The far end as finally connected, when the CP reports it separately from
    /// the dialled number.
    pub connected_number: String,
    /// Set once this call is a conference, or a leg merged into one. The CP
    /// makes a pseudo-call of its own for the conference and reports the legs
    /// as held; see the plugin's call-list reporting.
    pub multiparty: bool,
    /// How many parties the conference has. Zero unless `multiparty`.
    pub user_count: u8,
}

/// Parse `CALL_STATUS` (0x0d04).
pub fn parse_call_status(f: &[u8]) -> Result<CallStatus, SitError> {
    let p = indication_payload(f, ind_id::CALL_STATUS)?;
    let mut r = Reader::new(p);
    let call_type = r.u16()?;
    let call_id = r.u8()?;
    let state = CallState::from(r.u8()?);
    let multiparty = r.u8()? == 1;
    let user_count = r.u8()?;
    if multiparty {
        // Conference members are variable-length and precede the fixed tail.
        for _ in 0..user_count {
            r.skip(2)?; // index, state
            let n = r.u16()? as usize;
            r.skip(n)?;
        }
    }
    let state_reason = r.u8()?;
    let end_cause = r.u8()?;
    let _ecc_category = r.u8()?;
    let _sdp = r.bytes16()?;
    let media_direction = r.u16()?;
    let connected_number = r.string16()?;
    Ok(CallStatus {
        call_type,
        call_id,
        state,
        multiparty,
        user_count,
        state_reason,
        end_cause,
        media_direction,
        connected_number,
    })
}

fn indication_payload(f: &[u8], want: u16) -> Result<&[u8], SitError> {
    let hdr = samsung_sit::SitHeader::parse(f)?;
    if hdr.id != want {
        return Err(SitError::UnexpectedMessage { want, got: hdr.id });
    }
    if hdr.msg_type != samsung_sit::msg_type::INDICATION {
        return Err(SitError::NotAnIndication);
    }
    payload_of(f, true)
}

/// A cursor that turns a short frame into an error rather than a panic. The
/// AIMS indications interleave fixed fields with length-prefixed ones, so the
/// offsets are not knowable up front.
struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }

    fn left(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], SitError> {
        let end = self.pos.checked_add(n).ok_or(SitError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(SitError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn skip(&mut self, n: usize) -> Result<(), SitError> {
        self.take(n).map(|_| ())
    }

    fn u8(&mut self) -> Result<u8, SitError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, SitError> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn bytes16(&mut self) -> Result<&'a [u8], SitError> {
        let n = self.u16()? as usize;
        self.take(n)
    }

    fn string16(&mut self) -> Result<String, SitError> {
        Ok(String::from_utf8_lossy(self.bytes16()?).into_owned())
    }

    fn string8(&mut self) -> Result<String, SitError> {
        let n = self.u8()? as usize;
        Ok(String::from_utf8_lossy(self.take(n)?).into_owned())
    }
}

#[cfg(test)]
mod tests {

    /// The frames the captured Android dialler sent, byte for byte. Hold and
    /// resume name a call; a conference is addressed to every call.
    #[test]
    fn call_manage_matches_the_capture() {
        let hold = build_call_manage(0x0001, CallManageOp::Hold, 0);
        assert_eq!(u16::from_le_bytes([hold[4], hold[5]]), 14);
        assert_eq!(&hold[2..4], &msg_id::CALL_MANAGE.to_le_bytes());
        assert_eq!(&hold[12..14], &[0x01, 0x00]);

        let resume = build_call_manage(0x0002, CallManageOp::Resume, 0);
        assert_eq!(&resume[12..14], &[0x02, 0x00]);

        // The second leg was held by id before the merge.
        let hold1 = build_call_manage(0x0003, CallManageOp::Hold, 1);
        assert_eq!(&hold1[12..14], &[0x01, 0x01]);

        let conf = build_call_manage(0x0004, CallManageOp::Conference, CALL_ID_ALL);
        assert_eq!(&conf[12..14], &[0x06, 0xff]);
    }

    #[test]
    fn conf_call_remove_matches_the_capture() {
        // The one frame Android sent to drop a member of a two-party
        // conference, at 407.48 s of the call capture: REMOVE, conference
        // call id 2, one participant -- leg 1, "18004377950".
        let f = build_conf_call_add_remove_user(
            0x03de,
            ConfCallOp::Remove,
            2,
            &[ConfParticipant {
                call_id: 1,
                number: "18004377950",
            }],
        )
        .unwrap();

        assert_eq!(&f[2..4], &msg_id::CONF_CALL_ADD_REMOVE_USER.to_le_bytes());
        assert_eq!(u16::from_le_bytes([f[4], f[5]]), 534);
        assert_eq!(f.len(), 534);
        assert_eq!(u16::from_le_bytes([f[6], f[7]]), 0x03de);

        let p = payload_of(&f, false).unwrap();
        assert_eq!(&p[..4], &[0x01, 0x02, 0x01, 0x00]);
        assert_eq!(&p[4..8], &11u32.to_le_bytes());
        assert_eq!(p[8], 1);
        assert_eq!(&p[9..20], b"18004377950");
        // The number field is fixed at 513 bytes and zero-padded, so the
        // record -- and the payload -- end where the capture's did.
        assert!(p[20..].iter().all(|&b| b == 0));
        assert_eq!(p.len(), 4 + 4 + 1 + NUM_FIELD);
    }

    #[test]
    fn conf_call_change_needs_a_participant() {
        assert!(build_conf_call_add_remove_user(1, ConfCallOp::Remove, 2, &[]).is_err());
        assert!(build_conf_call_add_remove_user(
            1,
            ConfCallOp::Add,
            2,
            &[ConfParticipant { call_id: 1, number: "" }],
        )
        .is_err());
    }

    use super::*;

    /// The captured dial is 691 bytes with the number in the clear at a fixed
    /// offset, and a dialog id of 0xffff.
    #[test]
    fn dial_matches_the_captured_frame() {
        let f = build_dial(1, "015118441409", Clir::default()).unwrap();
        assert_eq!(f.len(), 691);
        assert_eq!(&f[12..14], &[1, 0]); // voice
        assert_eq!(f[14], 0); // CLIR: let the network decide
        assert_eq!(&f[15..17], &[12, 0]); // number length
        assert_eq!(&f[17..29], b"015118441409");
        assert!(f[29..17 + NUM_FIELD].iter().all(|&b| b == 0));
        assert_eq!(&f[539..541], &[0xff, 0xff]); // dialog info id

        assert!(build_dial(1, "", Clir::default()).is_err());
        assert!(build_dial(1, &"9".repeat(514), Clir::default()).is_err());
    }

    /// A key press is three bytes, and the digit is ASCII -- the bug worth
    /// guarding is sending 2 where the CP wants '2'.
    #[test]
    fn dtmf_sends_the_digit_as_ascii() {
        let f = build_send_dtmf(7, 0, DtmfType::Start, '2').unwrap();
        assert_eq!(f.len(), 15);
        assert_eq!(&f[12..], &[0x00, 0x01, 0x32]);

        // Key up carries the same digit, so the CP knows which tone ended.
        let f = build_send_dtmf(8, 3, DtmfType::Stop, '#').unwrap();
        assert_eq!(&f[12..], &[0x03, 0x02, b'#']);

        // Lower-case letter keys are the same keys.
        let f = build_send_dtmf(9, 0, DtmfType::Burst, 'b').unwrap();
        assert_eq!(&f[12..], &[0x00, 0x00, b'B']);

        for bad in ['e', ' ', '+', 'Z'] {
            assert!(build_send_dtmf(1, 0, DtmfType::Start, bad).is_err());
        }
    }

    /// Answer and hang up are the two small ones, and both were captured whole.
    #[test]
    fn answer_and_hangup_match_the_captured_frames() {
        let a = build_answer(1);
        assert_eq!(a.len(), 18);
        assert_eq!(&a[12..], &[0x01, 0x00, 0x01, 0x00, 0x00, 0x00]);

        let h = build_hangup(1, 0, 2);
        assert_eq!(h.len(), 15);
        assert_eq!(&h[12..], &[0x00, 0x01, 0x02]);
    }

    fn ring_frame(number: &str) -> Vec<u8> {
        let mut p = vec![1, 0, 0]; // call type voice, call id 0
        p.extend_from_slice(&(number.len() as u16).to_le_bytes());
        p.extend_from_slice(number.as_bytes());
        p.extend_from_slice(&[0, 0]); // no SDP
        p.extend_from_slice(&[0, 0]); // USSD language, USSD length
        p.extend_from_slice(&[0, 0, 0]); // alerting pattern, server-initiated, focus
        p.push(0); // display name length
        p.extend_from_slice(&[0u8; 14]); // verstat and the later additions
        let mut f = vec![2, 0, 0x01, 0x0d];
        f.extend_from_slice(&((8 + p.len()) as u16).to_le_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&p);
        f
    }

    /// The whole point of the MT path: the caller's number reaches us.
    #[test]
    fn a_ring_carries_the_caller() {
        let r = parse_call_ring(&ring_frame("+441632960001")).unwrap();
        assert_eq!(r.call_type, CALL_TYPE_VOICE);
        assert_eq!(r.call_id, 0);
        assert_eq!(r.number, "+441632960001");
    }

    /// A withheld number is an empty field, not a missing one.
    #[test]
    fn a_withheld_number_is_empty() {
        assert_eq!(parse_call_ring(&ring_frame("")).unwrap().number, "");
    }

    fn status_frame(state: u8, end_cause: u8, media: u16) -> Vec<u8> {
        let mut p = vec![1, 0, 0, state, 0, 0]; // type, id, state, multiparty, users
        p.extend_from_slice(&[0, end_cause, 0]); // state reason, end cause, ecc
        p.extend_from_slice(&[0, 0]); // no SDP
        p.extend_from_slice(&media.to_le_bytes());
        p.extend_from_slice(&[0, 0]); // no connected number
        p.extend_from_slice(&[0u8; 41]); // the trailing fields
        let mut f = vec![2, 0, 0x04, 0x0d];
        f.extend_from_slice(&((8 + p.len()) as u16).to_le_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&p);
        f
    }

    /// The four states a completed MO call walks through, as captured.
    #[test]
    fn call_status_reports_the_state_machine() {
        for (wire, want) in [
            (2, CallState::Dialing),
            (3, CallState::Alerting),
            (0, CallState::Active),
            (6, CallState::Released),
        ] {
            let s = parse_call_status(&status_frame(wire, 16, 1)).unwrap();
            assert_eq!(s.state, want);
        }
        // Normal clearing, and audio both ways while it was up.
        let s = parse_call_status(&status_frame(6, 16, 1)).unwrap();
        assert_eq!(s.end_cause, 16);
        assert_eq!(s.media_direction, MEDIA_AUDIO_SEND_RECV);
    }

    /// A frame that stops inside a length-prefixed field is an error, not a
    /// panic -- these come off the wire from a device that can crash.
    #[test]
    fn a_truncated_indication_is_an_error() {
        let mut f = ring_frame("+441632960001");
        f.truncate(20);
        assert!(matches!(parse_call_ring(&f), Err(SitError::Truncated)));

        let mut s = status_frame(0, 16, 1);
        s.truncate(15);
        assert!(parse_call_status(&s).is_err());
    }

    #[test]
    fn the_wrong_indication_is_refused() {
        let f = ring_frame("+441632960001");
        assert!(matches!(
            parse_call_status(&f),
            Err(SitError::UnexpectedMessage { .. })
        ));
    }
}
