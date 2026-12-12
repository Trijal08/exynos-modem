//! SIM state: `GET_SIM_STATUS` (0x0200) response and the carrier-config
//! `CARRIER_CONFIG_SIM_INFO` (0x4602) indication (ICCID + IMSI).

use binrw::BinRead;

use crate::{
    binrw_err, expect_message, expect_ok_response, le32, msg_id, msg_type, valid_slice, SitError,
    HEADER_SIZE, STATUS_SIZE,
};

/// Fixed size of one application record and of the card block that follows them.
const RECORD_SIZE: usize = 63;
/// Offset of the first application record inside the frame.
const RECORDS_AT: usize = HEADER_SIZE + STATUS_SIZE + 5;

/// One application on the card, from a 63-byte record. `aid` holds only the
/// valid bytes. The PIN/PUK retry counters are per application and are the only
/// place the CP reports remaining attempts *without* spending one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SimApp {
    /// RIL `AppType`; 2 (USIM) in every captured record, including the PKCS-15
    /// one, so it may just be a constant here.
    pub app_type: u8,
    pub aid: Vec<u8>,
    pub pin1_state: u8,
    pub pin2_state: u8,
    pub pin1_retries: u8,
    pub puk1_retries: u8,
    pub pin2_retries: u8,
    pub puk2_retries: u8,
    pub app_state: u8,
}

/// A decoded `GET_SIM_STATUS` reply: the card, its applications, and the card
/// block (ATR/ICCID/EID) that follows them. `atr`, `iccid` and `eid` hold only
/// their valid bytes; ICCID and EID are BCD with swapped nibbles.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SimStatus {
    pub card_state: u8,
    /// Mirrors `apps[0].pin1_state` in every captured frame.
    pub universal_pin_state: u8,
    pub apps: Vec<SimApp>,
    pub atr: Vec<u8>,
    pub iccid: Vec<u8>,
    pub eid: Vec<u8>,
    pub present: bool,
}

/// Values of an application's state byte, the RIL `AppState` enum. The capture
/// walks a card from `DETECTED` to `READY` at boot and from `PIN` to `READY`
/// when the right PIN is entered; an eUICC with no selected profile reports
/// `UNKNOWN`.
pub mod app_state {
    pub const UNKNOWN: u8 = 0;
    pub const DETECTED: u8 = 1;
    pub const PIN: u8 = 2;
    pub const PUK: u8 = 3;
    pub const SUBSCRIPTION_PERSO: u8 = 4;
    pub const READY: u8 = 5;
}

/// One application record. 63 bytes, dense.
#[derive(BinRead)]
struct AppRecord {
    app_type: u8,
    aid_len: u8,
    aid: [u8; 16],
    /// Skipped: a length-prefixed 36-byte label slot (RIL `app_label_ptr`),
    /// zero in every captured frame.
    #[br(pad_before = 37)]
    pin1_state: u8,
    pin2_state: u8,
    pin1_retries: u8,
    puk1_retries: u8,
    pin2_retries: u8,
    puk2_retries: u8,
    /// RIL `pin1_replaced`; zero in every captured frame.
    #[allow(dead_code)]
    pin1_replaced: u8,
    app_state: u8,
}

/// The card block that follows the application records. Also 63 bytes, which is
/// why the reply length pins the application count exactly.
#[derive(BinRead)]
struct CardBlock {
    atr_len: u8,
    atr: [u8; 33],
    iccid_len: u8,
    iccid: [u8; 10],
    eid_len: u8,
    /// One trailing byte, zero in every captured frame.
    #[br(pad_after = 1)]
    eid: [u8; 16],
}

/// Values of the PIN-state byte, the RIL `PinState` enum. Confirmed against the
/// `tier-3-13-step1-enable-pin` capture, where enabling a PIN, hot-swapping the
/// card and verifying it walked the byte through disabled -> not-verified ->
/// verified, and removing the card reported unknown.
pub mod pin_state {
    pub const UNKNOWN: u8 = 0;
    pub const ENABLED_NOT_VERIFIED: u8 = 1;
    pub const ENABLED_VERIFIED: u8 = 2;
    pub const DISABLED: u8 = 3;
    pub const ENABLED_BLOCKED: u8 = 4;
    pub const ENABLED_PERM_BLOCKED: u8 = 5;
}

/// Parse a `GET_SIM_STATUS` (0x0200) response.
///
/// The RIL `CardStatus` prefix is dense from `@12`: `u8 card_state`,
/// `u8 pin_state`, `u8 app_count`, then two bytes that stay undecoded -- `@15`
/// reads 2 on every card-present frame that has applications (the USIM app
/// type) and follows `card_state` on the ones that have none, and `@16` mirrors
/// `apps[0].app_state` on the physical SIM but reads `READY` on the eSIM frames
/// where the application itself says `UNKNOWN`.
///
/// From `@17` the frame is `app_count` application records of 63 bytes followed
/// by one card block of the same size, so every captured length is exactly
/// `17 + 63 * (app_count + 1)`: 206 for a two-application UICC, 143 for an eSIM
/// profile, 80 for an empty slot. That is checked here.
///
/// **The PIN and PUK retry counters live in the application record** (`+57` to
/// `+60`), which is what makes them readable without spending an attempt. The
/// earlier note that only a PIN operation reports them was wrong: the response
/// to an operation carries the *same* counter, it just is not the only source.
pub fn parse_sim_status(frame: &[u8]) -> Result<SimStatus, SitError> {
    expect_ok_response(frame, msg_id::GET_SIM_STATUS)?;
    if frame.len() < RECORDS_AT {
        return Err(SitError::Truncated);
    }
    let card_state = frame[12];
    let app_count = frame[14] as usize;

    let want = RECORDS_AT + RECORD_SIZE * (app_count + 1);
    if frame.len() < want {
        return Err(SitError::Unsupported {
            what: "SIM status length for its application count",
            value: frame.len(),
        });
    }

    let mut cur = binrw::io::Cursor::new(&frame[RECORDS_AT..want]);
    let mut apps = Vec::with_capacity(app_count);
    for _ in 0..app_count {
        let w = AppRecord::read_le(&mut cur).map_err(binrw_err)?;
        apps.push(SimApp {
            app_type: w.app_type,
            aid: valid_slice(&w.aid, w.aid_len, "aid")?,
            pin1_state: w.pin1_state,
            pin2_state: w.pin2_state,
            pin1_retries: w.pin1_retries,
            puk1_retries: w.puk1_retries,
            pin2_retries: w.pin2_retries,
            puk2_retries: w.puk2_retries,
            app_state: w.app_state,
        });
    }
    let card = CardBlock::read_le(&mut cur).map_err(binrw_err)?;

    Ok(SimStatus {
        card_state,
        universal_pin_state: frame[13],
        apps,
        atr: valid_slice(&card.atr, card.atr_len, "atr")?,
        iccid: valid_slice(&card.iccid, card.iccid_len, "iccid")?,
        eid: valid_slice(&card.eid, card.eid_len, "eid")?,
        present: card_state == 1,
    })
}

/// Build a `GET_FACILITY_LOCK` (0x0209) request for one facility code: a 71-byte
/// frame whose only populated byte is `u8 facility @12`. The reply is 14 bytes
/// with `u8 enabled @13`.
pub fn build_get_facility_lock(token: u16, facility: u8) -> Vec<u8> {
    build_get_facility_lock_aid(token, facility, &[])
}

/// `GET_FACILITY_LOCK` (0x0209) naming the application it asks about.
///
/// The 59-byte payload is `[0] = facility`, then at payload+41 a `07`, the AID
/// length, and the AID itself (`body[45..]`). Stock never omits it: measured on
/// baseband g5400c-260604-260807-B-16035863 it asks twice per application, for
/// facility 0x10 and 0x03, with the USIM AID `a0000000871002...` and -- where
/// the SIM has one -- the ISIM AID `a0000000871004...`. We were sending
/// facility 0x03 with the AID left as zeros.
pub fn build_get_facility_lock_aid(token: u16, facility: u8, aid: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 63];
    body[4] = facility;
    if !aid.is_empty() {
        let n = aid.len().min(16);
        body[45] = 0x07;
        body[46] = n as u8;
        body[47..47 + n].copy_from_slice(&aid[..n]);
    }
    crate::frame_header(msg_id::GET_FACILITY_LOCK, token, &body)
}

/// Parse a `GET_FACILITY_LOCK` (0x0209) response: true when the facility is
/// locked. The retry counters are in [`parse_sim_status`], not here.
pub fn parse_facility_lock(frame: &[u8]) -> Result<bool, SitError> {
    expect_ok_response(frame, msg_id::GET_FACILITY_LOCK)?;
    Ok(*frame.get(13).ok_or(SitError::Truncated)? != 0)
}

// ---- SIM_IO (0x0208) ----

/// Fixed request body size (the frame is 572 bytes).
const SIM_IO_BODY_LEN: usize = 564;
/// Path slot: six file ids, each `u16le`.
pub const SIM_IO_MAX_PATH: usize = 6;
/// Data slot in either direction.
pub const SIM_IO_MAX_DATA: usize = 512;
/// Longest AID the request's trailing slot takes.
pub const SIM_IO_MAX_AID: usize = 16;
/// Offset of the AID length byte inside the request body.
const SIM_IO_AID_AT: usize = 547;

/// APDU instruction bytes the CP accepts, TS 102 221 / TS 27.007 `+CRSM`.
pub mod sim_io_cmd {
    pub const READ_BINARY: u8 = 0xb0;
    pub const READ_RECORD: u8 = 0xb2;
    pub const GET_RESPONSE: u8 = 0xc0;
    pub const UPDATE_BINARY: u8 = 0xd6;
    pub const UPDATE_RECORD: u8 = 0xdc;
    pub const STATUS: u8 = 0xf2;
}

/// One elementary-file access, the fields of `+CRSM` / RIL's `RIL_SIM_IO`.
#[derive(Debug, Clone, Default)]
pub struct SimIoRequest<'a> {
    /// One of [`sim_io_cmd`].
    pub command: u8,
    pub file_id: u16,
    /// Path from the MF down to the file's parent, as file ids -- `[0x3f00,
    /// 0x7fff]` for a file under the USIM ADF. May be empty: the CP resolves
    /// the file without it (checked on hardware), but rild always sends it.
    pub path: &'a [u16],
    pub p1: u8,
    pub p2: u8,
    pub p3: u8,
    /// Only for the update commands, `p3` bytes long.
    pub data: &'a [u8],
    /// Application to address. Also optional on this CP (a read with an empty
    /// AID returns the same bytes), but rild always fills it in.
    pub aid: &'a [u8],
}

/// The CP's answer: the status word plus however much of the file came back.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SimIoResponse {
    pub sw1: u8,
    pub sw2: u8,
    pub data: Vec<u8>,
}

impl SimIoResponse {
    /// Whether the status word says the card handled the command. Mirrors the
    /// set `+CRSM` callers accept: 0x9000 plus the 0x91/0x92/0x9f "ok, with
    /// extra info" family.
    pub fn is_success(&self) -> bool {
        (self.sw1 == 0x90 && self.sw2 == 0x00)
            || self.sw1 == 0x91
            || self.sw1 == 0x92
            || self.sw1 == 0x9f
    }
}

/// Build a `SIM_IO` (0x0208) request: a fixed 564-byte body holding the command,
/// the file id, the path, P1/P2/P3, a data slot and a trailing length-prefixed
/// AID.
///
/// Everything past the AID-carrying tail is padding, and the byte after the
/// command is 2 in every captured frame (the USIM app type, most likely) -- the
/// CP rejects nothing else that was tried, but there is no reason to differ.
pub fn build_sim_io(token: u16, req: &SimIoRequest<'_>) -> Result<Vec<u8>, SitError> {
    if req.path.len() > SIM_IO_MAX_PATH {
        return Err(SitError::ArgTooLong("SIM_IO path"));
    }
    if req.data.len() > SIM_IO_MAX_DATA {
        return Err(SitError::ArgTooLong("SIM_IO data"));
    }
    if req.aid.len() > SIM_IO_MAX_AID {
        return Err(SitError::ArgTooLong("SIM_IO AID"));
    }

    let mut body = vec![0u8; SIM_IO_BODY_LEN];
    body[4] = req.command;
    body[5] = 2;
    body[6..8].copy_from_slice(&req.file_id.to_le_bytes());
    body[8] = (req.path.len() * 2) as u8;
    for (i, fid) in req.path.iter().enumerate() {
        body[9 + 2 * i..11 + 2 * i].copy_from_slice(&fid.to_le_bytes());
    }
    body[21] = req.p1;
    body[22] = req.p2;
    body[23] = req.p3;
    body[24..24 + req.data.len()].copy_from_slice(req.data);
    body[SIM_IO_AID_AT] = req.aid.len() as u8;
    body[SIM_IO_AID_AT + 1..SIM_IO_AID_AT + 1 + req.aid.len()].copy_from_slice(req.aid);
    Ok(crate::frame_header(msg_id::SIM_IO, token, &body))
}

/// Parse a `SIM_IO` (0x0208) response: `u8 sw1 @12`, `u8 sw2 @13`,
/// `u16le length @14`, then that many data bytes.
///
/// **The transport status at `@8` is zero even when the card refused the
/// command** -- a read of a file the card does not have answers status 0 with
/// SW `6A82`. The status word is the only verdict, so it is returned rather
/// than turned into an error here: callers accept more than plain `9000`.
pub fn parse_sim_io(frame: &[u8]) -> Result<SimIoResponse, SitError> {
    expect_ok_response(frame, msg_id::SIM_IO)?;
    let sw1 = *frame.get(12).ok_or(SitError::Truncated)?;
    let sw2 = *frame.get(13).ok_or(SitError::Truncated)?;
    let len = crate::le16(frame, 14)? as usize;
    if len > SIM_IO_MAX_DATA {
        return Err(SitError::FieldTooLong("SIM_IO data"));
    }
    let data = frame.get(16..16 + len).ok_or(SitError::Truncated)?.to_vec();
    Ok(SimIoResponse { sw1, sw2, data })
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CarrierSimInfo {
    pub iccid: String,
    pub imsi: String,
}

/// Decode a NUL-terminated decimal identity from a fixed field; the field must
/// hold at least one digit and a terminator (matching the downstream RIL).
fn decimal_identity(src: &[u8], field_len: usize, what: &'static str) -> Result<String, SitError> {
    let field = src.get(..field_len).ok_or(SitError::Truncated)?;
    let end = field.iter().position(|&b| b == 0).unwrap_or(field_len);
    if end == 0 || end >= field_len {
        return Err(SitError::Malformed(what));
    }
    if !field[..end].iter().all(u8::is_ascii_digit) {
        return Err(SitError::Malformed(what));
    }
    Ok(field[..end].iter().map(|&b| b as char).collect())
}

pub fn parse_carrier_sim_info(frame: &[u8]) -> Result<CarrierSimInfo, SitError> {
    expect_message(
        frame,
        &[(msg_id::CARRIER_CONFIG_SIM_INFO, msg_type::INDICATION)],
    )?;
    if frame.len() < 49 {
        return Err(SitError::Truncated);
    }
    let payload_len = frame.len() - HEADER_SIZE;
    if le32(frame, HEADER_SIZE)? as usize != payload_len {
        return Err(SitError::Malformed("carrier SIM info length"));
    }
    Ok(CarrierSimInfo {
        iccid: decimal_identity(&frame[12..], 21, "ICCID")?,
        imsi: decimal_identity(&frame[33..], 16, "IMSI")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic USIM AID; a real one is a card credential.
    const AID: [u8; 16] = [
        0xa0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xff, 0x33, 0xff, 0xff, 0x89, 0x01, 0x01, 0x01,
        0x00,
    ];
    /// Synthetic ATR and ICCID (the ICCID is the 001/01 test range).
    const ATR: [u8; 5] = [0x3b, 0x9e, 0x96, 0x80, 0x1f];
    const ICCID: [u8; 10] = [0x98, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf1];

    /// Build a status reply shaped like the captured ones: an `app_count`-long
    /// run of 63-byte records plus the 63-byte card block.
    fn status_frame(app_count: u8, pin1_state: u8, pin1_retries: u8) -> Vec<u8> {
        let len = RECORDS_AT + RECORD_SIZE * (app_count as usize + 1);
        let mut f = vec![0u8; len];
        f[..2].copy_from_slice(&[msg_type::RESPONSE, 0]);
        f[2..4].copy_from_slice(&msg_id::GET_SIM_STATUS.to_le_bytes());
        f[4..6].copy_from_slice(&(len as u16).to_le_bytes());
        f[12] = 1; // card present
        f[13] = pin1_state;
        f[14] = app_count;
        for i in 0..app_count as usize {
            let r = RECORDS_AT + RECORD_SIZE * i;
            f[r] = 2; // USIM
            f[r + 1] = AID.len() as u8;
            f[r + 2..r + 2 + AID.len()].copy_from_slice(&AID);
            f[r + 55] = pin1_state;
            f[r + 56] = pin_state::ENABLED_NOT_VERIFIED;
            f[r + 57] = pin1_retries;
            f[r + 58] = 10;
            f[r + 59] = 3;
            f[r + 60] = 10;
            f[r + 62] = app_state::READY;
        }
        let c = RECORDS_AT + RECORD_SIZE * app_count as usize;
        f[c] = ATR.len() as u8;
        f[c + 1..c + 1 + ATR.len()].copy_from_slice(&ATR);
        f[c + 34] = ICCID.len() as u8;
        f[c + 35..c + 35 + ICCID.len()].copy_from_slice(&ICCID);
        f
    }

    #[test]
    fn sim_status_applications_and_card_block() {
        let f = status_frame(2, pin_state::DISABLED, 3);
        let s = parse_sim_status(&f).unwrap();
        assert!(s.present);
        assert_eq!(s.apps.len(), 2);
        assert_eq!(s.apps[0].aid, AID);
        assert_eq!(s.apps[0].app_state, app_state::READY);
        assert_eq!(s.atr, ATR);
        assert_eq!(s.iccid, ICCID);
        assert!(s.eid.is_empty());

        // The retry counters the CP reports without spending an attempt.
        assert_eq!(s.apps[0].pin1_retries, 3);
        assert_eq!(s.apps[0].puk1_retries, 10);
        assert_eq!(s.apps[0].pin2_retries, 3);
        assert_eq!(s.apps[0].puk2_retries, 10);

        // A wrong PIN decrements the counter in the record, and the prefix byte
        // keeps mirroring the application's own PIN state.
        let f = status_frame(1, pin_state::ENABLED_NOT_VERIFIED, 2);
        let s = parse_sim_status(&f).unwrap();
        assert_eq!(s.apps.len(), 1);
        assert_eq!(s.apps[0].pin1_retries, 2);
        assert_eq!(s.universal_pin_state, s.apps[0].pin1_state);
    }

    /// The application count and the frame length pin each other down; a frame
    /// too short for its count is refused rather than parsed into garbage.
    #[test]
    fn sim_status_length_must_match_the_application_count() {
        let mut f = status_frame(2, pin_state::DISABLED, 3);
        f[14] = 3;
        assert!(matches!(
            parse_sim_status(&f),
            Err(SitError::Unsupported { .. })
        ));
    }

    /// An over-long AID length would otherwise read past its wire slot.
    #[test]
    fn sim_status_rejects_an_over_long_aid() {
        let mut f = status_frame(1, pin_state::DISABLED, 3);
        f[RECORDS_AT + 1] = 17;
        assert!(matches!(
            parse_sim_status(&f),
            Err(SitError::FieldTooLong("aid"))
        ));
    }

    #[test]
    fn carrier_sim_info() {
        let mut raw = [0u8; 207];
        raw[0] = msg_type::INDICATION;
        raw[2..4].copy_from_slice(&msg_id::CARRIER_CONFIG_SIM_INFO.to_le_bytes());
        raw[4..6].copy_from_slice(&207u16.to_le_bytes());
        raw[8..12].copy_from_slice(&((207 - HEADER_SIZE) as u32).to_le_bytes());
        // Synthetic identifiers only (IMSI uses the 001/01 test network).
        raw[12..31].copy_from_slice(b"8900000000000000001");
        raw[33..48].copy_from_slice(b"001010123456789");

        let info = parse_carrier_sim_info(&raw).unwrap();
        assert_eq!(info.iccid, "8900000000000000001");
        assert_eq!(info.imsi, "001010123456789");

        // A declared-length mismatch is rejected.
        raw[8] -= 1;
        assert!(matches!(
            parse_carrier_sim_info(&raw),
            Err(SitError::Malformed(_))
        ));
    }

    /// The PIN-state walk captured while enabling a PIN, hot-swapping the card
    /// and verifying it.
    #[test]
    fn sim_status_pin_states() {
        for byte in [
            pin_state::DISABLED,
            pin_state::ENABLED_VERIFIED,
            pin_state::ENABLED_NOT_VERIFIED,
        ] {
            let s = parse_sim_status(&status_frame(2, byte, 3)).unwrap();
            assert_eq!(s.universal_pin_state, byte);
            assert!(s.present);
        }
        // Card removed: the captured 80-byte reply is all zeroes past the
        // status, which is one card block and no applications.
        let mut empty = [0u8; 80];
        empty[..8].copy_from_slice(&[1, 0, 0, 2, 80, 0, 3, 0]);
        let s = parse_sim_status(&empty).unwrap();
        assert_eq!(s.card_state, 0);
        assert_eq!(s.universal_pin_state, pin_state::UNKNOWN);
        assert!(s.apps.is_empty());
        assert!(s.iccid.is_empty());
        assert!(!s.present);
    }

    /// The captured GET_RESPONSE of EF_ICCID, byte for byte: rild's request and
    /// the CP's reply. Both were replayed against the live CP.
    #[test]
    fn sim_io_iccid_round_trip() {
        let req = build_sim_io(
            0x0ed7,
            &SimIoRequest {
                command: sim_io_cmd::GET_RESPONSE,
                file_id: 0x2fe2,
                path: &[0x3f00],
                p3: 15,
                aid: &AID,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(req.len(), 572);
        assert_eq!(&req[..8], &[0x00, 0x00, 0x08, 0x02, 0x3c, 0x02, 0xd7, 0x0e]);
        // command, the constant 2, the file id, then a 2-byte path holding 3F00.
        assert_eq!(
            &req[12..20],
            &[0xc0, 0x02, 0xe2, 0x2f, 0x02, 0x00, 0x3f, 0x00]
        );
        assert_eq!(&req[29..32], &[0, 0, 15]); // P1/P2/P3
        assert_eq!(req[555], 16);
        assert_eq!(&req[556..572], &AID);

        // A file under the USIM ADF carries both path components.
        let req = build_sim_io(
            1,
            &SimIoRequest {
                command: sim_io_cmd::READ_RECORD,
                file_id: 0x6f40,
                path: &[0x3f00, 0x7fff],
                p1: 1,
                p2: 4,
                p3: 30,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(&req[16..21], &[0x04, 0x00, 0x3f, 0xff, 0x7f]);
        assert_eq!(req[555], 0); // the AID is optional

        // The captured reply: SW 9000 and a 27-byte FCP template.
        let fcp: [u8; 27] = [
            0x62, 0x19, 0x82, 0x02, 0x41, 0x21, 0x83, 0x02, 0x2f, 0xe2, 0xa5, 0x03, 0x80, 0x01,
            0x71, 0x8a, 0x01, 0x05, 0x8b, 0x03, 0x2f, 0x06, 0x04, 0x80, 0x02, 0x00, 0x0a,
        ];
        let mut resp = vec![0u8; 528];
        resp[..2].copy_from_slice(&[msg_type::RESPONSE, 0]);
        resp[2..4].copy_from_slice(&msg_id::SIM_IO.to_le_bytes());
        resp[4..6].copy_from_slice(&528u16.to_le_bytes());
        resp[12..14].copy_from_slice(&[0x90, 0x00]);
        resp[14..16].copy_from_slice(&(fcp.len() as u16).to_le_bytes());
        resp[16..16 + fcp.len()].copy_from_slice(&fcp);

        let r = parse_sim_io(&resp).unwrap();
        assert!(r.is_success());
        assert_eq!(r.data, fcp);

        // A file the card does not have: transport status 0, SW 6A82. Only the
        // status word says it failed.
        resp[12..14].copy_from_slice(&[0x6a, 0x82]);
        resp[14..16].copy_from_slice(&0u16.to_le_bytes());
        let r = parse_sim_io(&resp).unwrap();
        assert!(!r.is_success());
        assert!(r.data.is_empty());

        // A declared length past the end of the frame is refused.
        resp[14..16].copy_from_slice(&600u16.to_le_bytes());
        assert!(matches!(
            parse_sim_io(&resp),
            Err(SitError::FieldTooLong("SIM_IO data"))
        ));
    }

    #[test]
    fn sim_io_rejects_over_long_arguments() {
        let too_deep = [0x3f00u16; SIM_IO_MAX_PATH + 1];
        assert!(matches!(
            build_sim_io(
                1,
                &SimIoRequest {
                    path: &too_deep,
                    ..Default::default()
                }
            ),
            Err(SitError::ArgTooLong("SIM_IO path"))
        ));

        let too_much = vec![0u8; SIM_IO_MAX_DATA + 1];
        assert!(matches!(
            build_sim_io(
                1,
                &SimIoRequest {
                    data: &too_much,
                    ..Default::default()
                }
            ),
            Err(SitError::ArgTooLong("SIM_IO data"))
        ));

        let too_long = [0u8; SIM_IO_MAX_AID + 1];
        assert!(matches!(
            build_sim_io(
                1,
                &SimIoRequest {
                    aid: &too_long,
                    ..Default::default()
                }
            ),
            Err(SitError::ArgTooLong("SIM_IO AID"))
        ));
    }

    /// Captured facility-lock query and its two observed replies.
    #[test]
    fn facility_lock_round_trip() {
        let aid: [u8; 16] = [
            0xa0, 0x00, 0x00, 0x00, 0x87, 0x10, 0x02, 0xff, 0x33, 0xff, 0xff, 0x89, 0x01, 0x01,
            0x01, 0x00,
        ];
        let withaid = build_get_facility_lock_aid(7, 0x10, &aid);
        // payload+0 is the facility; payload+41 is 07, the length, then the AID.
        assert_eq!(withaid[12], 0x10);
        assert_eq!(&withaid[53..55], &[0x07, 0x10]);
        assert_eq!(&withaid[55..71], &aid);

        let req = build_get_facility_lock(7, 0x03);
        assert_eq!(req.len(), 71);
        assert_eq!(&req[..8], &[0x00, 0x00, 0x09, 0x02, 0x47, 0x00, 0x07, 0x00]);
        assert_eq!(req[12], 0x03);
        assert!(req[13..].iter().all(|b| *b == 0));

        let unlocked = [
            0x01, 0x00, 0x09, 0x02, 0x0e, 0x00, 0x01, 0x00, 0, 0, 0, 0, 0, 0,
        ];
        let locked = [
            0x01, 0x00, 0x09, 0x02, 0x0e, 0x00, 0x01, 0x00, 0, 0, 0, 0, 0, 1,
        ];
        assert!(!parse_facility_lock(&unlocked).unwrap());
        assert!(parse_facility_lock(&locked).unwrap());
    }
}
