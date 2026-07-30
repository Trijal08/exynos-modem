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
    let mut body = vec![0u8; 63];
    body[4] = facility;
    crate::frame_header(msg_id::GET_FACILITY_LOCK, token, &body)
}

/// Parse a `GET_FACILITY_LOCK` (0x0209) response: true when the facility is
/// locked. The retry counters are in [`parse_sim_status`], not here.
pub fn parse_facility_lock(frame: &[u8]) -> Result<bool, SitError> {
    expect_ok_response(frame, msg_id::GET_FACILITY_LOCK)?;
    Ok(*frame.get(13).ok_or(SitError::Truncated)? != 0)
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

    /// Captured facility-lock query and its two observed replies.
    #[test]
    fn facility_lock_round_trip() {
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
