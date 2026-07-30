//! SIM state: `GET_SIM_STATUS` (0x0200) response and the carrier-config
//! `CARRIER_CONFIG_SIM_INFO` (0x4602) indication (ICCID + IMSI).

use crate::{expect_message, expect_ok_response, le32, msg_id, msg_type, SitError, HEADER_SIZE};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SimStatus {
    pub card_state: u8,
    pub universal_pin_state: u8,
    pub gsm_umts_app_index: u8,
    pub cdma_app_index: u8,
    pub ims_app_index: u8,
    pub app_count: u8,
    pub present: bool,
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

/// Parse a `GET_SIM_STATUS` (0x0200) response. The RIL `CardStatus` prefix is
/// dense from `@12`: card state, PIN state, the three subscription app indices,
/// then the application count. The application records that follow start at
/// `@18` with a length-prefixed AID (`0x10` then the 16-byte USIM AID in every
/// captured frame) and are not decoded yet -- nothing needs them, because the
/// PIN retry counters are *not* in this message. Like classic RIL, the CP only
/// reports remaining retries in the response to an actual PIN operation.
pub fn parse_sim_status(frame: &[u8]) -> Result<SimStatus, SitError> {
    expect_ok_response(frame, msg_id::GET_SIM_STATUS)?;
    if frame.len() < 18 {
        return Err(SitError::Truncated);
    }
    let card_state = frame[12];
    Ok(SimStatus {
        card_state,
        universal_pin_state: frame[13],
        gsm_umts_app_index: frame[14],
        cdma_app_index: frame[15],
        ims_app_index: frame[16],
        app_count: frame[17],
        present: card_state == 1,
    })
}

/// Build a `GET_FACILITY_LOCK` (0x0209) request for one facility code: a 71-byte
/// frame whose only populated byte is `u8 facility @12`. The reply is 14 bytes
/// with `u8 enabled @13` -- it carries no retry counter, so the lock state can be
/// read without spending a PIN attempt but the counters cannot.
pub fn build_get_facility_lock(token: u16, facility: u8) -> Vec<u8> {
    let mut body = vec![0u8; 63];
    body[4] = facility;
    crate::frame_header(msg_id::GET_FACILITY_LOCK, token, &body)
}

/// Parse a `GET_FACILITY_LOCK` (0x0209) response: true when the facility is
/// locked.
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

    #[test]
    fn sim_status_present() {
        let mut f = [0u8; 18];
        f[..8].copy_from_slice(&[1, 0, 0, 2, 18, 0, 1, 0]); // 0x0200 response
        f[12..18].copy_from_slice(&[1, 3, 2, 2, 5, 2]);
        let s = parse_sim_status(&f).unwrap();
        assert!(s.present);
        assert_eq!(s.app_count, 2);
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
        let mut f = [0u8; 206];
        f[..8].copy_from_slice(&[1, 0, 0, 2, 206, 0, 3, 0]);
        f[17] = 2; // two applications
        f[18] = 0x10; // AID length, start of the undecoded records
        for (byte, want_present) in [
            (pin_state::DISABLED, true),
            (pin_state::ENABLED_VERIFIED, true),
            (pin_state::ENABLED_NOT_VERIFIED, true),
        ] {
            f[12] = 1;
            f[13] = byte;
            let s = parse_sim_status(&f).unwrap();
            assert_eq!(s.universal_pin_state, byte);
            assert_eq!(s.present, want_present);
        }
        // Card removed: the captured 80-byte reply is all zeroes past the status.
        let mut empty = [0u8; 80];
        empty[..8].copy_from_slice(&[1, 0, 0, 2, 80, 0, 3, 0]);
        let s = parse_sim_status(&empty).unwrap();
        assert_eq!(s.card_state, 0);
        assert_eq!(s.universal_pin_state, pin_state::UNKNOWN);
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
