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
}
