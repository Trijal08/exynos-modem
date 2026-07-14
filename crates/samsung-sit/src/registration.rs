//! Voice/data registration state (`GET_VOICE_REGISTRATION` 0x0700 /
//! `GET_DATA_REGISTRATION` 0x0701) and operator info (`GET_OPERATOR` 0x0702
//! response / `SERVING_NETWORK` 0x070e indication).

use crate::{expect_message, msg_id, msg_type, SitError};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    /// Raw registration state (1 = home, 5 = roaming).
    pub state: u8,
    pub radio_technology: u8,
    pub registered: bool,
}

/// Parse a `GET_VOICE_REGISTRATION` (0x0700) or `GET_DATA_REGISTRATION` (0x0701)
/// response. Both carry the registration state at `@12`, but the
/// radio-technology byte sits one earlier in the voice response (`@14`) than in
/// the data response (`@15`) -- confirmed against captured frames, where
/// `state ∈ {1,5}` correlates exactly with `rat = 14` (LTE) at that offset.
pub fn parse_registration(frame: &[u8]) -> Result<Registration, SitError> {
    let hdr = expect_message(
        frame,
        &[
            (msg_id::GET_VOICE_REGISTRATION, msg_type::RESPONSE),
            (msg_id::GET_DATA_REGISTRATION, msg_type::RESPONSE),
        ],
    )?;
    let rat_off = if hdr.id == msg_id::GET_VOICE_REGISTRATION {
        14
    } else {
        15
    };
    let state = *frame.get(12).ok_or(SitError::Truncated)?;
    Ok(Registration {
        state,
        radio_technology: *frame.get(rat_off).ok_or(SitError::Truncated)?,
        registered: state == 1 || state == 5,
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Operator {
    pub plmn: String,
    pub short_name: String,
    pub long_name: String,
}

fn read_plmn(src: &[u8]) -> String {
    src.iter()
        .take(6)
        .take_while(|b| b.is_ascii_digit())
        .map(|&b| b as char)
        .collect()
}

fn read_operator_name(src: &[u8], max: usize) -> String {
    let field = &src[..src.len().min(max)];
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    match std::str::from_utf8(&field[..end]) {
        Ok(s) => s.trim().to_string(),
        Err(_) => String::new(),
    }
}

pub fn parse_operator(frame: &[u8]) -> Result<Operator, SitError> {
    let hdr = expect_message(
        frame,
        &[
            (msg_id::GET_OPERATOR, msg_type::RESPONSE),
            (msg_id::SERVING_NETWORK, msg_type::INDICATION),
        ],
    )?;
    let (plmn_off, short_off, long_off) = match hdr.id {
        msg_id::GET_OPERATOR => (12usize, 18usize, 50usize),
        _ => (9usize, 35usize, 67usize), // SERVING_NETWORK
    };
    let len = frame.len();
    if len <= plmn_off {
        // The CP emits a header-only (8-byte) SERVING_NETWORK indication when the
        // serving network is currently none/unknown -- during search before the
        // first registration and in reselection transients. Decode it as an empty
        // operator; a GET_OPERATOR response this short is genuinely malformed.
        if hdr.id == msg_id::SERVING_NETWORK {
            return Ok(Operator::default());
        }
        return Err(SitError::Malformed("operator payload"));
    }

    let mut op = Operator {
        plmn: read_plmn(&frame[plmn_off..]),
        ..Default::default()
    };
    if len > short_off {
        op.short_name = read_operator_name(&frame[short_off..], 32);
    }
    if len > long_off {
        op.long_name = read_operator_name(&frame[long_off..], 64);
    }
    Ok(op)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_registration_home_lte() {
        let mut f = [0u8; 86];
        f[..8].copy_from_slice(&[1, 0, 1, 7, 86, 0, 2, 0]); // 0x0701 response
        f[12] = 1; // state = home
        f[15] = 14; // rat (data reg: @15)
        let r = parse_registration(&f).unwrap();
        assert!(r.registered);
        assert_eq!(r.state, 1);
        assert_eq!(r.radio_technology, 14);
    }

    #[test]
    fn voice_registration_roaming_lte() {
        let mut f = [0u8; 88];
        f[..8].copy_from_slice(&[1, 0, 0, 7, 88, 0, 2, 0]); // 0x0700 response
        f[12] = 5; // state = roaming
        f[14] = 14; // rat (voice reg: @14, one earlier than data)
        let r = parse_registration(&f).unwrap();
        assert!(r.registered);
        assert_eq!(r.state, 5);
        assert_eq!(r.radio_technology, 14);
    }

    #[test]
    fn operator_response_and_indication() {
        // Synthetic PLMN 001/01 (test network) and placeholder operator names.
        let mut resp = [0u8; 119];
        resp[..8].copy_from_slice(&[1, 0, 2, 7, 119, 0, 3, 0]); // 0x0702 response
        resp[12..18].copy_from_slice(b"00101#");
        resp[18..24].copy_from_slice(b"TestOp");
        resp[50..63].copy_from_slice(b"Test Operator");
        let op = parse_operator(&resp).unwrap();
        assert_eq!(op.plmn, "00101");
        assert_eq!(op.short_name, "TestOp");
        assert_eq!(op.long_name, "Test Operator");

        let mut ind = [0u8; 131];
        ind[..8].copy_from_slice(&[2, 0, 0x0e, 7, 131, 0, 0, 0]); // 0x070e indication
        ind[9..15].copy_from_slice(b"00101#");
        ind[35..41].copy_from_slice(b"TestOp");
        ind[67..80].copy_from_slice(b"Test Operator");
        let op = parse_operator(&ind).unwrap();
        assert_eq!(op.plmn, "00101");
        assert_eq!(op.short_name, "TestOp");
        assert_eq!(op.long_name, "Test Operator");
    }

    #[test]
    fn empty_serving_network_is_default_operator() {
        // Captured header-only SERVING_NETWORK indication (no serving network
        // yet / reselection transient): 8 bytes, no payload past the header.
        let frame = [0x02, 0x00, 0x0e, 0x07, 0x08, 0x00, 0x00, 0x00];
        let op = parse_operator(&frame).unwrap();
        assert_eq!(op, Operator::default());

        // A GET_OPERATOR response with a zero status but no operator payload is
        // still malformed (header + 4-byte status, nothing at plmn_off = 12).
        let resp = [0x01, 0x00, 0x02, 0x07, 0x0c, 0x00, 0x00, 0x00, 0, 0, 0, 0];
        assert!(matches!(
            parse_operator(&resp),
            Err(SitError::Malformed(_))
        ));
    }
}
