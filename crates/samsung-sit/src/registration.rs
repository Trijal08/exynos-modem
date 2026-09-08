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
    /// LTE voice-over-PS support, when explicitly reported for a registered
    /// packet service. Unknown for other RATs, voice replies and older frames.
    pub vops_supported: Option<bool>,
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
    let radio_technology = *frame.get(rat_off).ok_or(SitError::Truncated)?;
    let registered = state == 1 || state == 5;
    // ProtocolNetDataRegStateAdapter::GetImsVops reads @0x2d (stream.so
    // vaddr 0x4b640). The base.so toRadioTech table maps SIT 14 and 20 to
    // Android LTE (14); SIT 20 is not Android NR. Registered captures agree:
    // o2 reports 1, Saily reports 0, on Android and mainline alike.
    let vops_supported = if hdr.id == msg_id::GET_DATA_REGISTRATION
        && registered
        && matches!(radio_technology, 14 | 20)
    {
        match frame.get(0x2d) {
            Some(0) => Some(false),
            Some(1) => Some(true),
            _ => None,
        }
    } else {
        None
    };
    Ok(Registration {
        state,
        radio_technology,
        registered,
        vops_supported,
    })
}

/// A network's refusal of an attach, from `REGISTRATION_FAILED` (0x074a).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistrationFailure {
    /// The PLMN that refused us, as its digits.
    pub plmn: String,
    /// The domain the attempt covered. The CP rejects a combined attach and its
    /// domain-specific retries separately, so one refusal arrives as several of
    /// these within a few milliseconds.
    pub circuit_switched: bool,
    pub packet_switched: bool,
    /// 3GPP reject cause (TS 24.301 EMM / TS 24.008 GMM), `None` when the CP
    /// says it does not have one.
    pub cause: Option<u8>,
    /// Slice-specific cause from TS 24.501 6.4.2, `None` when absent.
    pub additional_cause: Option<u8>,
}

impl RegistrationFailure {
    /// Whether the network is telling us to simply attach again.
    ///
    /// Only cause 10 says that: "implicitly detached" means the network has no
    /// context for this UE and TS 24.301 5.5.3.2.5 has the UE start a *new*
    /// attach. The other causes seen on this hardware are not retryable in any
    /// useful sense -- 11 (PLMN not allowed) is what writes the forbidden-PLMN
    /// list, and 15 (no suitable cells in tracking area) is answered by cell
    /// reselection, which is the CP's own job. Retrying either would be a busy
    /// loop against a network that has already made up its mind.
    pub fn is_retryable(&self) -> bool {
        self.cause == Some(10)
    }
}

/// Parse a `REGISTRATION_FAILED` (0x074a) indication.
///
/// Layout from `ProtocolRegistrationFailedAdapter::Init`
/// (`vendor.radio.protocol.sit.stream.so` @ `0x4edc0`), which fills the AOSP
/// `IRadioNetworkIndication.registrationFailed` arguments: a 6-byte ASCII PLMN
/// at `@8` (`'#'` pads a two-digit MNC), the domain at `@14` indexed through a
/// table into the `Domain` bitfield, then the cause and the slice-specific
/// additional cause, each using `0xff` for "not available". A 282-byte
/// `CellIdentity` follows at `@17`, which this does not decode.
pub fn parse_registration_failed(frame: &[u8]) -> Result<RegistrationFailure, SitError> {
    expect_message(
        frame,
        &[(msg_id::REGISTRATION_FAILED, msg_type::INDICATION)],
    )?;
    // The adapter requires a frame long enough to hold the additional cause.
    if frame.len() <= 0x10 {
        return Err(SitError::Truncated);
    }

    // Domain byte -> AOSP Domain bitfield (CS = 1, PS = 2), via the vendor's
    // 3-entry table at .rodata 0x2aafc = {3, 1, 2} indexed by `byte - 1`.
    let domain = match frame[0x0e] {
        1 => 3,
        2 => 1,
        3 => 2,
        _ => 0,
    };
    let optional = |b: u8| if b == 0xff { None } else { Some(b) };

    Ok(RegistrationFailure {
        plmn: read_plmn(&frame[8..0x0e]),
        circuit_switched: domain & 1 != 0,
        packet_switched: domain & 2 != 0,
        cause: optional(frame[0x0f]),
        additional_cause: optional(frame[0x10]),
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Operator {
    pub plmn: String,
    pub short_name: String,
    pub long_name: String,
}

pub(crate) fn read_plmn(src: &[u8]) -> String {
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
        assert_eq!(r.vops_supported, None);
    }

    #[test]
    fn registration_vops_is_optional_and_lte_only() {
        let mut frame = [0u8; 86];
        frame[..8].copy_from_slice(&[1, 0, 1, 7, 86, 0, 2, 0]);
        for rat in [14, 20] {
            frame[15] = rat;
            for state in [1, 5] {
                frame[12] = state;
                for (wire, expected) in [(0, Some(false)), (1, Some(true)), (0xff, None)] {
                    frame[0x2d] = wire;
                    assert_eq!(parse_registration(&frame).unwrap().vops_supported, expected);
                }
            }
        }
        frame[0x2d] = 1;
        frame[12] = 0;
        assert_eq!(parse_registration(&frame).unwrap().vops_supported, None);
        frame[12] = 1;
        // Unknown/non-LTE RATs must not interpret an unrelated or stale byte.
        for rat in [0, 3, 21] {
            frame[15] = rat;
            assert_eq!(parse_registration(&frame).unwrap().vops_supported, None);
        }
        frame[15] = 14;
        frame[4] = 16;
        assert_eq!(parse_registration(&frame[..16]).unwrap().vops_supported, None);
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
        assert!(matches!(parse_operator(&resp), Err(SitError::Malformed(_))));
    }

    /// A `REGISTRATION_FAILED` carrying `plmn`, `domain` and `cause`. The real
    /// frames are 299 bytes, all but the first 17 being a CellIdentity this does
    /// not read.
    fn reject(plmn: &[u8; 6], domain: u8, cause: u8, additional: u8) -> Vec<u8> {
        let mut f = vec![0u8; 299];
        f[0] = msg_type::INDICATION;
        f[2..4].copy_from_slice(&msg_id::REGISTRATION_FAILED.to_le_bytes());
        let len = f.len() as u16;
        f[4..6].copy_from_slice(&len.to_le_bytes());
        f[8..0x0e].copy_from_slice(plmn);
        f[0x0e] = domain;
        f[0x0f] = cause;
        f[0x10] = additional;
        f
    }

    /// The burst this hardware produced on a boot that would not attach: the
    /// home network refusing a combined attach and then the PS-only retry, both
    /// with cause 10.
    #[test]
    fn the_home_network_refusing_an_attach_decodes() {
        let combined = parse_registration_failed(&reject(b"26203#", 1, 10, 0)).unwrap();
        assert_eq!(combined.plmn, "26203");
        assert!(combined.circuit_switched && combined.packet_switched);
        assert_eq!(combined.cause, Some(10));
        assert_eq!(combined.additional_cause, Some(0));
        assert!(combined.is_retryable(), "cause 10 means attach again");

        let ps_only = parse_registration_failed(&reject(b"26203#", 3, 10, 0)).unwrap();
        assert!(!ps_only.circuit_switched && ps_only.packet_switched);
        assert!(ps_only.is_retryable());

        let cs_only = parse_registration_failed(&reject(b"26202#", 2, 15, 0)).unwrap();
        assert!(cs_only.circuit_switched && !cs_only.packet_switched);
    }

    /// The causes from the downstream corpus. Neither is worth retrying: 11
    /// writes the forbidden-PLMN list, 15 is answered by cell reselection.
    #[test]
    fn a_permanent_refusal_is_not_retryable() {
        for (plmn, cause) in [(b"26223#", 11u8), (b"26202#", 15), (b"26201#", 15)] {
            let f = parse_registration_failed(&reject(plmn, 1, cause, 0)).unwrap();
            assert_eq!(f.cause, Some(cause));
            assert!(!f.is_retryable(), "cause {cause} must not be retried");
        }
    }

    #[test]
    fn an_absent_cause_reads_as_absent_not_as_255() {
        let f = parse_registration_failed(&reject(b"26203#", 1, 0xff, 0xff)).unwrap();
        assert_eq!(f.cause, None);
        assert_eq!(f.additional_cause, None);
        assert!(!f.is_retryable());
    }

    #[test]
    fn a_frame_too_short_for_the_causes_is_rejected() {
        let mut f = reject(b"26203#", 1, 10, 0);
        f.truncate(0x10);
        let len = f.len() as u16;
        f[4..6].copy_from_slice(&len.to_le_bytes());
        assert!(matches!(
            parse_registration_failed(&f),
            Err(SitError::Truncated)
        ));
    }
}
