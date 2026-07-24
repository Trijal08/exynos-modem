//! Small network-service query responses:
//! `QUERY_NETWORK_SELECTION_MODE` (0x0703) and `GET_PS_SERVICE` (0x0711).
//!
//! Both are single-value responses following the standard envelope (8-byte
//! header + 4-byte transport status, payload at `@12`). Layouts are confirmed
//! against captured frames and the downstream RIL notes in
//! `research/sit-protocol.md`.

use crate::{expect_ok_response, le32, msg_id, SitError};

/// How the network to camp on is chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkSelectionMode {
    Automatic,
    Manual,
}

/// Parse a `QUERY_NETWORK_SELECTION_MODE` (0x0703) response. The 16-byte frame
/// is the envelope plus a single `u32le mode @12` (0 = automatic, 1 = manual);
/// the whole corpus is automatic, so only that value is seen on the wire.
pub fn parse_network_selection_mode(frame: &[u8]) -> Result<NetworkSelectionMode, SitError> {
    expect_ok_response(frame, msg_id::QUERY_NETWORK_SELECTION_MODE)?;
    match le32(frame, 12)? {
        0 => Ok(NetworkSelectionMode::Automatic),
        1 => Ok(NetworkSelectionMode::Manual),
        other => Err(SitError::Unsupported {
            what: "network selection mode",
            value: other as usize,
        }),
    }
}

/// Parse a `GET_PS_SERVICE` (0x0711) response. The 13-byte frame is the envelope
/// plus a single `u8 state @12`; a non-zero state means packet-switched data
/// calls are allowed.
pub fn parse_ps_service(frame: &[u8]) -> Result<bool, SitError> {
    expect_ok_response(frame, msg_id::GET_PS_SERVICE)?;
    Ok(*frame.get(12).ok_or(SitError::Truncated)? != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_selection_mode_automatic() {
        // Captured 16-byte response: envelope + all-zero mode.
        let f = [
            0x01, 0x00, 0x03, 0x07, 0x10, 0x00, 0x02, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
        ];
        assert_eq!(
            parse_network_selection_mode(&f).unwrap(),
            NetworkSelectionMode::Automatic
        );
    }

    #[test]
    fn network_selection_mode_manual_and_unknown() {
        let mut f = [
            0x01, 0x00, 0x03, 0x07, 0x10, 0x00, 0x02, 0x00, 0, 0, 0, 0, 1, 0, 0, 0,
        ];
        assert_eq!(
            parse_network_selection_mode(&f).unwrap(),
            NetworkSelectionMode::Manual
        );
        f[12] = 9; // unknown mode value
        assert!(matches!(
            parse_network_selection_mode(&f),
            Err(SitError::Unsupported { .. })
        ));
    }

    #[test]
    fn ps_service_allowed() {
        // Captured 13-byte response: envelope + state = 1 (allowed).
        let f = [
            0x01, 0x00, 0x11, 0x07, 0x0d, 0x00, 0x02, 0x00, 0, 0, 0, 0, 1,
        ];
        assert!(parse_ps_service(&f).unwrap());

        let mut f0 = f;
        f0[12] = 0;
        assert!(!parse_ps_service(&f0).unwrap());
    }
}
