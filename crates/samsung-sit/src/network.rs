//! Network service: selection mode and PLMN selection
//! (`QUERY_NETWORK_SELECTION_MODE` 0x0703, `SET_NETWORK_SELECTION_AUTO` 0x0704,
//! `SET_NETWORK_SELECTION_MANUAL` 0x0705), packet-service state
//! (`GET_PS_SERVICE` 0x0711), and PLMN search (`NETWORK_SCAN` 0x0734 with its
//! `NET_SCAN_RESULT` 0x0736 indications).
//!
//! The query responses are single values following the standard envelope
//! (8-byte header + 4-byte transport status, payload at `@12`). Layouts are
//! confirmed against captured frames and the downstream RIL notes in
//! `research/sit-protocol.md`.

use crate::{expect_message, expect_ok_response, frame_header, le32, msg_id, msg_type, SitError};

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

/// Build a `SET_NETWORK_SELECTION_AUTO` (0x0704) request: a bare query frame,
/// byte-identical to the captured downstream request. rild sends it right after
/// `QUERY_NETWORK_SELECTION_MODE`, and the CP answers with a bare ack and then
/// starts searching, reporting the result as a `SERVING_NETWORK` indication.
pub fn build_set_network_selection_auto(token: u16) -> Vec<u8> {
    crate::build_query(msg_id::SET_NETWORK_SELECTION_AUTO, token)
}

/// Build a `SET_NETWORK_SELECTION_MANUAL` (0x0705) request: `u32le rat @12`
/// (the same radio-technology numbering the registration responses use, e.g.
/// 14 = LTE) followed by the PLMN as ASCII digits with a `'#'` terminator.
///
/// The corpus only covers 5-digit PLMNs, which makes a 22-byte frame; a 6-digit
/// MNC extends the field (and the frame) by one byte, matching how the CP's own
/// operator records terminate the digits rather than padding them.
///
/// The ack carries the outcome in the second half of the status word (`u16 @10`,
/// which [`parse_network_selection_manual_result`] returns): 0 on success, and
/// on the captured failures 2 for an unavailable PLMN and 7 for one that
/// answered with a registration reject.
pub fn build_set_network_selection_manual(
    token: u16,
    plmn: &str,
    rat: u8,
) -> Result<Vec<u8>, SitError> {
    if plmn.is_empty() || plmn.len() > 6 || !plmn.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SitError::Malformed("network selection PLMN"));
    }
    let mut body = vec![0u8; 8 + plmn.len() + 1];
    body[4..8].copy_from_slice(&u32::from(rat).to_le_bytes());
    body[8..8 + plmn.len()].copy_from_slice(plmn.as_bytes());
    body[8 + plmn.len()] = b'#';
    Ok(frame_header(
        msg_id::SET_NETWORK_SELECTION_MANUAL,
        token,
        &body,
    ))
}

/// Read the outcome of a `SET_NETWORK_SELECTION_MANUAL` (0x0705) ack. The
/// transport status (`u16 @8`) is zero even when the selection failed, so the
/// real result lives in the trailing half of the 4-byte status word.
pub fn parse_network_selection_manual_result(frame: &[u8]) -> Result<u16, SitError> {
    expect_ok_response(frame, msg_id::SET_NETWORK_SELECTION_MANUAL)?;
    crate::le16(frame, 10)
}

/// `NETWORK_SCAN` (0x0734) sub-command: start a PLMN search.
const SCAN_CMD_START: u8 = 0;
/// `NETWORK_SCAN` (0x0734) sub-command: stop the running search.
const SCAN_CMD_STOP: u8 = 2;
/// Body bytes before the first RAT specifier: the 4 reserved bytes the CP
/// expects in every request, then the scan parameters.
const SCAN_PARAMS_SIZE: usize = 14;
/// One RAT specifier slot. Only its leading RAT id is ever non-zero downstream.
const SCAN_SPECIFIER_SIZE: usize = 78;
/// Downstream always offers all four RATs, one specifier each.
const SCAN_SPECIFIERS: usize = 4;
/// Seconds the CP is given to complete the search, as downstream requests it.
const SCAN_MAX_SECONDS: u16 = 300;

/// The record RAT byte for an LTE result. It is the only value the corpus shows,
/// because the captured scans ran where no other RAT was on air; the numbering
/// is the specifier order (`1..=4`) the request offers, not the `rat` numbering
/// of the registration responses.
pub const SCAN_RAT_LTE: u8 = 2;

/// Build a `NETWORK_SCAN` (0x0734) start request. The 334-byte frame is the scan
/// parameters (`u8 cmd @12`, `u16le max seconds @15`, then two constants) plus
/// four 78-byte RAT specifiers whose only populated field is a leading RAT id of
/// 1..=4 -- reproduced from the three captured downstream scans, which are
/// byte-identical to each other.
pub fn build_start_network_scan(token: u16) -> Vec<u8> {
    let mut body = vec![0u8; SCAN_PARAMS_SIZE + SCAN_SPECIFIERS * SCAN_SPECIFIER_SIZE];
    body[4] = SCAN_CMD_START;
    body[7..9].copy_from_slice(&SCAN_MAX_SECONDS.to_le_bytes());
    // Two constants whose meaning is not pinned down; downstream sends 1 and 3
    // in every captured scan, so they are replayed verbatim.
    body[9] = 1;
    body[10] = 3;
    for i in 0..SCAN_SPECIFIERS {
        body[SCAN_PARAMS_SIZE + i * SCAN_SPECIFIER_SIZE] = i as u8 + 1;
    }
    frame_header(msg_id::NETWORK_SCAN, token, &body)
}

/// Build a `NETWORK_SCAN` (0x0734) stop request: the scan parameters with
/// `cmd = 2` and no specifiers, a 22-byte frame. Downstream sends it both to
/// abort a search and immediately before selecting a PLMN manually.
pub fn build_stop_network_scan(token: u16) -> Vec<u8> {
    let mut body = vec![0u8; SCAN_PARAMS_SIZE];
    body[4] = SCAN_CMD_STOP;
    frame_header(msg_id::NETWORK_SCAN, token, &body)
}

/// One cell found by a network scan. The CP reports a record per *cell*, not per
/// operator, so the same PLMN repeats once for every cell of it that was seen --
/// confirmed on hardware, where a scan grew to 16 records covering 3 operators.
/// Callers presenting a network list have to collapse them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScannedNetwork {
    pub plmn: String,
    /// The CP sets this on cells of the PLMN it is currently registered on.
    pub serving: bool,
    /// Raw RAT id, see [`SCAN_RAT_LTE`].
    pub rat: u8,
}

/// Bytes between the header and the first record: `u8 flag @8` (1 in every
/// captured frame), `u8 count @9`, then three reserved bytes.
const SCAN_RESULT_PREAMBLE: usize = 5;
/// Fixed size of one scan record. Every captured frame length is exactly
/// `8 + SCAN_RESULT_PREAMBLE + count * SCAN_RECORD_SIZE`.
const SCAN_RECORD_SIZE: usize = 316;

/// Parse a `NET_SCAN_RESULT` (0x0736) indication into the PLMNs it reports.
///
/// The CP emits one indication per batch while a scan runs, each repeating the
/// networks found so far, so the caller should keep the newest batch rather than
/// accumulating. Record layout: `u8 rat @0`, `u8 serving @1`, then the PLMN as
/// ASCII digits terminated by `'#'` at `@3`. Confirmed-but-unused fields follow
/// (`u32le cell id @9`, `u32le tac @17`, `u32le earfcn @21`); the rest of the
/// 316-byte record is undecoded.
pub fn parse_net_scan_result(frame: &[u8]) -> Result<Vec<ScannedNetwork>, SitError> {
    expect_message(frame, &[(msg_id::NET_SCAN_RESULT, msg_type::INDICATION)])?;
    let count = *frame.get(9).ok_or(SitError::Truncated)? as usize;
    let base = crate::HEADER_SIZE + SCAN_RESULT_PREAMBLE;
    if frame.len() < base + count * SCAN_RECORD_SIZE {
        return Err(SitError::Truncated);
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let rec = &frame[base + i * SCAN_RECORD_SIZE..];
        out.push(ScannedNetwork {
            plmn: crate::registration::read_plmn(&rec[3..]),
            serving: rec[1] != 0,
            rat: rec[0],
        });
    }
    Ok(out)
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

    /// Rebuild the captured `tier-1-5-manual-operator` start-scan request
    /// (`0x0734`, 334 bytes, token 0x03ee) byte for byte.
    #[test]
    fn start_network_scan_matches_capture() {
        let f = build_start_network_scan(0x03ee);
        assert_eq!(f.len(), 334);
        let nonzero: Vec<(usize, u8)> = f
            .iter()
            .enumerate()
            .filter(|(_, b)| **b != 0)
            .map(|(i, b)| (i, *b))
            .collect();
        assert_eq!(
            nonzero,
            vec![
                (2, 0x34),
                (3, 0x07),
                (4, 0x4e),
                (5, 0x01),
                (6, 0xee),
                (7, 0x03),
                (15, 0x2c),
                (16, 0x01),
                (17, 0x01),
                (18, 0x03),
                (22, 0x01),
                (100, 0x02),
                (178, 0x03),
                (256, 0x04),
            ]
        );
    }

    /// Captured stop request, sent just before a manual selection.
    #[test]
    fn stop_network_scan_matches_capture() {
        assert_eq!(
            build_stop_network_scan(0x0440),
            vec![
                0x00, 0x00, 0x34, 0x07, 0x16, 0x00, 0x40, 0x04, 0x00, 0x00, 0x00, 0x00, 0x02, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            ]
        );
    }

    /// Captured automatic-selection request.
    #[test]
    fn network_selection_auto_matches_capture() {
        assert_eq!(
            build_set_network_selection_auto(0x04cb),
            vec![0x00, 0x00, 0x04, 0x07, 0x0c, 0x00, 0xcb, 0x04, 0x00, 0x00, 0x00, 0x00]
        );
    }

    /// Captured manual selection of o2 (26203) on LTE.
    #[test]
    fn network_selection_manual_matches_capture() {
        assert_eq!(
            build_set_network_selection_manual(0x0441, "26203", 14).unwrap(),
            vec![
                0x00, 0x00, 0x05, 0x07, 0x16, 0x00, 0x41, 0x04, 0x00, 0x00, 0x00, 0x00, 0x0e, 0x00,
                0x00, 0x00, 0x32, 0x36, 0x32, 0x30, 0x33, 0x23,
            ]
        );
        assert!(build_set_network_selection_manual(0, "", 14).is_err());
        assert!(build_set_network_selection_manual(0, "2620x", 14).is_err());
    }

    /// The three captured acks: o2 accepted, 26223 unavailable, Vodafone denied.
    #[test]
    fn network_selection_manual_result_is_past_the_transport_status() {
        let ok = [
            0x01, 0x00, 0x05, 0x07, 0x0c, 0x00, 0x41, 0x04, 0x00, 0x00, 0x00, 0x00,
        ];
        let unavailable = [
            0x01, 0x00, 0x05, 0x07, 0x0c, 0x00, 0x5c, 0x04, 0x00, 0x00, 0x02, 0x00,
        ];
        let denied = [
            0x01, 0x00, 0x05, 0x07, 0x0c, 0x00, 0x90, 0x04, 0x00, 0x00, 0x07, 0x00,
        ];
        assert_eq!(parse_network_selection_manual_result(&ok).unwrap(), 0);
        assert_eq!(
            parse_network_selection_manual_result(&unavailable).unwrap(),
            2
        );
        assert_eq!(parse_network_selection_manual_result(&denied).unwrap(), 7);
    }

    /// The captured single-record `NET_SCAN_RESULT`: o2 (26203), serving, LTE.
    #[test]
    fn net_scan_result_single_record() {
        let mut f = vec![0u8; 329];
        f[..8].copy_from_slice(&[0x02, 0x00, 0x36, 0x07, 0x49, 0x01, 0x00, 0x00]);
        f[8] = 0x01; // flag, 1 in every captured frame
        f[9] = 0x01; // record count
        f[13] = 0x02; // rat
        f[14] = 0x01; // serving
        f[16..22].copy_from_slice(b"26203#");
        let nets = parse_net_scan_result(&f).unwrap();
        assert_eq!(
            nets,
            vec![ScannedNetwork {
                plmn: "26203".to_string(),
                serving: true,
                rat: SCAN_RAT_LTE,
            }]
        );
    }

    /// Multi-record batch: every captured length is `13 + count * 316`, and only
    /// the camped PLMN is flagged serving.
    #[test]
    fn net_scan_result_multiple_records() {
        let count = 3usize;
        let mut f = vec![0u8; 13 + count * 316];
        f[..8].copy_from_slice(&[0x02, 0x00, 0x36, 0x07, 0xc1, 0x03, 0x00, 0x00]);
        f[8] = 0x01;
        f[9] = count as u8;
        for (i, (plmn, serving)) in [("26203", true), ("26201", false), ("26202", false)]
            .iter()
            .enumerate()
        {
            let base = 13 + i * 316;
            f[base] = SCAN_RAT_LTE;
            f[base + 1] = u8::from(*serving);
            f[base + 3..base + 8].copy_from_slice(plmn.as_bytes());
            f[base + 8] = b'#';
        }
        let nets = parse_net_scan_result(&f).unwrap();
        assert_eq!(nets.len(), 3);
        assert_eq!(nets[0].plmn, "26203");
        assert!(nets[0].serving);
        assert_eq!(nets[2].plmn, "26202");
        assert!(!nets[2].serving);

        // A frame that cannot hold the records it announces is truncated.
        f.truncate(13 + 2 * 316);
        assert!(matches!(
            parse_net_scan_result(&f),
            Err(SitError::Truncated)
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
