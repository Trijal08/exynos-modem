//! Network service: selection mode and PLMN selection
//! (`QUERY_NETWORK_SELECTION_MODE` 0x0703, `SET_NETWORK_SELECTION_AUTO` 0x0704,
//! `SET_NETWORK_SELECTION_MANUAL` 0x0705), packet-service state
//! (`GET_PS_SERVICE` 0x0711), PLMN search (`NETWORK_SCAN` 0x0734 with its
//! `NET_SCAN_RESULT` 0x0736 indications), and the allowed radio generations
//! (`SET`/`GET_ALLOWED_NETWORK_TYPE_BITMAP` 0x074f/0x0750).
//!
//! The query responses are single values following the standard envelope
//! (8-byte header + 4-byte transport status, payload at `@12`). Layouts are
//! confirmed against captured frames and the downstream RIL notes in
//! `docs/subsystems/modem/reference/sit-protocol.md`.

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
/// Validate a `SET_NETWORK_SELECTION_MANUAL` ack.
///
/// There is nothing to read out of it: the ack is header + status only, and a
/// refusal *is* the status. Earlier this returned a "result word" read from
/// `@10`, which was this same status byte before it was identified -- captured
/// refusals carry 2 (`GENERIC_FAILURE`) and 7 (`CANCELLED`) there.
pub fn parse_network_selection_manual_ack(frame: &[u8]) -> Result<(), SitError> {
    expect_ok_response(frame, msg_id::SET_NETWORK_SELECTION_MANUAL)?;
    Ok(())
}

/// Which radio generations the CP may use, as
/// `SET_ALLOWED_NETWORK_TYPE_BITMAP` (0x074f) selects them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NetworkGenerations {
    pub gsm: bool,
    pub umts: bool,
    pub lte: bool,
    pub nr: bool,
}

/*
 * The bitmap groups its bits per generation. Three values are attested, each
 * tied to a marker in the capture:
 *
 *   0x00000206  "forced 2g, connected to 2g"      -> bits 1, 2, 9
 *   0x0000037e  "forced 3g" (Android 3G = 2G+3G)  -> adds bits 3, 4, 5, 6, 8
 *   0x000403fe  rild's default, sent every boot   -> adds bits 7 and 18
 *
 * Subtracting them leaves one group per generation, and their union is exactly
 * the default -- so the grouping is pinned even though the identity of the
 * individual bits is not (five 3G bits is the right count for
 * UMTS/HSDPA/HSUPA/HSPA/HSPAP, three 2G bits for GSM/GPRS/EDGE). Which of the
 * two leftover bits is LTE and which is NR does not follow from the capture,
 * where no LTE-only or NR-only mask was ever set; that split was settled on
 * hardware instead.
 */
const NETWORK_TYPE_GSM: u32 = 0x0000_0206;
const NETWORK_TYPE_UMTS: u32 = 0x0000_0178;
const NETWORK_TYPE_LTE: u32 = 0x0000_0080;
const NETWORK_TYPE_NR: u32 = 0x0004_0000;

impl NetworkGenerations {
    /// Every generation the modem has bits for -- rild's boot default.
    pub const ALL: Self = Self {
        gsm: true,
        umts: true,
        lte: true,
        nr: true,
    };

    pub fn to_bitmap(self) -> u32 {
        let mut mask = 0;
        if self.gsm {
            mask |= NETWORK_TYPE_GSM;
        }
        if self.umts {
            mask |= NETWORK_TYPE_UMTS;
        }
        if self.lte {
            mask |= NETWORK_TYPE_LTE;
        }
        if self.nr {
            mask |= NETWORK_TYPE_NR;
        }
        mask
    }

    /// A generation counts as allowed when any of its bits is set, so a mask the
    /// CP reports with only part of a family still round-trips to that family.
    pub fn from_bitmap(mask: u32) -> Self {
        Self {
            gsm: mask & NETWORK_TYPE_GSM != 0,
            umts: mask & NETWORK_TYPE_UMTS != 0,
            lte: mask & NETWORK_TYPE_LTE != 0,
            nr: mask & NETWORK_TYPE_NR != 0,
        }
    }

    pub fn is_empty(self) -> bool {
        !self.gsm && !self.umts && !self.lte && !self.nr
    }
}

/// Parse a `GET_RC_NETWORK_TYPE` (0x0718) response: which radio generations the
/// modem *has*, as opposed to which it is currently permitted to use.
///
/// Same bitmap space as `GET_ALLOWED_NETWORK_TYPE_BITMAP`, but it names one
/// representative bit per generation rather than expanding every technology:
/// `0x00040288` on a part that does GSM, UMTS, LTE and NR, where the allowed
/// bitmap's own "everything" is `0x000403fe`. [`NetworkGenerations::from_bitmap`]
/// tests each group for any bit, so it reads both encodings.
///
/// Confirmed a capability rather than a setting by restricting the modem to 2G
/// on hardware: `0x0750` went to `0x00000206` and `0x070b` to `0x00000001`,
/// while this stayed `0x00040288`.
pub fn parse_radio_capability(frame: &[u8]) -> Result<NetworkGenerations, SitError> {
    expect_ok_response(frame, msg_id::GET_RADIO_CAPABILITY)?;
    Ok(NetworkGenerations::from_bitmap(le32(frame, 12)?))
}

/// Build a `GET_ALLOWED_NETWORK_TYPE_BITMAP` (0x0750) request: a bare query.
pub fn build_get_allowed_network_type_bitmap(token: u16) -> Vec<u8> {
    crate::build_query(msg_id::GET_ALLOWED_NETWORK_TYPE_BITMAP, token)
}

/// Parse a `GET_ALLOWED_NETWORK_TYPE_BITMAP` (0x0750) response: the 16-byte
/// envelope plus `u32le bitmap @12`, the same field the setter carries.
pub fn parse_allowed_network_type_bitmap(frame: &[u8]) -> Result<NetworkGenerations, SitError> {
    expect_ok_response(frame, msg_id::GET_ALLOWED_NETWORK_TYPE_BITMAP)?;
    Ok(NetworkGenerations::from_bitmap(le32(frame, 12)?))
}

/// Build a `SET_ALLOWED_NETWORK_TYPE_BITMAP` (0x074f) request: `u32le bitmap
/// @12`, a 16-byte frame. The ack is a bare response.
pub fn build_set_allowed_network_type_bitmap(
    token: u16,
    generations: NetworkGenerations,
) -> Result<Vec<u8>, SitError> {
    if generations.is_empty() {
        return Err(SitError::Malformed("empty network type bitmap"));
    }
    let mut body = [0u8; 8];
    body[4..8].copy_from_slice(&generations.to_bitmap().to_le_bytes());
    Ok(frame_header(
        msg_id::SET_ALLOWED_NETWORK_TYPE_BITMAP,
        token,
        &body,
    ))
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

    /// The three captured bitmaps, each identified by its test marker.
    #[test]
    fn allowed_network_type_bitmap_matches_capture() {
        let two_g = NetworkGenerations {
            gsm: true,
            ..Default::default()
        };
        let two_and_three_g = NetworkGenerations {
            gsm: true,
            umts: true,
            ..Default::default()
        };
        assert_eq!(two_g.to_bitmap(), 0x0000_0206);
        assert_eq!(two_and_three_g.to_bitmap(), 0x0000_037e);
        assert_eq!(NetworkGenerations::ALL.to_bitmap(), 0x0004_03fe);

        // "forced 2g" request, token 0x02e9.
        assert_eq!(
            build_set_allowed_network_type_bitmap(0x02e9, two_g).unwrap(),
            vec![
                0x00, 0x00, 0x4f, 0x07, 0x10, 0x00, 0xe9, 0x02, 0x00, 0x00, 0x00, 0x00, 0x06, 0x02,
                0x00, 0x00,
            ]
        );
        // "forced 3g" request, token 0x0370.
        assert_eq!(
            build_set_allowed_network_type_bitmap(0x0370, two_and_three_g).unwrap(),
            vec![
                0x00, 0x00, 0x4f, 0x07, 0x10, 0x00, 0x70, 0x03, 0x00, 0x00, 0x00, 0x00, 0x7e, 0x03,
                0x00, 0x00,
            ]
        );
        // rild's boot default, token 0x01de.
        assert_eq!(
            build_set_allowed_network_type_bitmap(0x01de, NetworkGenerations::ALL).unwrap(),
            vec![
                0x00, 0x00, 0x4f, 0x07, 0x10, 0x00, 0xde, 0x01, 0x00, 0x00, 0x00, 0x00, 0xfe, 0x03,
                0x04, 0x00,
            ]
        );
        assert!(build_set_allowed_network_type_bitmap(0, NetworkGenerations::default()).is_err());
    }

    /// Captured read-back, token 0x03ec: the default mask.
    #[test]
    fn allowed_network_type_bitmap_round_trips() {
        let f = [
            0x01, 0x00, 0x50, 0x07, 0x10, 0x00, 0xec, 0x03, 0x00, 0x00, 0x00, 0x00, 0xfe, 0x03,
            0x04, 0x00,
        ];
        assert_eq!(
            parse_allowed_network_type_bitmap(&f).unwrap(),
            NetworkGenerations::ALL
        );
        assert_eq!(
            build_get_allowed_network_type_bitmap(0x03ec),
            vec![0x00, 0x00, 0x50, 0x07, 0x0c, 0x00, 0xec, 0x03, 0x00, 0x00, 0x00, 0x00]
        );

        // Each family round-trips, and a partial family still reads as that one.
        for g in [
            NetworkGenerations::ALL,
            NetworkGenerations {
                gsm: true,
                umts: false,
                lte: true,
                nr: false,
            },
            NetworkGenerations {
                gsm: false,
                umts: false,
                lte: false,
                nr: true,
            },
        ] {
            assert_eq!(NetworkGenerations::from_bitmap(g.to_bitmap()), g);
        }
        assert!(NetworkGenerations::from_bitmap(0x0000_0002).gsm);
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

    /// The captured manual selection, with the live PLMN swapped for the 001/01
    /// test network -- only the five digit bytes differ, so the frame length, the
    /// RAT word and the `'#'` terminator are still pinned against the capture.
    #[test]
    fn network_selection_manual_matches_capture() {
        assert_eq!(
            build_set_network_selection_manual(0x0441, "00101", 14).unwrap(),
            vec![
                0x00, 0x00, 0x05, 0x07, 0x16, 0x00, 0x41, 0x04, 0x00, 0x00, 0x00, 0x00, 0x0e, 0x00,
                0x00, 0x00, 0x30, 0x30, 0x31, 0x30, 0x31, 0x23,
            ]
        );
        assert!(build_set_network_selection_manual(0, "", 14).is_err());
        assert!(build_set_network_selection_manual(0, "2620x", 14).is_err());
    }

    /// The three captured acks: the home network accepted, one PLMN unavailable,
    /// and one that answered with a registration reject.
    #[test]
    fn network_selection_manual_refusal_is_a_status() {
        let ok = [
            0x01, 0x00, 0x05, 0x07, 0x0c, 0x00, 0x41, 0x04, 0x00, 0x00, 0x00, 0x00,
        ];
        let unavailable = [
            0x01, 0x00, 0x05, 0x07, 0x0c, 0x00, 0x5c, 0x04, 0x00, 0x00, 0x02, 0x00,
        ];
        let denied = [
            0x01, 0x00, 0x05, 0x07, 0x0c, 0x00, 0x90, 0x04, 0x00, 0x00, 0x07, 0x00,
        ];
        // Captured acks: the byte at @10 is the CP's status, so a refusal is an
        // error rather than a value to inspect.
        assert!(parse_network_selection_manual_ack(&ok).is_ok());
        assert!(matches!(
            parse_network_selection_manual_ack(&unavailable),
            Err(SitError::CpStatus(2))
        ));
        assert!(matches!(
            parse_network_selection_manual_ack(&denied),
            Err(SitError::CpStatus(7))
        ));
    }

    /// The captured single-record `NET_SCAN_RESULT` shape, on the 001/01 test
    /// network: one serving LTE cell.
    #[test]
    fn net_scan_result_single_record() {
        let mut f = vec![0u8; 329];
        f[..8].copy_from_slice(&[0x02, 0x00, 0x36, 0x07, 0x49, 0x01, 0x00, 0x00]);
        f[8] = 0x01; // flag, 1 in every captured frame
        f[9] = 0x01; // record count
        f[13] = 0x02; // rat
        f[14] = 0x01; // serving
        f[16..22].copy_from_slice(b"00101#"); // synthetic test PLMN
        let nets = parse_net_scan_result(&f).unwrap();
        assert_eq!(
            nets,
            vec![ScannedNetwork {
                plmn: "00101".to_string(),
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
        for (i, (plmn, serving)) in [("00101", true), ("00102", false), ("00103", false)]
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
        assert_eq!(nets[0].plmn, "00101");
        assert!(nets[0].serving);
        assert_eq!(nets[2].plmn, "00103");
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
