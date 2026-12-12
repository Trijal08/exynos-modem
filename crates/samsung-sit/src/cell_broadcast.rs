// SPDX-License-Identifier: GPL-2.0-or-later
//
//! Cell broadcast -- the emergency alert channels (ETWS and CMAS) and the
//! pages the network pushes onto them.
//!
//! Four messages, all in the SMS group: `GET_BROADCAST_SMS_CONFIG` (0x0105)
//! and `SET_BROADCAST_SMS_CONFIG` (0x0106) read and write which message
//! identifiers the CP will accept, `SMS_BROADCAST_ACTIVATION` (0x0107) turns
//! reception on, and `NEW_BROADCAST_SMS` (0x0110) delivers a page.
//!
//! Ids and layouts from `ProtocolSmsBuilder::Build{Get,Set}BroadcastSmsConfig`,
//! `BuildSmsBroadcastActivation`, `ProtocolGetBcstSmsConfRespAdapter` and
//! `ProtocolNewBcstSmsAdapter` in `vendor.radio.protocol.sit.stream.so`, each
//! checked against this device's own Android: stock sends the config and the
//! activation 5.77 s into every boot, once per stack, and the captured frames
//! match byte for byte.
//!
//! The page itself is a TS 23.041 CBS message, passed through untouched --
//! ModemManager decodes those already and none of it is Samsung-specific.

use std::collections::BTreeMap;

use crate::cbs_channels::{self, CbsRow};
use crate::{expect_message, expect_ok_response, msg_id, msg_type, SitError};

/// Longest config the CP accepts. Both the setter and the response parser
/// clamp to this, so a longer list is rejected rather than silently cut.
pub const MAX_RANGES: usize = 50;

/// Bytes each range occupies on the wire. The downstream RIL's
/// `RIL_GSM_BroadcastSmsConfigInfo` is 20 bytes of `int`s; the builder packs
/// it down to this.
const RANGE_LEN: usize = 7;

/// One inclusive range of CBS message identifiers, and whether the CP should
/// accept it.
///
/// A message identifier names what the page is for: 4352-4356 are ETWS
/// (earthquake and tsunami), 4370 onwards are CMAS (presidential, extreme,
/// severe, AMBER and their test and language variants).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BroadcastRange {
    pub from_service_id: u16,
    pub to_service_id: u16,
    /// Data-coding-scheme range, 0x00-0xff in every captured entry: the CP is
    /// not asked to filter on the encoding.
    pub from_code_scheme: u8,
    pub to_code_scheme: u8,
    /// Whether to accept this range. Stock leaves the test and exercise
    /// identifiers unselected while enabling the live ones.
    pub selected: bool,
}

/// What a cell broadcast identifier is for, which decides whether it is
/// accepted by default.
///
/// The categories and their defaults are AOSP's own, from
/// `CellBroadcastReceiver`'s resource arrays and its `*_enabled_default`
/// booleans. Real alerts are on; tests, exercises and operator-defined
/// channels are off, which is what a user expects and what the captured
/// Android asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CbsCategory {
    EtwsAlert,
    EtwsTest,
    /// Cannot be switched off anywhere, by regulation.
    Presidential,
    Extreme,
    Severe,
    Amber,
    MonthlyTest,
    Exercise,
    OperatorDefined,
    PublicSafety,
    StateLocalTest,
    EmergencyAlert,
    GeoFencingTrigger,
    /// Extra channels a country adds outside the standard categories.
    Additional,
}

impl CbsCategory {
    /// Whether this category is accepted when nobody has chosen otherwise.
    pub const fn accepted_by_default(self) -> bool {
        match self {
            CbsCategory::EtwsTest
            | CbsCategory::MonthlyTest
            | CbsCategory::Exercise
            | CbsCategory::OperatorDefined
            | CbsCategory::StateLocalTest => false,
            _ => true,
        }
    }
}

/// Every identifier a country uses, with what each is for.
///
/// `mcc` of `None` -- or one no overlay covers -- gets the default table. A
/// region's overlay replaces the default for the categories it names and
/// leaves the rest alone, which is Android's own overlay rule.
fn channels_for_mcc(mcc: Option<u16>) -> Vec<CbsRow> {
    let region = mcc.and_then(|mcc| {
        cbs_channels::MCC_CHANNELS
            .binary_search_by_key(&mcc, |(m, _, _)| *m)
            .ok()
            .map(|i| cbs_channels::MCC_CHANNELS[i])
    });

    let mut out: Vec<CbsRow> = Vec::new();
    if let Some((_, rows, overridden)) = region {
        out.extend_from_slice(rows);
        out.extend(
            cbs_channels::DEFAULT_CHANNELS
                .iter()
                .filter(|(cat, _, _)| !overridden.contains(cat)),
        );
    } else {
        out.extend_from_slice(cbs_channels::DEFAULT_CHANNELS);
    }
    out
}

/// Coalesce a per-identifier accept map into the fewest inclusive ranges.
///
/// The CP takes ranges, and the categories are deliberately laid out in
/// adjacent blocks, so the eight entries stock sends are what the forty-odd
/// identifiers collapse to.
fn coalesce(flags: &BTreeMap<u16, bool>) -> Vec<BroadcastRange> {
    let mut out: Vec<BroadcastRange> = Vec::new();
    for (&id, &selected) in flags {
        match out.last_mut() {
            Some(last)
                if last.selected == selected && last.to_service_id + 1 == id =>
            {
                last.to_service_id = id;
            }
            _ => out.push(BroadcastRange::new(id, id, selected)),
        }
    }
    out
}

/// The ranges to accept in `mcc`, with nothing chosen by the user: every
/// identifier the country uses, each selected or refused by its category.
///
/// This is derived rather than hardcoded on purpose. A category's identifier
/// moves between countries -- Brazil puts the monthly test on 4381 and the
/// exercise on 4382, where the default table has the exercise and the
/// operator-defined channel -- so a single fixed list is right in one place
/// and wrong elsewhere, and being wrong here either turns a test channel on
/// or silences a real alert.
pub fn default_ranges_for_mcc(mcc: Option<u16>) -> Vec<BroadcastRange> {
    let mut flags: BTreeMap<u16, bool> = BTreeMap::new();
    for (cat, lo, hi) in channels_for_mcc(mcc) {
        for id in lo..=hi {
            // Accepted wins a disagreement: silencing a real alert is the
            // worse way to be wrong.
            let e = flags.entry(id).or_insert(false);
            *e |= cat.accepted_by_default();
        }
    }
    coalesce(&flags)
}

/// The ranges to send so that `accepts` are accepted and everything else the
/// country uses is explicitly refused.
///
/// Stock never writes a config of accepts alone: all nineteen captured
/// frames spell out the refusals too. Functionally the two are the same --
/// an identifier the CP was not told about is not accepted either -- but the
/// negative entries are the only record of what was deliberately turned off.
pub fn ranges_for(accepts: &[BroadcastRange], mcc: Option<u16>) -> Vec<BroadcastRange> {
    let mut flags: BTreeMap<u16, bool> = BTreeMap::new();
    for (_, lo, hi) in channels_for_mcc(mcc) {
        for id in lo..=hi {
            flags.entry(id).or_insert(false);
        }
    }
    for range in accepts {
        for id in range.from_service_id..=range.to_service_id {
            flags.insert(id, range.selected);
        }
    }
    coalesce(&flags)
}

impl BroadcastRange {
    /// A range over the whole coding-scheme span, which is the only form any
    /// captured frame uses.
    pub const fn new(from_service_id: u16, to_service_id: u16, selected: bool) -> Self {
        Self {
            from_service_id,
            to_service_id,
            from_code_scheme: 0x00,
            to_code_scheme: 0xff,
            selected,
        }
    }

    fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.from_service_id.to_le_bytes());
        out.extend_from_slice(&self.to_service_id.to_le_bytes());
        out.push(self.from_code_scheme);
        out.push(self.to_code_scheme);
        out.push(self.selected as u8);
    }

    fn read(b: &[u8]) -> Self {
        Self {
            from_service_id: u16::from_le_bytes([b[0], b[1]]),
            to_service_id: u16::from_le_bytes([b[2], b[3]]),
            from_code_scheme: b[4],
            to_code_scheme: b[5],
            selected: b[6] != 0,
        }
    }
}

/// `GET_BROADCAST_SMS_CONFIG` (0x0105) -- header only.
pub fn build_get_broadcast_sms_config(token: u16) -> Vec<u8> {
    crate::frame_header(msg_id::GET_BROADCAST_SMS_CONFIG, token, &[0u8; 4])
}

/// `SET_BROADCAST_SMS_CONFIG` (0x0106) -- a count byte then one record per
/// range, so the frame is `13 + 7 * ranges`.
pub fn build_set_broadcast_sms_config(
    token: u16,
    ranges: &[BroadcastRange],
) -> Result<Vec<u8>, SitError> {
    if ranges.is_empty() {
        return Err(SitError::Malformed("broadcast config with no ranges"));
    }
    if ranges.len() > MAX_RANGES {
        return Err(SitError::ArgTooLong("broadcast config range list"));
    }
    let mut body = Vec::with_capacity(5 + ranges.len() * RANGE_LEN);
    body.extend_from_slice(&[0u8; 4]);
    body.push(ranges.len() as u8);
    for range in ranges {
        range.write(&mut body);
    }
    Ok(crate::frame_header(
        msg_id::SET_BROADCAST_SMS_CONFIG,
        token,
        &body,
    ))
}

/// `SMS_BROADCAST_ACTIVATION` (0x0107).
///
/// **Zero turns reception on.** That is the downstream RIL's polarity for
/// `RIL_REQUEST_GSM_SMS_BROADCAST_ACTIVATION` and it is what the captured
/// Android sends -- a payload of four zero bytes, right after writing its
/// config, on a boot where alerts then worked.
pub fn build_sms_broadcast_activation(token: u16, activate: bool) -> Vec<u8> {
    let mut body = vec![0u8; 8];
    body[4..8].copy_from_slice(&(!activate as u32).to_le_bytes());
    crate::frame_header(msg_id::SMS_BROADCAST_ACTIVATION, token, &body)
}

/// The ranges from a `GET_BROADCAST_SMS_CONFIG` response. Same records as the
/// setter writes, after the status word.
pub fn parse_broadcast_sms_config(frame: &[u8]) -> Result<Vec<BroadcastRange>, SitError> {
    expect_ok_response(frame, msg_id::GET_BROADCAST_SMS_CONFIG)?;
    let count = *frame.get(12).ok_or(SitError::Truncated)? as usize;
    if count > MAX_RANGES {
        return Err(SitError::Malformed("broadcast config range count too high"));
    }
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let at = 13 + i * RANGE_LEN;
        let record = frame
            .get(at..at + RANGE_LEN)
            .ok_or(SitError::Truncated)?;
        out.push(BroadcastRange::read(record));
    }
    Ok(out)
}

/// The page from a `NEW_BROADCAST_SMS` (0x0110) indication: a TS 23.041 CBS
/// message, 88 bytes on GSM and UMTS.
///
/// An indication carries no reserved word, so the length is at `@8` and the
/// page follows it -- `ProtocolNewBcstSmsAdapter` reads exactly that, and
/// returns the length as a *signed* short, which is why a zero length is an
/// error here rather than an empty page.
pub fn parse_new_broadcast_sms(frame: &[u8]) -> Result<Vec<u8>, SitError> {
    expect_message(
        frame,
        &[(msg_id::NEW_BROADCAST_SMS, msg_type::INDICATION)],
    )?;
    let len = u16::from_le_bytes([
        *frame.get(8).ok_or(SitError::Truncated)?,
        *frame.get(9).ok_or(SitError::Truncated)?,
    ]) as usize;
    if len == 0 {
        return Err(SitError::Malformed("empty cell broadcast page"));
    }
    Ok(frame
        .get(10..10 + len)
        .ok_or(SitError::Truncated)?
        .to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two frames this device's own Android sends 5.77 s into every
    /// boot, byte for byte -- derived from the country, not transcribed.
    ///
    /// This is the generator's own test. Canada's overlay adds only
    /// 4396-4399; everything else in the frame falls out of the default
    /// categories and their defaults, and the forty-odd identifiers collapse
    /// to the eight ranges stock sends.
    #[test]
    fn the_boot_config_matches_the_capture() {
        let canada = default_ranges_for_mcc(Some(302));
        let f = build_set_broadcast_sms_config(0x0001, &canada).unwrap();
        assert_eq!(f.len(), 13 + 7 * 8, "stock sends eight ranges");
        assert_eq!(u16::from_le_bytes([f[4], f[5]]), 69);
        let want = [
            0x00, 0x00, 0x00, 0x00, 0x08, 0x00, 0x11, 0x02, 0x11, 0x00, 0xff, 0x01, 0x03, 0x11,
            0x03, 0x11, 0x00, 0xff, 0x00, 0x04, 0x11, 0x04, 0x11, 0x00, 0xff, 0x01, 0x12, 0x11,
            0x1b, 0x11, 0x00, 0xff, 0x01, 0x1c, 0x11, 0x1e, 0x11, 0x00, 0xff, 0x00, 0x1f, 0x11,
            0x28, 0x11, 0x00, 0xff, 0x01, 0x29, 0x11, 0x2b, 0x11, 0x00, 0xff, 0x00, 0x2c, 0x11,
            0x2f, 0x11, 0x00, 0xff, 0x01,
        ];
        assert_eq!(&f[8..], &want);

        // Activation: four zero bytes, and zero is on.
        let a = build_sms_broadcast_activation(0x0002, true);
        assert_eq!(a.len(), 16);
        assert_eq!(&a[8..], &[0u8; 8]);
        let off = build_sms_broadcast_activation(0x0003, false);
        assert_eq!(&off[12..], &1u32.to_le_bytes());
    }

    /// The point of generating the table: a country that moves a category's
    /// identifier gets different bytes, and a fixed list would be wrong there.
    #[test]
    fn the_ranges_follow_the_country() {
        let canada = default_ranges_for_mcc(Some(302));
        let default = default_ranges_for_mcc(None);
        // Canada adds 4396-4399; the default table has nothing there.
        assert!(canada
            .iter()
            .any(|r| r.from_service_id == 4396 && r.selected));
        assert!(!default.iter().any(|r| r.from_service_id == 4396));

        // Brazil puts the monthly test and the exercise on 4381 and 4382,
        // where the default table has the exercise and the operator-defined
        // channel. Either way they are refused -- but 4380, the default
        // monthly test, is not one of Brazil's test channels at all.
        let brazil = default_ranges_for_mcc(Some(724));
        let refused = |rs: &[BroadcastRange], id: u16| {
            rs.iter()
                .any(|r| r.from_service_id <= id && id <= r.to_service_id && !r.selected)
        };
        assert!(refused(&brazil, 4381) && refused(&brazil, 4382));
        assert!(refused(&default, 4380));
        assert_ne!(brazil, default, "Brazil is not the default table");

        // An unknown country is served the default rather than nothing.
        assert_eq!(default_ranges_for_mcc(Some(999)), default);
        assert!(!default.is_empty());

        // Presidential alerts are accepted everywhere, in every region we
        // have a table for.
        for (mcc, _, _) in crate::cbs_channels::MCC_CHANNELS {
            let rs = default_ranges_for_mcc(Some(*mcc));
            assert!(
                rs.iter().any(|r| r.selected),
                "mcc {mcc} accepts nothing at all"
            );
            assert!(rs.len() <= MAX_RANGES, "mcc {mcc} needs too many ranges");
        }
    }

    #[test]
    fn a_config_round_trips_through_its_response() {
        // The response carries the same records the setter writes, after a
        // status word in place of the reserved one, so the setter's body is
        // reused here under the response's own id.
        let ranges = default_ranges_for_mcc(Some(302));
        let req = build_set_broadcast_sms_config(1, &ranges).unwrap();
        let mut resp = Vec::new();
        resp.extend_from_slice(&[msg_type::RESPONSE, 0]);
        resp.extend_from_slice(&msg_id::GET_BROADCAST_SMS_CONFIG.to_le_bytes());
        resp.extend_from_slice(&(req.len() as u16).to_le_bytes());
        resp.extend_from_slice(&0u16.to_le_bytes());
        resp.extend_from_slice(&req[8..]);
        let got = parse_broadcast_sms_config(&resp).unwrap();
        assert_eq!(got, ranges);

        // And a count beyond the CP's own clamp is refused, not trusted.
        let mut bad = resp.clone();
        bad[12] = (MAX_RANGES + 1) as u8;
        assert!(parse_broadcast_sms_config(&bad).is_err());
    }

    #[test]
    fn get_config_is_header_only() {
        let f = build_get_broadcast_sms_config(0x1234);
        assert_eq!(f.len(), 12);
        assert_eq!(&f[2..4], &msg_id::GET_BROADCAST_SMS_CONFIG.to_le_bytes());
        assert_eq!(u16::from_le_bytes([f[6], f[7]]), 0x1234);
    }

    #[test]
    fn a_page_is_passed_through() {
        let page: Vec<u8> = (0u8..88).collect();
        let mut frame = vec![msg_type::INDICATION, 0];
        frame.extend_from_slice(&msg_id::NEW_BROADCAST_SMS.to_le_bytes());
        frame.extend_from_slice(&((10 + page.len()) as u16).to_le_bytes());
        frame.extend_from_slice(&0u16.to_le_bytes());
        frame.extend_from_slice(&(page.len() as u16).to_le_bytes());
        frame.extend_from_slice(&page);
        assert_eq!(parse_new_broadcast_sms(&frame).unwrap(), page);
    }

    #[test]
    fn asking_for_a_subset_still_spells_out_the_refusals() {
        // Just the presidential and extreme CMAS identifiers.
        let got = ranges_for(&[BroadcastRange::new(4370, 4379, true)], Some(302));
        // That one accepted, and every stock range it does not cover refused.
        assert_eq!(
            got.iter().filter(|r| r.selected).count(),
            1,
            "only the asked-for range is accepted"
        );
        // Everything else the country uses is named and refused -- the ETWS
        // identifiers, the tests, and Canada's own 4396-4399.
        let state = |id: u16| {
            got.iter()
                .find(|r| r.from_service_id <= id && id <= r.to_service_id)
                .map(|r| r.selected)
        };
        for refused in [4352u16, 4355, 4356, 4380, 4383, 4396, 4399] {
            assert_eq!(state(refused), Some(false), "{refused} should be refused");
        }
        for accepted in [4370u16, 4375, 4379] {
            assert_eq!(state(accepted), Some(true), "{accepted} should be accepted");
        }
        assert!(got.windows(2).all(|w| w[0].from_service_id <= w[1].from_service_id));

        // Asking for exactly what the country accepts by default reproduces
        // the default config, which is the frame every captured boot ends on.
        let canada = default_ranges_for_mcc(Some(302));
        let accepts: Vec<BroadcastRange> =
            canada.iter().copied().filter(|r| r.selected).collect();
        assert_eq!(ranges_for(&accepts, Some(302)), canada);
    }

    #[test]
    fn limits_are_enforced() {
        assert!(build_set_broadcast_sms_config(1, &[]).is_err());
        let many = vec![BroadcastRange::new(4352, 4352, true); MAX_RANGES + 1];
        assert!(build_set_broadcast_sms_config(1, &many).is_err());
    }
}
