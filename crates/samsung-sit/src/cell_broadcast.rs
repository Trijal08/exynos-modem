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

/// The config this device's own Android writes at boot, in its order.
///
/// Worth sending as-is rather than deriving: it is what the carrier's own
/// stack asks for, test and exercise identifiers deliberately off, and
/// reproducing it keeps us from being the only thing on the link that asks
/// for something different.
pub const ANDROID_BOOT_RANGES: [BroadcastRange; 8] = [
    // ETWS earthquake, tsunami, and both.
    BroadcastRange::new(4352, 4354, true),
    // ETWS test.
    BroadcastRange::new(4355, 4355, false),
    // ETWS other.
    BroadcastRange::new(4356, 4356, true),
    // CMAS presidential and extreme.
    BroadcastRange::new(4370, 4379, true),
    // CMAS severe -- the first three only, which are the test variants.
    BroadcastRange::new(4380, 4382, false),
    BroadcastRange::new(4383, 4392, true),
    BroadcastRange::new(4393, 4395, false),
    BroadcastRange::new(4396, 4399, true),
];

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

/// The ranges stock would send to accept exactly `accepts`: those ranges
/// selected, plus every [`ANDROID_BOOT_RANGES`] entry they do not overlap,
/// left unselected.
///
/// Stock never writes a config of accepts alone. All nineteen captured
/// Android frames spell out the refusals too -- 4355, 4380-4382 and
/// 4393-4395 carry `selected = 0` in every one -- so a caller asking for a
/// subset should still describe the rest of the ETWS/CMAS space rather than
/// leave it unmentioned. Functionally the two are the same, because a range
/// the CP was not told about is not accepted either; this is for parity with
/// what the carrier's own stack puts on the wire.
pub fn ranges_like_stock(accepts: &[BroadcastRange]) -> Vec<BroadcastRange> {
    let overlaps = |a: &BroadcastRange, b: &BroadcastRange| {
        a.from_service_id <= b.to_service_id && b.from_service_id <= a.to_service_id
    };
    let mut out: Vec<BroadcastRange> = accepts
        .iter()
        .map(|r| BroadcastRange {
            selected: true,
            ..*r
        })
        .collect();
    for d in ANDROID_BOOT_RANGES {
        if !accepts.iter().any(|a| overlaps(a, &d)) {
            out.push(BroadcastRange {
                selected: false,
                ..d
            });
        }
    }
    out.sort_by_key(|r| r.from_service_id);
    out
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

    /// The two frames this device's own Android sends 5.77 s into every boot,
    /// byte for byte.
    #[test]
    fn the_boot_config_matches_the_capture() {
        let f = build_set_broadcast_sms_config(0x0001, &ANDROID_BOOT_RANGES).unwrap();
        assert_eq!(f.len(), 13 + 7 * 8);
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

    #[test]
    fn a_config_round_trips_through_its_response() {
        // The response carries the same records the setter writes, after a
        // status word in place of the reserved one, so the setter's body is
        // reused here under the response's own id.
        let req = build_set_broadcast_sms_config(1, &ANDROID_BOOT_RANGES).unwrap();
        let mut resp = Vec::new();
        resp.extend_from_slice(&[msg_type::RESPONSE, 0]);
        resp.extend_from_slice(&msg_id::GET_BROADCAST_SMS_CONFIG.to_le_bytes());
        resp.extend_from_slice(&(req.len() as u16).to_le_bytes());
        resp.extend_from_slice(&0u16.to_le_bytes());
        resp.extend_from_slice(&req[8..]);
        let got = parse_broadcast_sms_config(&resp).unwrap();
        assert_eq!(got.as_slice(), &ANDROID_BOOT_RANGES);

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
        let got = ranges_like_stock(&[BroadcastRange::new(4370, 4379, true)]);
        // That one accepted, and every stock range it does not cover refused.
        assert_eq!(
            got.iter().filter(|r| r.selected).count(),
            1,
            "only the asked-for range is accepted"
        );
        assert!(got.iter().any(|r| r.from_service_id == 4352 && !r.selected));
        assert!(got.iter().any(|r| r.from_service_id == 4355 && !r.selected));
        assert!(got.iter().any(|r| r.from_service_id == 4396 && !r.selected));
        // 4370-4379 is covered by the request, so it is not also refused.
        assert_eq!(
            got.iter().filter(|r| r.from_service_id == 4370).count(),
            1
        );
        assert!(got.windows(2).all(|w| w[0].from_service_id <= w[1].from_service_id));

        // Asking for exactly stock's accepted set reproduces stock's own eight
        // entries, which is the frame every captured boot ends on.
        let stock_accepts: Vec<BroadcastRange> = ANDROID_BOOT_RANGES
            .iter()
            .copied()
            .filter(|r| r.selected)
            .collect();
        assert_eq!(
            ranges_like_stock(&stock_accepts).as_slice(),
            &ANDROID_BOOT_RANGES
        );
    }

    #[test]
    fn limits_are_enforced() {
        assert!(build_set_broadcast_sms_config(1, &[]).is_err());
        let many = vec![BroadcastRange::new(4352, 4352, true); MAX_RANGES + 1];
        assert!(build_set_broadcast_sms_config(1, &many).is_err());
    }
}
