//! Per-RAT band bitmaps: the `GET_MANUAL_BAND_MODE` (0x0730) response and the
//! `SET_MANUAL_BAND_MODE` (0x0731) request.
//!
//! This is the only message in the SIT inventory that carries a real band list.
//! `0x0709`/`0x0708` are Android's coarse regional band *mode* (a preset, not
//! bands) and `0x0746`/`0x0741` report the serving band rather than a set. See
//! `docs/subsystems/modem/reference/sit-protocol.md`.
//!
//! The response is `u8 manual_mode @12` then **two 43-byte blocks**: what the
//! part supports, and what it is currently restricted to. With no restriction
//! in force the flag reads 0 and the second block mirrors the first.
//!
//! Bit `N-1` of a bitmap means band `N`, little-endian. That numbering is
//! established twice over. Directly: locking the modem to LTE B20 externally
//! turned the selection block into a single set bit, bit 19. And by corroboration:
//! the supported block reproduces this device's published band support exactly --
//! WCDMA as its seven UMTS bands with no extras and none missing, LTE as all 28
//! published bands with the gaps right in detail (no 6, 9-11, 15-16, 27, 31),
//! plus B21 and B75 that the baseband has and the RF front end need not wire up.
//!
//! **The request is not shaped like the response** [2026-08-02, HW]. `0x0731`
//! takes the flag plus **one** block -- the selection -- so 44 payload bytes,
//! where the response carries 87:
//!
//! ```text
//! 0x0730 response: u8 manual_mode | supported block | selected block   87 B
//! 0x0731 request : u8 manual_mode | selection block                    44 B
//! ```
//!
//! Getting that wrong fails *silently*: an 87-byte write is accepted with
//! status 0 and cause 0, and the CP takes the first block -- the supported one
//! -- as the selection, so the restriction reads back as "all bands" and the
//! radio never moves. That cost two experiments here. It also explains why
//! clearing appeared to work while setting did not: `manual_mode = 0` turns the
//! restriction off whatever block follows it.
//!
//! With the right shape both directions are HW-validated: LTE=[3] moved the
//! serving cell from EARFCN 3350 (B7) to 1600 (B3), and clearing moved it
//! back.

use crate::{expect_ok_response, frame_header, msg_id, SitError};

/// Offset of the payload in the response: past the 4-byte status word.
const PAYLOAD_OFFSET: usize = 12;
/// One per-RAT block.
pub const BLOCK_LEN: usize = 43;
/// Blocks the message carries.
pub const BLOCKS: usize = 2;
/// Leading byte before the first block; unidentified, zero on this device.
const PREAMBLE_LEN: usize = 1;
/// Whole *response* payload: the flag plus both blocks.
pub const PAYLOAD_LEN: usize = PREAMBLE_LEN + BLOCKS * BLOCK_LEN;
/// Whole *request* payload: the flag plus the selection block only. The two are
/// deliberately different; see the module docs.
pub const REQUEST_PAYLOAD_LEN: usize = PREAMBLE_LEN + BLOCK_LEN;

/// Field offsets and widths inside one block.
const LTE: (usize, usize) = (0, 10);
/// Between the LTE and WCDMA fields. All zero on this device even while it is
/// attached with 5G NSA, so whether it is really the NR bitmap is **not**
/// established -- kept as raw bytes rather than decoded into a band list.
const UNIDENTIFIED: (usize, usize) = (10, 22);
const WCDMA: (usize, usize) = (32, 4);
/// Reads `0x42` here -- two bits for a device with four GSM bands, so this
/// field's enumeration is *not* the 3GPP band number the other two use. Kept
/// raw until it is worked out.
const GSM: (usize, usize) = (36, 4);
/// Unidentified. Reads `0x1f` in the supported block and `0x0f` in the selection
/// when unrestricted, dropping to `0x00` when a lock is applied -- so it tracks
/// the selection rather than distinguishing the blocks. Not decoded.
const FLAGS: usize = 40;
/// What `+40` reads in an unrestricted selection block.
const UNRESTRICTED_SELECTION_FLAGS: u8 = 0x0f;

/// One block of the message: the bands it names, per RAT.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BandBlock {
    /// LTE band numbers, decoded.
    pub lte: Vec<u16>,
    /// UMTS band numbers, decoded.
    pub wcdma: Vec<u16>,
    /// Raw; the enumeration is not the 3GPP band number (see module docs).
    pub gsm_raw: [u8; 4],
    /// Raw; presumed NR but never seen non-zero, so not decoded.
    pub unidentified: [u8; 22],
    /// `+40`; unidentified, see the constant. Tracks the selection.
    pub flags: u8,
}

/// A whole `GET_MANUAL_BAND_MODE` response.
///
/// The two blocks are **supported** and **selected**, settled by a controlled
/// experiment rather than inferred: locking the modem to LTE B20 externally
/// left `supported` byte-identical, turned `manual_mode` on, and reduced
/// `selected` to exactly `LTE=[20]`. That same experiment is what confirms the
/// bitmap's bit numbering independently of the published-band-list match.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManualBandMode {
    /// The CP is restricted to [`selected`](Self::selected) rather than free to
    /// use everything in [`supported`](Self::supported). When this is false
    /// `selected` mirrors `supported` and means nothing on its own.
    pub manual_mode: bool,
    /// What the part can do. Does not move when a band lock is applied, so this
    /// is the source for a "supported bands" property.
    pub supported: BandBlock,
    /// What it is currently restricted to, when `manual_mode` is set.
    pub selected: BandBlock,
    /// The payload exactly as it arrived, for echoing back with
    /// [`build_set_manual_band_mode_raw`].
    pub payload: Vec<u8>,
}

impl ManualBandMode {
    /// The bands actually in use: the selection when one is in force, otherwise
    /// everything the part supports.
    pub fn current(&self) -> &BandBlock {
        if self.manual_mode {
            &self.selected
        } else {
            &self.supported
        }
    }

    /// Request payload that lifts any band restriction, for
    /// [`build_set_manual_band_mode_raw`].
    ///
    /// The flag clear, then the supported block as the (now inert) selection.
    /// 44 bytes -- the request shape, not the response's. HW-validated: the CP
    /// accepted it and the radio left the locked band within ten seconds.
    pub fn payload_unrestricted(&self) -> Vec<u8> {
        let mut p = Vec::with_capacity(REQUEST_PAYLOAD_LEN);
        p.push(0);
        p.extend_from_slice(&self.payload[PREAMBLE_LEN..PREAMBLE_LEN + BLOCK_LEN]);
        p[PREAMBLE_LEN + FLAGS] = UNRESTRICTED_SELECTION_FLAGS;
        p
    }

    /// Request payload restricting the modem to exactly `lte` and `wcdma`.
    ///
    /// Everything not named is cleared, including the GSM bitmap. That is the
    /// contract a "current bands" setter has to honour -- asking for one band
    /// means *use that band*, not "add a restriction on one RAT and leave the
    /// others alone" -- and a caller reading the selection back has to get what
    /// it asked for. An earlier version kept WCDMA at its supported value and
    /// ModemManager rightly rejected the result as not matching the request.
    ///
    /// HW-validated for the LTE half: `lte=[3]` moved the serving cell from
    /// EARFCN 3350 (B7) to 1600 (B3), `lte=[20]` to 6200 (B20).
    ///
    /// Bands the part does not support are refused -- asking for one is a
    /// caller bug, and a modem restricted to a band it has no radio for would
    /// simply lose service.
    pub fn payload_with_selection(
        &self,
        lte: &[u16],
        wcdma: &[u16],
    ) -> Result<Vec<u8>, SitError> {
        if lte.is_empty() && wcdma.is_empty() {
            return Err(SitError::ArgOutOfRange("band selection is empty"));
        }
        for (want, have, what) in [
            (lte, &self.supported.lte, "LTE band"),
            (wcdma, &self.supported.wcdma, "UTRAN band"),
        ] {
            if let Some(b) = want.iter().find(|b| !have.contains(b)) {
                return Err(SitError::Unsupported {
                    what,
                    value: *b as usize,
                });
            }
        }

        let mut p = vec![0u8; REQUEST_PAYLOAD_LEN];
        p[0] = 1;
        let sel = PREAMBLE_LEN;
        for (bands, field) in [(lte, LTE), (wcdma, WCDMA)] {
            for b in bands {
                let bit = (*b - 1) as usize;
                if bit / 8 >= field.1 {
                    return Err(SitError::Unsupported {
                        what: "band beyond the bitmap",
                        value: *b as usize,
                    });
                }
                p[sel + field.0 + bit / 8] |= 1 << (bit % 8);
            }
        }
        p[sel + FLAGS] = UNRESTRICTED_SELECTION_FLAGS;
        Ok(p)
    }
}

/// Decode a little-endian bitmap where bit `N-1` means band `N`.
fn bands_from_bitmap(bits: &[u8]) -> Vec<u16> {
    let mut out = Vec::new();
    for (i, byte) in bits.iter().enumerate() {
        for bit in 0..8 {
            if byte >> bit & 1 != 0 {
                out.push((i * 8 + bit + 1) as u16);
            }
        }
    }
    out
}

fn parse_block(b: &[u8]) -> BandBlock {
    let mut gsm_raw = [0u8; 4];
    gsm_raw.copy_from_slice(&b[GSM.0..GSM.0 + GSM.1]);
    let mut unidentified = [0u8; 22];
    unidentified.copy_from_slice(&b[UNIDENTIFIED.0..UNIDENTIFIED.0 + UNIDENTIFIED.1]);
    BandBlock {
        lte: bands_from_bitmap(&b[LTE.0..LTE.0 + LTE.1]),
        wcdma: bands_from_bitmap(&b[WCDMA.0..WCDMA.0 + WCDMA.1]),
        gsm_raw,
        unidentified,
        flags: b[FLAGS],
    }
}

/// Parse a `GET_MANUAL_BAND_MODE` (0x0730) response.
pub fn parse_manual_band_mode(frame: &[u8]) -> Result<ManualBandMode, SitError> {
    expect_ok_response(frame, msg_id::GET_MANUAL_BAND_MODE)?;
    let payload = frame
        .get(PAYLOAD_OFFSET..PAYLOAD_OFFSET + PAYLOAD_LEN)
        .ok_or(SitError::Truncated)?;

    manual_band_mode_from_payload(payload)
}

/// Rebuild a [`ManualBandMode`] from a response payload alone.
///
/// For a caller that kept the 87 bytes rather than the parsed form -- the C ABI
/// does, because the request has to be built from a read. The flag is the
/// payload's own first byte, so nothing else is needed.
pub fn manual_band_mode_from_payload(payload: &[u8]) -> Result<ManualBandMode, SitError> {
    if payload.len() != PAYLOAD_LEN {
        return Err(SitError::Truncated);
    }
    let block = |i: usize| {
        let start = PREAMBLE_LEN + i * BLOCK_LEN;
        parse_block(&payload[start..start + BLOCK_LEN])
    };
    Ok(ManualBandMode {
        manual_mode: payload[0] != 0,
        supported: block(0),
        selected: block(1),
        payload: payload.to_vec(),
    })
}

/// Build a `SET_MANUAL_BAND_MODE` (0x0731) request carrying `payload` verbatim.
///
/// The downstream builder (`ProtocolMiscBuilder::SetManualBandMode`) memcpys its
/// caller's buffer to `@12` and sends `len + 0xc` bytes, so the request is the
/// response's shape without the status word. Nothing attests that the *content*
/// is the same structure *a priori*, which is why this takes raw bytes -- but
/// hardware since says it is: see the module docs. Build the payload with
/// [`ManualBandMode::payload_unrestricted`] or
/// [`ManualBandMode::payload_with_lte`] rather than by hand.
pub fn build_set_manual_band_mode_raw(token: u16, payload: &[u8]) -> Result<Vec<u8>, SitError> {
    // The vendor builder clamps at 0x7f4; refuse rather than send a truncation.
    if payload.is_empty() || payload.len() > 0x7f4 {
        return Err(SitError::ArgOutOfRange("manual band mode payload"));
    }
    let mut body = vec![0u8; 4 + payload.len()];
    body[4..].copy_from_slice(payload);
    Ok(frame_header(msg_id::SET_MANUAL_BAND_MODE, token, &body))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The live 0x0730 reply, byte for byte (99 bytes).
    fn captured() -> Vec<u8> {
        let mut f = vec![1, 0, 0x30, 0x07, 99, 0, 1, 0, 0, 0, 0, 0];
        let block: Vec<u8> = {
            let mut b = vec![0u8; BLOCK_LEN];
            b[..10].copy_from_slice(&[0xdf, 0x38, 0x1f, 0xbb, 0xe0, 0x83, 0, 0, 0x42, 0x04]);
            b[32..36].copy_from_slice(&[0xbb, 0x00, 0x04, 0x00]);
            b[36..40].copy_from_slice(&[0x42, 0, 0, 0]);
            b
        };
        f.push(0); // preamble
        let mut b0 = block.clone();
        b0[FLAGS] = 0x1f;
        let mut b1 = block;
        b1[FLAGS] = 0x0f;
        f.extend_from_slice(&b0);
        f.extend_from_slice(&b1);
        f
    }

    #[test]
    fn the_captured_reply_is_the_right_shape() {
        let f = captured();
        assert_eq!(f.len(), 99);
        assert_eq!(PAYLOAD_LEN, 87);
    }

    /// The live reply with the modem externally locked to LTE B20.
    fn captured_locked() -> Vec<u8> {
        let mut f = captured();
        f[12] = 1; // manual mode on
        let sel = 12 + PREAMBLE_LEN + BLOCK_LEN;
        f[sel..sel + BLOCK_LEN].fill(0);
        f[sel + 2] = 0x08; // bit 19 -> band 20
        f
    }

    /// The controlled experiment: an externally applied B20 lock moves the
    /// second block only, and to exactly band 20. This is what names the blocks
    /// and what confirms the bit numbering without appealing to a spec sheet.
    #[test]
    fn a_band_lock_moves_only_the_selection() {
        let free = parse_manual_band_mode(&captured()).unwrap();
        let locked = parse_manual_band_mode(&captured_locked()).unwrap();

        assert!(!free.manual_mode);
        assert!(locked.manual_mode);
        // Capability does not move when a lock is applied.
        assert_eq!(free.supported, locked.supported);
        // The selection becomes exactly the locked band.
        assert_eq!(locked.selected.lte, vec![20]);
        assert!(locked.selected.wcdma.is_empty());
        // Unrestricted, "current" is everything supported; locked, it is B20.
        assert_eq!(free.current(), &free.supported);
        assert_eq!(locked.current().lte, vec![20]);
    }

    /// The decode has to reproduce this device's real band support; that match
    /// is the corroborating evidence for the bit numbering.
    #[test]
    fn lte_and_wcdma_match_the_device() {
        let m = parse_manual_band_mode(&captured()).unwrap();
        assert_eq!(
            m.supported.lte,
            vec![
                1, 2, 3, 4, 5, 7, 8, 12, 13, 14, 17, 18, 19, 20, 21, 25, 26, 28, 29, 30, 32, 38,
                39, 40, 41, 42, 48, 66, 71, 75
            ]
        );
        assert_eq!(m.supported.wcdma, vec![1, 2, 4, 5, 6, 8, 19]);
        // Every published LTE band of the part is present.
        for want in [1, 3, 7, 8, 20, 28, 38, 40, 41, 66, 71] {
            assert!(m.supported.lte.contains(&want), "missing LTE B{want}");
        }
        // And the gaps are right: these are not on this device.
        for absent in [6, 9, 10, 11, 15, 16, 27, 31] {
            assert!(!m.supported.lte.contains(&absent), "unexpected LTE B{absent}");
        }
    }

    #[test]
    fn unrestricted_the_selection_mirrors_what_is_supported() {
        let m = parse_manual_band_mode(&captured()).unwrap();
        assert!(!m.manual_mode);
        assert_eq!(m.supported.lte, m.selected.lte);
        assert_eq!(m.supported.wcdma, m.selected.wcdma);
        assert_eq!(m.supported.flags, 0x1f);
        assert_eq!(m.selected.flags, 0x0f);
        // The unidentified middle is zero here, which is why it is not decoded.
        assert_eq!(m.supported.unidentified, [0u8; 22]);
    }

    /// The echo request has to be the response's payload at @12, and the same
    /// total length -- that symmetry is the only claim being tested on hardware.
    #[test]
    fn the_echo_request_mirrors_the_response() {
        let m = parse_manual_band_mode(&captured()).unwrap();
        let req = build_set_manual_band_mode_raw(0x42, &m.payload).unwrap();
        assert_eq!(req.len(), PAYLOAD_LEN + 12);
        assert_eq!(req.len(), captured().len());
        assert_eq!(&req[..4], &[0x00, 0x00, 0x31, 0x07]);
        assert_eq!(u16::from_le_bytes([req[4], req[5]]), 99);
        assert_eq!(&req[12..], &captured()[12..]);
    }

    /// A request is the flag plus *one* block, not the response's two. Sending
    /// the response's shape is accepted and silently wrong -- the CP reads the
    /// supported block as the selection -- so the length is the guard.
    #[test]
    fn requests_carry_one_block_not_two() {
        let m = parse_manual_band_mode(&captured()).unwrap();
        assert_eq!(REQUEST_PAYLOAD_LEN, 44);
        assert_eq!(PAYLOAD_LEN, 87);
        assert_eq!(m.payload_unrestricted().len(), REQUEST_PAYLOAD_LEN);
        assert_eq!(m.payload_with_selection(&[3], &[]).unwrap().len(), REQUEST_PAYLOAD_LEN);
        // The frame the CP actually accepted for B3, 12 + 44.
        let req = build_set_manual_band_mode_raw(1, &m.payload_with_selection(&[3], &[]).unwrap()).unwrap();
        assert_eq!(req.len(), 56);
    }

    /// The exact request for LTE=[3]: the flag, that one bit, and everything
    /// else cleared. Hardware took this shape and moved the serving cell from
    /// EARFCN 3350 (B7) to 1600 (B3).
    #[test]
    fn the_b3_request_clears_what_was_not_asked_for() {
        let m = parse_manual_band_mode(&captured()).unwrap();
        let got = m.payload_with_selection(&[3], &[]).unwrap();

        let mut want = vec![0u8; REQUEST_PAYLOAD_LEN];
        want[0] = 1; // manual mode on
        want[PREAMBLE_LEN + LTE.0] = 0x04; // bit 2 -> band 3
        want[PREAMBLE_LEN + FLAGS] = UNRESTRICTED_SELECTION_FLAGS;
        assert_eq!(got, want);
        // Nothing of the supported block survives into a selection.
        assert_eq!(got.len(), 44);
    }

    #[test]
    fn clearing_sets_the_flag_and_keeps_the_supported_bitmaps() {
        let locked = parse_manual_band_mode(&captured_locked()).unwrap();
        let p = locked.payload_unrestricted();
        assert_eq!(p[0], 0);
        // The bitmaps come across verbatim...
        let sup = &locked.payload[PREAMBLE_LEN..PREAMBLE_LEN + BLOCK_LEN];
        assert_eq!(&p[PREAMBLE_LEN..PREAMBLE_LEN + FLAGS], &sup[..FLAGS]);
        // ...but +40 carries the value an unrestricted selection reads, not the
        // supported block's. Which of the two the CP wants is untested; the
        // flag at @12 is what actually lifts the restriction.
        assert_eq!(p[PREAMBLE_LEN + FLAGS], UNRESTRICTED_SELECTION_FLAGS);
        assert_eq!(sup[FLAGS], 0x1f);
    }

    #[test]
    fn a_selection_the_part_cannot_do_is_refused() {
        let m = parse_manual_band_mode(&captured()).unwrap();
        // B11 is not in this part's supported list.
        assert!(matches!(
            m.payload_with_selection(&[11], &[]),
            Err(SitError::Unsupported { .. })
        ));
        assert!(m.payload_with_selection(&[], &[]).is_err());
        // Two supported bands are fine, and both bits land.
        let p = m.payload_with_selection(&[3, 20], &[]).unwrap();
        assert_eq!(
            bands_from_bitmap(&p[PREAMBLE_LEN..PREAMBLE_LEN + LTE.1]),
            vec![3, 20]
        );
        assert_eq!(p[0], 1);
        // Anything not asked for is cleared: the request is the whole set.
        let w = PREAMBLE_LEN + WCDMA.0;
        assert!(bands_from_bitmap(&p[w..w + WCDMA.1]).is_empty());
        // And a mixed selection sets both bitmaps.
        let both = m.payload_with_selection(&[3], &[1, 8]).unwrap();
        assert_eq!(bands_from_bitmap(&both[w..w + WCDMA.1]), vec![1, 8]);
    }

    #[test]
    fn short_and_mismatched_frames_are_errors() {
        let short = [1, 0, 0x30, 0x07, 20, 0, 1, 0, 0, 0, 0, 0, 0, 0];
        assert!(matches!(
            parse_manual_band_mode(&short),
            Err(SitError::Truncated)
        ));

        let mut wrong_id = captured();
        wrong_id[2] = 0x31;
        assert!(matches!(
            parse_manual_band_mode(&wrong_id),
            Err(SitError::UnexpectedMessage { .. })
        ));

        assert!(build_set_manual_band_mode_raw(1, &[]).is_err());
        assert!(build_set_manual_band_mode_raw(1, &vec![0u8; 0x7f5]).is_err());
    }
}
