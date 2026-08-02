//! Per-RAT band bitmaps: the `GET_MANUAL_BAND_MODE` (0x0730) response and the
//! `SET_MANUAL_BAND_MODE` (0x0731) request.
//!
//! This is the only message in the SIT inventory that carries a real band list.
//! `0x0709`/`0x0708` are Android's coarse regional band *mode* (a preset, not
//! bands) and `0x0746`/`0x0741` report the serving band rather than a set. See
//! `research/sit-protocol.md`.
//!
//! The response is a leading byte then **two identical 43-byte blocks**. Which
//! block is which is not settled -- supported versus currently-enabled, or the
//! two stacks of a DSDS part -- so both are returned as-is rather than named.
//! They differ only at `+40` on this device (`0x1f` / `0x0f`).
//!
//! Bit `N-1` of a bitmap means band `N`, little-endian. That numbering is not
//! assumed: it reproduces this device's published band support exactly for the
//! two fields that are populated -- WCDMA comes out as its seven UMTS bands with
//! no extras and none missing, and LTE as all 28 published bands with the gaps
//! right in detail (no 6, 9-11, 15-16, 27, 31), plus B21 and B75 that the
//! baseband has and the RF front end need not wire up.
//!
//! **Nothing here is a setter yet.** `0x0731`'s builder memcpys a caller-supplied
//! buffer straight in, so the request format is inferred from the response's
//! rather than attested; [`build_set_manual_band_mode_raw`] exists to echo a
//! response's own payload back unchanged, which tests that inference without
//! risking a wrong write.

use crate::{expect_ok_response, frame_header, msg_id, SitError};

/// Offset of the payload in the response: past the 4-byte status word.
const PAYLOAD_OFFSET: usize = 12;
/// One per-RAT block.
pub const BLOCK_LEN: usize = 43;
/// Blocks the message carries.
pub const BLOCKS: usize = 2;
/// Leading byte before the first block; unidentified, zero on this device.
const PREAMBLE_LEN: usize = 1;
/// Whole payload: preamble plus both blocks.
pub const PAYLOAD_LEN: usize = PREAMBLE_LEN + BLOCKS * BLOCK_LEN;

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
/// The only byte that differs between the two blocks.
const FLAGS: usize = 40;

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
    /// `+40`, the byte that distinguishes the two blocks.
    pub flags: u8,
}

/// A whole `GET_MANUAL_BAND_MODE` response.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ManualBandMode {
    pub blocks: [BandBlock; BLOCKS],
    /// The payload exactly as it arrived, for echoing back with
    /// [`build_set_manual_band_mode_raw`].
    pub payload: Vec<u8>,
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

    let block = |i: usize| {
        let start = PREAMBLE_LEN + i * BLOCK_LEN;
        parse_block(&payload[start..start + BLOCK_LEN])
    };
    Ok(ManualBandMode {
        blocks: [block(0), block(1)],
        payload: payload.to_vec(),
    })
}

/// Build a `SET_MANUAL_BAND_MODE` (0x0731) request carrying `payload` verbatim.
///
/// The downstream builder (`ProtocolMiscBuilder::SetManualBandMode`) memcpys its
/// caller's buffer to `@12` and sends `len + 0xc` bytes, so the request is the
/// response's shape without the status word. Nothing attests that the *content*
/// is the same structure, which is why this takes raw bytes: echoing a
/// response's own payload back is a no-op that tests the format with nothing to
/// get wrong. Build a modified one only once that round-trip is known to work.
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

    /// The decode has to reproduce this device's real band support; that match
    /// is the whole evidence for the bit numbering.
    #[test]
    fn lte_and_wcdma_match_the_device() {
        let m = parse_manual_band_mode(&captured()).unwrap();
        assert_eq!(
            m.blocks[0].lte,
            vec![
                1, 2, 3, 4, 5, 7, 8, 12, 13, 14, 17, 18, 19, 20, 21, 25, 26, 28, 29, 30, 32, 38,
                39, 40, 41, 42, 48, 66, 71, 75
            ]
        );
        assert_eq!(m.blocks[0].wcdma, vec![1, 2, 4, 5, 6, 8, 19]);
        // Every published LTE band of the part is present.
        for want in [1, 3, 7, 8, 20, 28, 38, 40, 41, 66, 71] {
            assert!(m.blocks[0].lte.contains(&want), "missing LTE B{want}");
        }
        // And the gaps are right: these are not on this device.
        for absent in [6, 9, 10, 11, 15, 16, 27, 31] {
            assert!(!m.blocks[0].lte.contains(&absent), "unexpected LTE B{absent}");
        }
    }

    #[test]
    fn the_two_blocks_differ_only_in_their_flag_byte() {
        let m = parse_manual_band_mode(&captured()).unwrap();
        assert_eq!(m.blocks[0].lte, m.blocks[1].lte);
        assert_eq!(m.blocks[0].wcdma, m.blocks[1].wcdma);
        assert_eq!(m.blocks[0].flags, 0x1f);
        assert_eq!(m.blocks[1].flags, 0x0f);
        // The unidentified middle is zero here, which is why it is not decoded.
        assert_eq!(m.blocks[0].unidentified, [0u8; 22]);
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
