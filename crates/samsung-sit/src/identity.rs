//! Equipment identity: the `GET_IMEI` (0x0401) response.
//!
//! The CP keeps the IMEI itself, so this is a local read rather than anything
//! that reaches the network. The request is the plain 12-byte query
//! ([`crate::build_query`]); the vendor builder `ProtocolMiscBuilder::GetIMEI`
//! writes nothing past the header either.
//!
//! The value is a length-prefixed ASCII string: `u8 len @12` and the digits at
//! `@13`. Its two neighbours in the group share that shape --
//! `0x0402 GET_IMEISV` answers 17 characters (IMEI plus the two software-version
//! digits) and `0x0403 GET_DEV_ID` concatenates four such fields, IMEI, IMEISV,
//! ESN and MEID, the last two empty on a device with no CDMA past. Neither is
//! parsed here because nothing needs them; the layouts are in
//! `research/sit-protocol.md`.

use crate::{expect_ok_response, msg_id, SitError};

/// Offset of the length byte: immediately after the response's status word.
const LEN_OFFSET: usize = 12;
/// Longest IMEI, so the longest string this field can carry.
pub const MAX_IMEI_LEN: usize = 15;

/// Parse a `GET_IMEI` (0x0401) response.
///
/// `Ok(None)` means the CP answered with an empty field. That happens on a
/// board whose IMEI has not been provisioned, which is a state to report as
/// "unknown" rather than to fail on; a short frame or one whose length byte
/// runs past the end is still an error.
///
/// Only digits are accepted. The field is the CP's, not the network's, but an
/// identifier that reaches ModemManager gets published on D-Bus and folded into
/// the device identifier, so it is worth refusing a garbage one outright
/// instead of passing it on.
pub fn parse_imei(frame: &[u8]) -> Result<Option<String>, SitError> {
    expect_ok_response(frame, msg_id::GET_IMEI)?;
    if frame.len() <= LEN_OFFSET {
        return Err(SitError::Truncated);
    }

    let len = frame[LEN_OFFSET] as usize;
    if len == 0 {
        return Ok(None);
    }
    if len > MAX_IMEI_LEN {
        return Err(SitError::Malformed("IMEI longer than 15 characters"));
    }
    let digits = frame
        .get(LEN_OFFSET + 1..LEN_OFFSET + 1 + len)
        .ok_or(SitError::Truncated)?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(SitError::Malformed("IMEI is not decimal"));
    }

    Ok(Some(digits.iter().map(|&b| b as char).collect()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The captured response, with the live IMEI replaced by a test value that
    /// keeps its shape: 15 digits in a 20-byte payload.
    fn captured() -> [u8; 28] {
        let mut f = [0u8; 28];
        f[..8].copy_from_slice(&[1, 0, 0x01, 0x04, 28, 0, 1, 0]);
        f[12] = 15;
        f[13..28].copy_from_slice(b"490154203237518");
        f
    }

    #[test]
    fn imei_from_captured_response() {
        assert_eq!(parse_imei(&captured()).unwrap().unwrap(), "490154203237518");
    }

    #[test]
    fn an_unprovisioned_imei_is_not_an_error() {
        let mut f = captured();
        f[12] = 0;
        assert!(parse_imei(&f).unwrap().is_none());
    }

    #[test]
    fn short_mismatched_and_bogus_frames_are_errors() {
        let short = [1, 0, 0x01, 0x04, 12, 0, 1, 0, 0, 0, 0, 0];
        assert!(matches!(parse_imei(&short), Err(SitError::Truncated)));

        // A length byte that runs past the end of the frame.
        let mut overrun = captured();
        overrun[12] = 15;
        assert!(matches!(
            parse_imei(&overrun[..20]),
            Err(SitError::Truncated)
        ));

        let mut too_long = captured();
        too_long[12] = 16;
        assert!(matches!(parse_imei(&too_long), Err(SitError::Malformed(_))));

        let mut not_digits = captured();
        not_digits[13] = b'x';
        assert!(matches!(parse_imei(&not_digits), Err(SitError::Malformed(_))));

        let mut wrong_id = captured();
        wrong_id[2] = 0x02;
        assert!(matches!(
            parse_imei(&wrong_id),
            Err(SitError::UnexpectedMessage { .. })
        ));

        let mut failed = captured();
        failed[10] = 2; // the CP's status byte: GENERIC_FAILURE
        assert!(matches!(parse_imei(&failed), Err(SitError::CpStatus(2))));
    }
}
