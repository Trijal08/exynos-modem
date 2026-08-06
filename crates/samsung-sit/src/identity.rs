//! Equipment identity and version: the `GET_IMEI` (0x0401) and
//! `GET_BASE_BAND_VERSION` (0x0901) responses.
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
//! ESN and MEID, the last two empty on a device with no CDMA past. `GET_DEV_ID`
//! is not parsed here because nothing needs it; its layout is in
//! `docs/subsystems/modem/reference/sit-protocol.md`.

use crate::{expect_ok_response, msg_id, SitError};

/// Selector asking for every version field. Downstream sends nothing else.
pub const VERSION_ALL_FIELDS: u8 = 0xff;

/// Offset of the length byte: immediately after the response's status word.
const LEN_OFFSET: usize = 12;
/// Longest IMEI, so the longest string that field can carry.
pub const MAX_IMEI_LEN: usize = 15;
/// Longest IMEISV: the whole IMEI, check digit included, plus the two
/// software-version digits. TS 23.003 6.2.2 replaces the check digit rather
/// than keeping it, so 16 would be the standard length -- this CP answers 17.
pub const MAX_IMEISV_LEN: usize = MAX_IMEI_LEN + SOFTWARE_VERSION_LEN;
/// Digits of software version an IMEISV ends with.
pub const SOFTWARE_VERSION_LEN: usize = 2;

/// Read the length-prefixed decimal string the identity responses share:
/// `u8 len @12`, digits at `@13`.
///
/// `Ok(None)` means the CP answered with an empty field. That happens on a
/// board whose identity has not been provisioned, which is a state to report as
/// "unknown" rather than to fail on; a short frame or one whose length byte
/// runs past the end is still an error.
///
/// Only digits are accepted. The field is the CP's, not the network's, but an
/// identifier that reaches ModemManager gets published on D-Bus and folded into
/// the device identifier, so it is worth refusing a garbage one outright
/// instead of passing it on.
fn parse_identity(
    frame: &[u8],
    id: u16,
    max: usize,
    what: &'static str,
) -> Result<Option<String>, SitError> {
    expect_ok_response(frame, id)?;
    if frame.len() <= LEN_OFFSET {
        return Err(SitError::Truncated);
    }

    let len = frame[LEN_OFFSET] as usize;
    if len == 0 {
        return Ok(None);
    }
    if len > max {
        return Err(SitError::Malformed(what));
    }
    let digits = frame
        .get(LEN_OFFSET + 1..LEN_OFFSET + 1 + len)
        .ok_or(SitError::Truncated)?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return Err(SitError::Malformed(what));
    }

    Ok(Some(digits.iter().map(|&b| b as char).collect()))
}

/// Parse a `GET_IMEI` (0x0401) response.
pub fn parse_imei(frame: &[u8]) -> Result<Option<String>, SitError> {
    parse_identity(frame, msg_id::GET_IMEI, MAX_IMEI_LEN, "IMEI")
}

/// Parse a `GET_IMEISV` (0x0402) response down to the software version: the two
/// trailing digits, which are the CP firmware's own version number.
///
/// This is what `OEM_CONFIG` (0x4605) carries, so it is the only part of the
/// response anything wants. `Ok(None)` on an unprovisioned CP, as for the IMEI;
/// an IMEISV too short to hold a version is malformed rather than absent,
/// because the length byte then contradicts the field it introduces.
pub fn parse_software_version(frame: &[u8]) -> Result<Option<String>, SitError> {
    let Some(imeisv) = parse_identity(frame, msg_id::GET_IMEISV, MAX_IMEISV_LEN, "IMEISV")? else {
        return Ok(None);
    };
    if imeisv.len() <= SOFTWARE_VERSION_LEN {
        return Err(SitError::Malformed("IMEISV carries no software version"));
    }
    Ok(Some(imeisv[imeisv.len() - SOFTWARE_VERSION_LEN..].to_string()))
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

    /// The live `GET_IMEISV` response, with the IMEI half replaced by the same
    /// test value: 17 digits in a 22-byte payload, the last two the software
    /// version this CP's firmware carries.
    fn captured_imeisv() -> [u8; 30] {
        let mut f = [0u8; 30];
        f[..8].copy_from_slice(&[1, 0, 0x02, 0x04, 30, 0, 1, 0]);
        f[12] = 17;
        f[13..30].copy_from_slice(b"49015420323751833");
        f
    }

    #[test]
    fn software_version_is_the_imeisv_tail() {
        assert_eq!(
            parse_software_version(&captured_imeisv()).unwrap().unwrap(),
            "33"
        );
    }

    #[test]
    fn an_unprovisioned_imeisv_is_not_an_error() {
        let mut f = captured_imeisv();
        f[12] = 0;
        assert!(parse_software_version(&f).unwrap().is_none());
    }

    #[test]
    fn a_bare_version_without_an_imei_is_malformed() {
        // A length byte that leaves nothing but the version itself: the field
        // contradicts what it claims to be, so it is not trusted as a version.
        let mut f = captured_imeisv();
        f[12] = 2;
        assert!(matches!(
            parse_software_version(&f),
            Err(SitError::Malformed(_))
        ));
    }

    #[test]
    fn an_overlong_or_mismatched_imeisv_is_an_error() {
        let mut too_long = captured_imeisv();
        too_long[12] = 18;
        assert!(matches!(
            parse_software_version(&too_long),
            Err(SitError::Malformed(_))
        ));

        // 0x0401 and 0x0402 have the same shape, so the id is the only thing
        // keeping an IMEI from being read as an IMEISV.
        assert!(matches!(
            parse_software_version(&captured()),
            Err(SitError::UnexpectedMessage { .. })
        ));
    }
}

/// The CP's version block, as `GET_BASE_BAND_VERSION` (0x0901) reports it.
///
/// Each field is `None` when the CP's validity mask says it is absent. A field
/// the CP has never been provisioned with reads as present but empty, or (for
/// the model) as the literal `UNKN`, which is what this device does and what
/// downstream sees on it too.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BaseBandVersion {
    /// The CP firmware build, e.g. `g5300t-<date>-<date>-B-<n>`. This is the
    /// same string the AT service answers `+CGMR` with.
    pub sw_ver: Option<String>,
    pub hw_ver: Option<String>,
    pub rf_cal_date: Option<String>,
    pub prod_code: Option<String>,
    /// Provisioned model id, `UNKN` on parts that never got one.
    pub model_id: Option<String>,
    /// The baseband part, e.g. `5300`. The only field that distinguishes one
    /// Shannon modem from another, so it is what a model string is built from.
    pub cp_chipset: Option<String>,
}

/// Fields of the 0x0901 response, from `ProtocolMiscVersionAdapter` in the
/// downstream protocol library. Offsets are frame offsets; each size is the gap
/// to the next accessor.
const VERSION_FIELDS: &[(usize, usize)] = &[
    (0x0d, 0x2d - 0x0d), // sw_ver
    (0x2d, 0x4d - 0x2d), // hw_ver
    (0x4d, 0x6d - 0x4d), // rf_cal_date
    (0x6d, 0x8d - 0x6d), // prod_code
    (0x8d, 0x9e - 0x8d), // model_id
    (0x106, 21),         // cp_chipset: last accessor, size from the wire
];
/// Offset of the validity mask.
const VERSION_MASK: usize = 0x0c;

/// Read one NUL-terminated ASCII field, or `None` when it is empty.
fn version_field(frame: &[u8], off: usize, size: usize) -> Option<String> {
    let raw = frame.get(off..off + size)?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let s = std::str::from_utf8(&raw[..end]).ok()?.trim();
    (!s.is_empty()).then(|| s.to_string())
}

/// Parse a `GET_BASE_BAND_VERSION` (0x0901) response.
///
/// The request must carry a selector at `@12` -- build it with
/// [`crate::build_get_base_band_version`]. Asking with a short frame, so that
/// the selector is missing, returns a partially filled block with a mask that
/// varies between identical requests; that is the CP answering a request for
/// nothing, not a half-initialised modem.
///
/// `mask @0x0c` is a per-field validity bitmap. Only two bits are pinned --
/// `0x80` for `cp_chipset` and `0x10` for `model_id` -- because a correct
/// request returns `0xff` and never varies. Rather than guess the rest, a field
/// is reported when it is non-empty, which agrees with the mask on every frame
/// seen and degrades safely if a bit assignment is wrong.
pub fn parse_base_band_version(frame: &[u8]) -> Result<BaseBandVersion, SitError> {
    expect_ok_response(frame, msg_id::GET_BASE_BAND_VERSION)?;
    if frame.len() <= VERSION_MASK {
        return Err(SitError::Truncated);
    }

    let mut f = VERSION_FIELDS
        .iter()
        .map(|&(off, size)| version_field(frame, off, size));
    Ok(BaseBandVersion {
        sw_ver: f.next().flatten(),
        hw_ver: f.next().flatten(),
        rf_cal_date: f.next().flatten(),
        prod_code: f.next().flatten(),
        model_id: f.next().flatten(),
        cp_chipset: f.next().flatten(),
    })
}

#[cfg(test)]
mod version_tests {
    use super::*;

    /// The live response, trimmed to the fields this parses.
    fn captured() -> Vec<u8> {
        let mut f = vec![0u8; 333];
        f[..8].copy_from_slice(&[1, 0, 0x01, 0x09, 77, 1, 1, 0]);
        f[VERSION_MASK] = 0xff;
        let sw = b"g5300t-250909-251024-B-14326967";
        f[0x0d..0x0d + sw.len()].copy_from_slice(sw);
        f[0x2d] = b'2';
        f[0x8d..0x8d + 4].copy_from_slice(b"UNKN");
        f[0x106..0x106 + 4].copy_from_slice(b"5300");
        f
    }

    #[test]
    fn version_from_captured_response() {
        let v = parse_base_band_version(&captured()).unwrap();
        assert_eq!(v.sw_ver.as_deref(), Some("g5300t-250909-251024-B-14326967"));
        assert_eq!(v.hw_ver.as_deref(), Some("2"));
        assert_eq!(v.model_id.as_deref(), Some("UNKN"));
        assert_eq!(v.cp_chipset.as_deref(), Some("5300"));
        assert_eq!(v.rf_cal_date, None);
        assert_eq!(v.prod_code, None);
    }

    #[test]
    fn an_empty_block_yields_no_fields() {
        let mut f = captured();
        f[0x0d..].fill(0);
        let v = parse_base_band_version(&f).unwrap();
        assert_eq!(v, BaseBandVersion::default());
    }

    #[test]
    fn short_and_mismatched_frames_are_errors() {
        let short = [1, 0, 0x01, 0x09, 12, 0, 1, 0, 0, 0, 0, 0];
        assert!(matches!(
            parse_base_band_version(&short),
            Err(SitError::Truncated)
        ));

        let mut failed = captured();
        failed[10] = 2;
        assert!(matches!(
            parse_base_band_version(&failed),
            Err(SitError::CpStatus(2))
        ));
    }
}
