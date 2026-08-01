//! The struct versions the CP announces in its `SET_DEVICE_INFO` (0x0922)
//! reply.
//!
//! The request tells the CP what the AP is; the reply is a version negotiation,
//! 43 bytes of NUL-terminated ASCII at `@12`:
//!
//! ```text
//! CellInfo=5,CellIdentity=5,SignalStrength=5
//! ```
//!
//! Those are exactly the three layouts this codec has to *infer* -- cell-info
//! by record size, signal by payload length. Reading them means a CP speaking a
//! layout we have no parser for is caught at boot, by name, instead of showing
//! up later as a truncation or (worse, for signal, where a future 200-byte V6
//! would look like a V5) a plausible wrong answer.
//!
//! Only `=5` has ever been observed, on both captured CP firmware builds.

use crate::{expect_ok_response, msg_id, SitError};

/// Cell-info layout this codec decodes. The record-stride table and the field
/// offsets inside a record are both V5's, and `CellIdentity` rides in the same
/// records, so the two versions move together.
pub const CELL_INFO_VERSION: u8 = 5;
/// Newest signal-strength layout this codec decodes. V1, V2 and V4 are decoded
/// too, selected by payload length, so anything at or below this is fine.
pub const SIGNAL_STRENGTH_VERSION: u8 = 5;

/// Offset of the version list in the response.
const LIST_OFFSET: usize = 12;

/// The struct versions from a `SET_DEVICE_INFO` reply. A field is `None` when
/// the CP did not name it, which no observed CP does -- it is not an error,
/// because a CP that stays quiet about a layout has made no claim to check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StructVersions {
    pub cell_info: Option<u8>,
    pub cell_identity: Option<u8>,
    pub signal_strength: Option<u8>,
}

impl StructVersions {
    /// Whether the announced cell-info layout is the one the parser reads.
    ///
    /// It has to match exactly: the parser walks a fixed record-stride table
    /// and reads fields at fixed offsets, so an *older* layout is as wrong as a
    /// newer one. A version the CP did not name is supported by default --
    /// there is no claim to check.
    pub fn cell_info_supported(&self) -> bool {
        self.cell_info.is_none_or(|v| v == CELL_INFO_VERSION)
    }

    /// Whether the announced cell-identity layout is the one the parser reads.
    /// It rides inside the cell-info records, so it moves with them.
    pub fn cell_identity_supported(&self) -> bool {
        self.cell_identity.is_none_or(|v| v == CELL_INFO_VERSION)
    }

    /// Whether the announced signal-strength layout is one the parser reads.
    /// Bounded above only: the parser dispatches on payload length and covers
    /// every version up to the newest.
    pub fn signal_strength_supported(&self) -> bool {
        self.signal_strength
            .is_none_or(|v| v <= SIGNAL_STRENGTH_VERSION)
    }

    /// The first announced version this codec cannot parse, as
    /// `(what, version)` -- for saying so once, at boot, rather than per query.
    pub fn unsupported(&self) -> Option<(&'static str, u8)> {
        if !self.cell_info_supported() {
            return Some(("CellInfo", self.cell_info?));
        }
        if !self.cell_identity_supported() {
            return Some(("CellIdentity", self.cell_identity?));
        }
        if !self.signal_strength_supported() {
            return Some(("SignalStrength", self.signal_strength?));
        }
        None
    }
}

/// Parse a `SET_DEVICE_INFO` (0x0922) response.
///
/// Unknown keys are ignored rather than refused: the list is the CP's to grow,
/// and a name we do not know is a layout we do not parse anyway. A *known* key
/// whose value is not a number is malformed, because then the CP has made a
/// claim in a form we cannot check.
pub fn parse_struct_versions(frame: &[u8]) -> Result<StructVersions, SitError> {
    expect_ok_response(frame, msg_id::DEVICE_INFO)?;
    let raw = frame.get(LIST_OFFSET..).ok_or(SitError::Truncated)?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let list =
        std::str::from_utf8(&raw[..end]).map_err(|_| SitError::Malformed("struct version list"))?;

    let mut versions = StructVersions::default();
    for entry in list.split(',') {
        let Some((key, value)) = entry.split_once('=') else {
            continue;
        };
        let field = match key.trim() {
            "CellInfo" => &mut versions.cell_info,
            "CellIdentity" => &mut versions.cell_identity,
            "SignalStrength" => &mut versions.signal_strength,
            _ => continue,
        };
        *field = Some(
            value
                .trim()
                .parse()
                .map_err(|_| SitError::Malformed("struct version"))?,
        );
    }
    Ok(versions)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The live reply, byte for byte: 55 bytes, the list NUL-terminated.
    fn captured() -> Vec<u8> {
        let mut f = vec![1, 0, 0x22, 0x09, 55, 0, 1, 0, 0, 0, 0, 0];
        f.extend_from_slice(b"CellInfo=5,CellIdentity=5,SignalStrength=5\0");
        f
    }

    #[test]
    fn versions_from_the_captured_reply() {
        let f = captured();
        assert_eq!(f.len(), 55);
        assert_eq!(
            parse_struct_versions(&f).unwrap(),
            StructVersions {
                cell_info: Some(5),
                cell_identity: Some(5),
                signal_strength: Some(5),
            }
        );
        assert_eq!(parse_struct_versions(&f).unwrap().unsupported(), None);
    }

    #[test]
    fn a_layout_we_cannot_parse_is_named() {
        let mut v = StructVersions {
            cell_info: Some(6),
            cell_identity: Some(5),
            signal_strength: Some(5),
        };
        assert_eq!(v.unsupported(), Some(("CellInfo", 6)));

        // An *older* cell-info layout is just as unparseable as a newer one:
        // the record strides are read at fixed V5 offsets.
        v.cell_info = Some(4);
        assert_eq!(v.unsupported(), Some(("CellInfo", 4)));

        v.cell_info = Some(5);
        v.cell_identity = Some(6);
        assert_eq!(v.unsupported(), Some(("CellIdentity", 6)));

        // Signal dispatches on payload length and covers every version up to
        // V5, so only a newer one is out of reach.
        v.cell_identity = Some(5);
        v.signal_strength = Some(4);
        assert_eq!(v.unsupported(), None);
        v.signal_strength = Some(6);
        assert_eq!(v.unsupported(), Some(("SignalStrength", 6)));
    }

    #[test]
    fn an_unnamed_layout_makes_no_claim() {
        let mut f = vec![1, 0, 0x22, 0x09, 30, 0, 1, 0, 0, 0, 0, 0];
        f.extend_from_slice(b"CellInfo=5,Something=9\0");
        let v = parse_struct_versions(&f).unwrap();
        assert_eq!(v.cell_info, Some(5));
        assert_eq!(v.signal_strength, None);
        assert_eq!(v.unsupported(), None);
    }

    #[test]
    fn malformed_and_mismatched_replies_are_errors() {
        let mut f = vec![1, 0, 0x22, 0x09, 26, 0, 1, 0, 0, 0, 0, 0];
        f.extend_from_slice(b"CellInfo=five\0");
        assert!(matches!(
            parse_struct_versions(&f),
            Err(SitError::Malformed(_))
        ));

        let short = [1, 0, 0x22, 0x09, 12, 0, 1, 0, 0, 0, 0, 0];
        assert_eq!(parse_struct_versions(&short).unwrap(), Default::default());

        let mut failed = captured();
        failed[10] = 2;
        assert!(matches!(
            parse_struct_versions(&failed),
            Err(SitError::CpStatus(2))
        ));

        let mut wrong_id = captured();
        wrong_id[2] = 0x21;
        assert!(matches!(
            parse_struct_versions(&wrong_id),
            Err(SitError::UnexpectedMessage { .. })
        ));
    }
}
