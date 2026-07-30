//! Card-protocol bits that ride on `SIM_IO` but are not SIT: the File Control
//! Parameters a `GET_RESPONSE` returns.
//!
//! Reading an elementary file takes two exchanges, because only the card knows
//! how the file is shaped: `GET_RESPONSE` first, then `READ_BINARY` or
//! `READ_RECORD` with the size or record length it reported. This module owns
//! only that first step. The *contents* of the files -- SPN, EF_AD, the PLMN
//! lists, dialling records -- are plain 3GPP and are decoded by the caller,
//! which for ModemManager already has parsers for all of them.

use crate::SitError;

/// How an elementary file is organised, from the FCP's file-descriptor byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EfStructure {
    Transparent,
    LinearFixed,
    Cyclic,
}

/// What a `GET_RESPONSE` says about a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileControlParameters {
    pub structure: EfStructure,
    /// File identifier, when the card includes tag `0x83`.
    pub file_id: Option<u16>,
    /// Total file size, tag `0x80`. For a record file this is
    /// `record_len * record_count`.
    pub size: u16,
    /// Bytes per record; zero for a transparent file.
    pub record_len: u8,
    /// Records in the file; zero for a transparent file.
    pub record_count: u8,
}

/// FCP template tag; a USIM answers `GET_RESPONSE` with this.
const TAG_FCP: u8 = 0x62;
const TAG_FILE_DESCRIPTOR: u8 = 0x82;
const TAG_FILE_ID: u8 = 0x83;
const TAG_FILE_SIZE: u8 = 0x80;

/// Split one BER-TLV off the front of `buf`, returning `(tag, value, rest)`.
/// Only the tags this template uses appear, so single-byte tags and the short
/// and one-byte-extended (`0x81`) length forms are enough.
fn take_tlv(buf: &[u8]) -> Result<(u8, &[u8], &[u8]), SitError> {
    let tag = *buf.first().ok_or(SitError::Truncated)?;
    let first_len = *buf.get(1).ok_or(SitError::Truncated)?;
    let (len, at) = if first_len == 0x81 {
        (*buf.get(2).ok_or(SitError::Truncated)? as usize, 3)
    } else if first_len < 0x80 {
        (first_len as usize, 2)
    } else {
        return Err(SitError::Malformed("FCP length form"));
    };
    let value = buf.get(at..at + len).ok_or(SitError::Truncated)?;
    Ok((tag, value, &buf[at + len..]))
}

/// Parse the FCP template a `GET_RESPONSE` returns for an elementary file.
///
/// The file descriptor (tag `0x82`) is two bytes for a transparent file and
/// five for a record file, the extra three being the record length and the
/// record count -- e.g. `42 21 00 1e 03` is a linear-fixed file of three 30-byte
/// records, and the file size (tag `0x80`) is then their product.
///
/// Only the USIM form is handled. A 2G SIM answers `GET_RESPONSE` with a flat
/// 15-byte structure instead, which this CP has never been seen to return.
pub fn parse_file_control_parameters(data: &[u8]) -> Result<FileControlParameters, SitError> {
    let (tag, mut body, _) = take_tlv(data)?;
    if tag != TAG_FCP {
        return Err(SitError::Unsupported {
            what: "GET_RESPONSE template tag",
            value: tag as usize,
        });
    }

    let mut structure = None;
    let mut file_id = None;
    let mut size = 0u16;
    let mut record_len = 0u8;
    let mut record_count = 0u8;

    while !body.is_empty() {
        let (tag, value, rest) = take_tlv(body)?;
        body = rest;
        match tag {
            TAG_FILE_DESCRIPTOR => {
                let descriptor = *value.first().ok_or(SitError::Truncated)?;
                // Bits 3..1 of the file-descriptor byte hold the structure.
                structure = Some(match descriptor & 0x07 {
                    0x01 => EfStructure::Transparent,
                    0x02 => EfStructure::LinearFixed,
                    0x06 => EfStructure::Cyclic,
                    other => {
                        return Err(SitError::Unsupported {
                            what: "EF structure",
                            value: other as usize,
                        })
                    }
                });
                if value.len() >= 5 {
                    record_len = value[3];
                    record_count = value[4];
                }
            }
            TAG_FILE_ID if value.len() == 2 => {
                file_id = Some(u16::from_be_bytes([value[0], value[1]]));
            }
            TAG_FILE_SIZE if value.len() == 2 => {
                size = u16::from_be_bytes([value[0], value[1]]);
            }
            _ => (),
        }
    }

    Ok(FileControlParameters {
        structure: structure.ok_or(SitError::Malformed("FCP without a file descriptor"))?,
        file_id,
        size,
        record_len,
        record_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The captured FCP of EF_ICCID: a 10-byte transparent file.
    #[test]
    fn transparent_file() {
        let fcp: [u8; 27] = [
            0x62, 0x19, 0x82, 0x02, 0x41, 0x21, 0x83, 0x02, 0x2f, 0xe2, 0xa5, 0x03, 0x80, 0x01,
            0x71, 0x8a, 0x01, 0x05, 0x8b, 0x03, 0x2f, 0x06, 0x04, 0x80, 0x02, 0x00, 0x0a,
        ];
        let p = parse_file_control_parameters(&fcp).unwrap();
        assert_eq!(p.structure, EfStructure::Transparent);
        assert_eq!(p.file_id, Some(0x2fe2));
        assert_eq!(p.size, 10);
        assert_eq!(p.record_len, 0);
    }

    /// The captured FCP of EF_MSISDN: three 30-byte records.
    #[test]
    fn record_file() {
        let fcp: [u8; 32] = [
            0x62, 0x1e, 0x82, 0x05, 0x42, 0x21, 0x00, 0x1e, 0x03, 0x83, 0x02, 0x6f, 0x40, 0xa5,
            0x03, 0x80, 0x01, 0x71, 0x8a, 0x01, 0x05, 0x8b, 0x03, 0x6f, 0x06, 0x06, 0x80, 0x02,
            0x00, 0x5a, 0x88, 0x00,
        ];
        let p = parse_file_control_parameters(&fcp).unwrap();
        assert_eq!(p.structure, EfStructure::LinearFixed);
        assert_eq!(p.file_id, Some(0x6f40));
        assert_eq!(p.record_len, 30);
        assert_eq!(p.record_count, 3);
        assert_eq!(p.size, 90);
        assert_eq!(
            p.size as usize,
            p.record_len as usize * p.record_count as usize
        );
    }

    #[test]
    fn rejects_a_foreign_template_and_a_truncated_one() {
        // A 2G SIM's flat GET_RESPONSE, which this CP does not return.
        let legacy = [0x00u8, 0x00, 0x00, 0x0a, 0x2f, 0xe2, 0x04, 0x00];
        assert!(matches!(
            parse_file_control_parameters(&legacy),
            Err(SitError::Unsupported { .. })
        ));

        let cut = [0x62u8, 0x19, 0x82, 0x02, 0x41];
        assert!(matches!(
            parse_file_control_parameters(&cut),
            Err(SitError::Truncated)
        ));
    }
}
