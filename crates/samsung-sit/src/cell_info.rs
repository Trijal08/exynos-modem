//! Cell information list: `GET_CELL_INFO_LIST` (0x070c) response, V5 layout.
//!
//! A count-prefixed array of variable-size records keyed by a leading type byte
//! (`record_sizes` gives the per-type stride). Only the LTE record (type 2) is
//! decoded; other V5 types are stepped over until they are needed.

use crate::{expect_ok_response, le32, msg_id, SitError};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CellInfoLte {
    pub registered: bool,
    pub connection_status: u8,
    pub operator_id: String,
    pub ci: u32,
    pub physical_ci: u32,
    pub tac: u32,
    pub earfcn: u32,
    pub bandwidth: u32,
    pub rsrp: i32,
    pub rsrq: i32,
    pub rssnr: i32,
    pub timing_advance: i32,
}

const RECORD_SIZES: [usize; 6] = [0xa4, 0x2b, 0x13c, 0x114, 0x110, 0x18c];

pub fn parse_cell_info_list(frame: &[u8]) -> Result<Vec<CellInfoLte>, SitError> {
    // Cell-info follows the standard response layout: a zero transport status at
    // offset 8, then the record count at offset 12.
    expect_ok_response(frame, msg_id::GET_CELL_INFO_LIST)?;
    let len = frame.len();
    if len < 16 {
        return Err(SitError::Truncated);
    }

    let count = le32(frame, 12)?;
    let mut cells = Vec::new();
    let mut offset = 16usize;
    for _ in 0..count {
        if offset + 3 > len {
            return Err(SitError::Malformed("cell-info record header"));
        }
        let record = &frame[offset..];
        let ty = record[0] as usize;
        if ty >= RECORD_SIZES.len() {
            return Err(SitError::Unsupported {
                what: "cell-info record type",
                value: ty,
            });
        }
        let record_size = RECORD_SIZES[ty];
        if offset + record_size > len {
            return Err(SitError::Malformed("cell-info record"));
        }
        if ty == 2 {
            cells.push(parse_lte(record)?);
        }
        offset += record_size;
    }
    // The downstream V5 walker (CellInfoListParserV5::FillCellInfo) consumes
    // exactly `count` records and never asserts it reached the end of the
    // buffer -- so trailing bytes are legal. A capture confirms it: every
    // NR-bearing response appends a 4-byte zero trailer after the records (an
    // ENDC/reserved field, always 0). We match downstream and ignore any
    // remainder rather than rejecting these frames.
    Ok(cells)
}

fn parse_lte(record: &[u8]) -> Result<CellInfoLte, SitError> {
    let lte = record.get(3..).ok_or(SitError::Truncated)?;
    if lte.len() < 6 {
        return Err(SitError::Truncated);
    }
    // MCC (3 digits) + MNC (2 or 3 digits, marked by a '#' pad at index 5).
    let mnc_len = if lte[5] == b'#' { 2 } else { 3 };
    let operator_id = std::str::from_utf8(&lte[..3 + mnc_len])
        .map_err(|_| SitError::Malformed("cell-info operator id"))?
        .to_string();

    Ok(CellInfoLte {
        registered: record[1] == 1,
        connection_status: record[2],
        operator_id,
        ci: le32(lte, 6)?,
        physical_ci: le32(lte, 10)?,
        tac: le32(lte, 14)?,
        earfcn: le32(lte, 18)?,
        bandwidth: le32(lte, 22)?,
        rsrp: le32(lte, 0x121)? as i32,
        rsrq: le32(lte, 0x125)? as i32,
        rssnr: le32(lte, 0x129)? as i32,
        timing_advance: le32(lte, 0x135)? as i32,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lte_v5_record() {
        let mut raw = [0u8; 332];
        raw[..8].copy_from_slice(&[1, 0, 0x0c, 0x07, 0x4c, 0x01, 1, 0]);
        raw[12..16].copy_from_slice(&1u32.to_le_bytes()); // count
        let rec = 16;
        raw[rec] = 2; // LTE
        raw[rec + 1] = 1; // registered
        raw[rec + 2] = 1; // connection status
        let lte = rec + 3;
        // Synthetic PLMN 001/01 (test network) and made-up cell identifiers.
        raw[lte..lte + 6].copy_from_slice(b"00101#");
        let put = |raw: &mut [u8], off: usize, v: u32| {
            raw[lte + off..lte + off + 4].copy_from_slice(&v.to_le_bytes())
        };
        put(&mut raw, 6, 0x11223344);
        put(&mut raw, 10, 11);
        put(&mut raw, 14, 2222);
        put(&mut raw, 18, 333);
        put(&mut raw, 22, 444);
        put(&mut raw, 0x121, 100);
        put(&mut raw, 0x125, 9);
        put(&mut raw, 0x129, 20);
        put(&mut raw, 0x135, 2);

        let cells = parse_cell_info_list(&raw).unwrap();
        assert_eq!(cells.len(), 1);
        let c = &cells[0];
        assert!(c.registered);
        assert_eq!(c.operator_id, "00101");
        assert_eq!(c.ci, 0x11223344);
        assert_eq!(c.physical_ci, 11);
        assert_eq!(c.tac, 2222);
        assert_eq!(c.earfcn, 333);
        assert_eq!(c.bandwidth, 444);
        assert_eq!(c.rsrp, 100);
        assert_eq!(c.rsrq, 9);
        assert_eq!(c.rssnr, 20);
        assert_eq!(c.timing_advance, 2);
    }

    #[test]
    fn nr_record_is_skipped_and_trailer_ignored() {
        // count=2: an NR record (type 5, 0x18c) we step over, then one LTE
        // record (type 2, 0x13c) we decode, then the 4-byte zero trailer the CP
        // appends to NR-bearing responses. The LTE cell must still come through.
        const NR: usize = 0x18c;
        const LTE: usize = 0x13c;
        let total = 16 + NR + LTE + 4;
        let mut raw = vec![0u8; total];
        raw[..8].copy_from_slice(&[1, 0, 0x0c, 0x07, 0, 0, 1, 0]); // 0x070c response
        raw[4..6].copy_from_slice(&(total as u16).to_le_bytes());
        raw[12..16].copy_from_slice(&2u32.to_le_bytes()); // count = 2

        raw[16] = 5; // NR record (stepped over)

        let rec = 16 + NR;
        raw[rec] = 2; // LTE
        raw[rec + 1] = 1; // registered
        raw[rec + 2] = 1; // connection status
        let lte = rec + 3;
        raw[lte..lte + 6].copy_from_slice(b"00101#"); // synthetic test PLMN
        let put = |raw: &mut [u8], off: usize, v: u32| {
            raw[lte + off..lte + off + 4].copy_from_slice(&v.to_le_bytes())
        };
        put(&mut raw, 6, 0x0abcdef0); // ci
        put(&mut raw, 0x121, 90); // rsrp
        // last 4 bytes stay zero: the NR trailer

        let cells = parse_cell_info_list(&raw).unwrap();
        assert_eq!(cells.len(), 1);
        assert_eq!(cells[0].operator_id, "00101");
        assert_eq!(cells[0].ci, 0x0abcdef0);
        assert_eq!(cells[0].rsrp, 90);
    }

    #[test]
    fn rejects_transport_error_status() {
        let mut raw = [0u8; 332];
        raw[..8].copy_from_slice(&[1, 0, 0x0c, 0x07, 0x4c, 0x01, 1, 0]);
        raw[8] = 0x22; // non-zero transport status word (offset 8)
        assert!(matches!(
            parse_cell_info_list(&raw),
            Err(SitError::TransportStatus(0x22))
        ));
    }
}
