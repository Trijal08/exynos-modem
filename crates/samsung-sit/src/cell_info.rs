//! Cell information list: `GET_CELL_INFO_LIST` (0x070c) response, V5 layout.
//!
//! A count-prefixed array of fixed-per-type records keyed by a leading type
//! byte (`RECORD_SIZES` gives the per-type stride). The LTE (type 2) and NR
//! (type 5) records are decoded; the other V5 types are stepped over until they
//! are needed. Layouts are reverse-engineered from `CellInfoListParserV5` and
//! `ProtocolUtils::Fill{Lte,Nr}CellInfo` in the downstream RIL and confirmed
//! against captured 5G/NSA frames (see docs/subsystems/modem/reference/sit-protocol.md).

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

/// A decoded V5 NR (5G) cell record. Signal values are raw SIT magnitudes. An
/// NSA secondary cell typically carries only identity (PCI/NRARFCN) with the
/// serving identity and signal left zero -- NR signal strength arrives via
/// `GET_SIGNAL_STRENGTH` (0x0900) instead.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CellInfoNr {
    pub registered: bool,
    pub connection_status: u8,
    pub operator_id: String,
    /// NR Cell Identity (36-bit); 0 when the serving identity is absent.
    pub nci: u64,
    pub physical_ci: u32,
    pub tac: u32,
    pub nrarfcn: u32,
    pub ss_rsrp: i32,
    pub ss_rsrq: i32,
    pub ss_sinr: i32,
    pub csi_rsrp: i32,
    pub csi_rsrq: i32,
    pub csi_sinr: i32,
}

/// A decoded V5 GSM (2G) cell record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CellInfoGsm {
    pub registered: bool,
    pub connection_status: u8,
    pub operator_id: String,
    pub lac: u32,
    pub cid: u32,
    pub arfcn: u32,
    pub bsic: u8,
    pub signal_strength: i32,
    pub bit_error_rate: i32,
    pub timing_advance: i32,
}

/// A decoded V5 WCDMA (3G/UMTS) cell record. The layout is reverse-engineered
/// from the downstream RIL; the capture had no live UMTS network, so the field
/// offsets are RE-derived rather than confirmed against non-zero wire values.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CellInfoWcdma {
    pub registered: bool,
    pub connection_status: u8,
    pub operator_id: String,
    pub lac: u32,
    pub cid: u32,
    /// Primary scrambling code.
    pub psc: u32,
    pub uarfcn: u32,
    pub signal_strength: i32,
    pub bit_error_rate: i32,
    pub rscp: i32,
    pub ecno: i32,
}

/// The decoded cell records, split by radio technology.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CellInfoList {
    pub gsm: Vec<CellInfoGsm>,
    pub wcdma: Vec<CellInfoWcdma>,
    pub lte: Vec<CellInfoLte>,
    pub nr: Vec<CellInfoNr>,
}

const RECORD_SIZES: [usize; 6] = [0xa4, 0x2b, 0x13c, 0x114, 0x110, 0x18c];

/// Parse a `GET_CELL_INFO_LIST` (0x070c) response into its decoded records.
pub fn parse_cell_info(frame: &[u8]) -> Result<CellInfoList, SitError> {
    // Cell-info follows the standard response layout: a zero transport status at
    // offset 8, then the record count at offset 12.
    expect_ok_response(frame, msg_id::GET_CELL_INFO_LIST)?;
    let len = frame.len();
    if len < 16 {
        return Err(SitError::Truncated);
    }

    let count = le32(frame, 12)?;
    let mut out = CellInfoList::default();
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
        match ty {
            0 => out.gsm.push(parse_gsm(record)?),
            2 => out.lte.push(parse_lte(record)?),
            3 => out.wcdma.push(parse_wcdma(record)?),
            5 => out.nr.push(parse_nr(record)?),
            _ => {}
        }
        offset += record_size;
    }
    // The downstream V5 walker (CellInfoListParserV5::FillCellInfo) consumes
    // exactly `count` records and never asserts it reached the end of the
    // buffer -- so trailing bytes are legal. A capture confirms it: every
    // NR-bearing response appends a 4-byte zero trailer after the records (an
    // ENDC/reserved field, always 0). We match downstream and ignore any
    // remainder rather than rejecting these frames.
    Ok(out)
}

/// LTE-only view of a cell-info response, for callers (and the C FFI) that
/// predate NR decoding.
pub fn parse_cell_info_list(frame: &[u8]) -> Result<Vec<CellInfoLte>, SitError> {
    Ok(parse_cell_info(frame)?.lte)
}

/// NR-only view, the companion to [`parse_cell_info_list`]. Under EN-DC the CP
/// reports the NR leg as extra type-5 records alongside the LTE ones, so a
/// caller wanting to know whether NR is in reach has to read both views.
pub fn parse_cell_info_nr_list(frame: &[u8]) -> Result<Vec<CellInfoNr>, SitError> {
    Ok(parse_cell_info(frame)?.nr)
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

/// The leading run of ASCII-digit PLMN characters (stops at the `#` MNC pad or
/// any non-digit); empty when the field is absent, as on an NSA NR neighbor.
fn plmn_digits(b: &[u8]) -> String {
    b.iter()
        .take(6)
        .take_while(|c| c.is_ascii_digit())
        .map(|&c| c as char)
        .collect()
}

fn le64(b: &[u8], off: usize) -> Result<u64, SitError> {
    Ok((le32(b, off)? as u64) | ((le32(b, off + 4)? as u64) << 32))
}

/// Decode a V5 GSM record (`cell_info_type_gsm_v4`, base at record+3;
/// `ProtocolUtils::Fill{CellIdentityGsm,GsmCellInfo}`).
fn parse_gsm(record: &[u8]) -> Result<CellInfoGsm, SitError> {
    let g = record.get(3..).ok_or(SitError::Truncated)?;
    Ok(CellInfoGsm {
        registered: record[1] == 1,
        connection_status: record[2],
        operator_id: plmn_digits(g),
        lac: le32(g, 0x6)?,
        cid: le32(g, 0xa)?,
        arfcn: le32(g, 0xe)?,
        bsic: *g.get(0x12).ok_or(SitError::Truncated)?,
        signal_strength: le32(g, 0x95)? as i32,
        bit_error_rate: le32(g, 0x99)? as i32,
        timing_advance: le32(g, 0x9d)? as i32,
    })
}

/// Decode a V5 WCDMA record (`cell_info_type_wcdma_v4`, base at record+3;
/// `ProtocolUtils::Fill{CellIdentityWcdma,WcdmaCellInfo}`).
fn parse_wcdma(record: &[u8]) -> Result<CellInfoWcdma, SitError> {
    let w = record.get(3..).ok_or(SitError::Truncated)?;
    Ok(CellInfoWcdma {
        registered: record[1] == 1,
        connection_status: record[2],
        operator_id: plmn_digits(w),
        lac: le32(w, 0x6)?,
        cid: le32(w, 0xa)?,
        psc: le32(w, 0xe)?,
        uarfcn: le32(w, 0x12)?,
        signal_strength: le32(w, 0x101)? as i32,
        bit_error_rate: le32(w, 0x105)? as i32,
        rscp: le32(w, 0x109)? as i32,
        ecno: le32(w, 0x10d)? as i32,
    })
}

/// Decode a V5 NR record. `cell_info_type_nr_v5` begins after the 3-byte
/// type/registered/connection prefix; offsets below are relative to that base
/// (`ProtocolUtils::Fill{CellIdentityNr,NrCellInfo}`).
fn parse_nr(record: &[u8]) -> Result<CellInfoNr, SitError> {
    let nr = record.get(3..).ok_or(SitError::Truncated)?;
    Ok(CellInfoNr {
        registered: record[1] == 1,
        connection_status: record[2],
        operator_id: plmn_digits(nr),
        nci: le64(nr, 0x6)?,
        physical_ci: le32(nr, 0xe)?,
        tac: le32(nr, 0x12)?,
        nrarfcn: le32(nr, 0x16)?,
        ss_rsrp: le32(nr, 0x119)? as i32,
        ss_rsrq: le32(nr, 0x11d)? as i32,
        ss_sinr: le32(nr, 0x121)? as i32,
        csi_rsrp: le32(nr, 0x125)? as i32,
        csi_rsrq: le32(nr, 0x129)? as i32,
        csi_sinr: le32(nr, 0x12d)? as i32,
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
                                  // Populate the NR record's identity (offsets are NR-record-relative).
        let nr = 16; // NR record starts at frame+16
        raw[nr + 2] = 2; // connection status
        raw[nr + 0x11..nr + 0x15].copy_from_slice(&100u32.to_le_bytes()); // PCI (synthetic)
        raw[nr + 0x19..nr + 0x1d].copy_from_slice(&600000u32.to_le_bytes()); // NRARFCN (synthetic)
        raw[nr + 0x11c..nr + 0x120].copy_from_slice(&(-90i32).to_le_bytes()); // ss_rsrp
                                                                              // last 4 bytes stay zero: the NR trailer

        // Backward-compatible LTE-only view still works.
        let cells = parse_cell_info_list(&raw).unwrap();
        assert_eq!(cells.len(), 1);
        assert_eq!(cells[0].operator_id, "00101");
        assert_eq!(cells[0].ci, 0x0abcdef0);
        assert_eq!(cells[0].rsrp, 90);

        // Full view decodes the NR record too.
        let info = parse_cell_info(&raw).unwrap();
        assert_eq!(info.lte.len(), 1);
        assert_eq!(info.nr.len(), 1);
        assert_eq!(info.nr[0].connection_status, 2);
        assert_eq!(info.nr[0].physical_ci, 100);
        assert_eq!(info.nr[0].nrarfcn, 600000);
        assert_eq!(info.nr[0].ss_rsrp, -90);
        assert!(info.nr[0].operator_id.is_empty()); // NSA neighbor: no PLMN
    }

    #[test]
    fn gsm_and_wcdma_records_decode() {
        // count=2: a GSM record (type 0, 0xa4) then a WCDMA record (type 3,
        // 0x114). Synthetic values on the 001/01 test network exercise the
        // GSM/WCDMA field offsets.
        const GSM: usize = 0xa4;
        const WCDMA: usize = 0x114;
        let total = 16 + GSM + WCDMA;
        let mut raw = vec![0u8; total];
        raw[..8].copy_from_slice(&[1, 0, 0x0c, 0x07, 0, 0, 1, 0]);
        raw[4..6].copy_from_slice(&(total as u16).to_le_bytes());
        raw[12..16].copy_from_slice(&2u32.to_le_bytes());

        // struct base is record+3, so a struct offset X lands at record+3+X.
        let g = 16;
        raw[g] = 0; // GSM
        raw[g + 1] = 1; // registered
        raw[g + 2] = 1; // connection status
        raw[g + 3..g + 9].copy_from_slice(b"00101#");
        let putg = |raw: &mut [u8], off: usize, v: u32| {
            raw[g + 3 + off..g + 3 + off + 4].copy_from_slice(&v.to_le_bytes())
        };
        putg(&mut raw, 0x6, 0x1234); // lac
        putg(&mut raw, 0xa, 0x5678); // cid
        putg(&mut raw, 0xe, 100); // arfcn
        raw[g + 3 + 0x12] = 7; // bsic
        putg(&mut raw, 0x95, 20); // rssi
        putg(&mut raw, 0x9d, 1); // timing advance

        let w = 16 + GSM;
        raw[w] = 3; // WCDMA
        raw[w + 1] = 1;
        raw[w + 2] = 1;
        raw[w + 3..w + 9].copy_from_slice(b"00101#");
        let putw = |raw: &mut [u8], off: usize, v: u32| {
            raw[w + 3 + off..w + 3 + off + 4].copy_from_slice(&v.to_le_bytes())
        };
        putw(&mut raw, 0xe, 100); // psc
        putw(&mut raw, 0x12, 10000); // uarfcn
        putw(&mut raw, 0x109, 90); // rscp

        let info = parse_cell_info(&raw).unwrap();
        assert_eq!(info.gsm.len(), 1);
        assert_eq!(info.wcdma.len(), 1);
        let gsm = &info.gsm[0];
        assert_eq!(gsm.operator_id, "00101");
        assert_eq!(gsm.lac, 0x1234);
        assert_eq!(gsm.cid, 0x5678);
        assert_eq!(gsm.arfcn, 100);
        assert_eq!(gsm.bsic, 7);
        assert_eq!(gsm.signal_strength, 20);
        assert_eq!(gsm.timing_advance, 1);
        let wc = &info.wcdma[0];
        assert_eq!(wc.operator_id, "00101");
        assert_eq!(wc.psc, 100);
        assert_eq!(wc.uarfcn, 10000);
        assert_eq!(wc.rscp, 90);
    }

    #[test]
    fn rejects_cp_error_status() {
        let mut raw = [0u8; 332];
        raw[..8].copy_from_slice(&[1, 0, 0x0c, 0x07, 0x4c, 0x01, 1, 0]);
        raw[10] = 0x22; // the CP's status byte, past the 32-bit token
        assert!(matches!(
            parse_cell_info_list(&raw),
            Err(SitError::CpStatus(0x22))
        ));
    }
}
