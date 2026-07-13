//! Signal strength: `GET_SIGNAL_STRENGTH` (0x0900) response and
//! `SIGNAL_STRENGTH_CHANGED` (0x0906) indication.
//!
//! The payload is a RAT-mask (u16) followed by a flat array of `i32` values;
//! the array length selects the layout version (v1/v2/v4/v5), and the mask bits
//! say which RATs are present. Values are raw SIT magnitudes -- the caller
//! converts to dBm.

use crate::{expect_message, le16, le32, msg_id, msg_type, SitError};

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GsmSignal {
    pub signal_strength: i32,
    pub bit_error_rate: i32,
    pub timing_advance: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct WcdmaSignal {
    pub signal_strength: i32,
    pub bit_error_rate: i32,
    pub rscp: i32,
    pub ecno: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LteSignal {
    pub signal_strength: i32,
    pub rsrp: i32,
    pub rsrq: i32,
    pub rssnr: i32,
    pub cqi_table_index: Option<i32>,
    pub cqi: i32,
    pub timing_advance: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Nr5gSignal {
    pub ss_rsrp: i32,
    pub ss_rsrq: i32,
    pub ss_sinr: i32,
    pub csi_rsrp: i32,
    pub csi_rsrq: i32,
    pub csi_sinr: i32,
    pub timing_advance: Option<i32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Signal {
    pub version: u8,
    pub rat_mask: u16,
    pub gsm: Option<GsmSignal>,
    pub wcdma: Option<WcdmaSignal>,
    pub lte: Option<LteSignal>,
    pub nr5g: Option<Nr5gSignal>,
}

pub fn parse_signal(frame: &[u8]) -> Result<Signal, SitError> {
    let hdr = expect_message(
        frame,
        &[
            (msg_id::GET_SIGNAL_STRENGTH, msg_type::RESPONSE),
            (msg_id::SIGNAL_STRENGTH_CHANGED, msg_type::INDICATION),
        ],
    )?;
    let mask_offset = if hdr.id == msg_id::GET_SIGNAL_STRENGTH {
        12usize
    } else {
        8usize
    };

    let rat_mask = le16(frame, mask_offset)?;
    let values = frame.get(mask_offset + 2..).ok_or(SitError::Truncated)?;
    let v = |i: usize| -> Result<i32, SitError> { Ok(le32(values, i * 4)? as i32) };

    let mut sig = Signal {
        rat_mask,
        ..Default::default()
    };

    match values.len() {
        60 => {
            sig.version = 1;
            if rat_mask & (1 << 0) != 0 {
                sig.gsm = Some(GsmSignal {
                    signal_strength: v(0)?,
                    bit_error_rate: v(1)?,
                    timing_advance: None,
                });
                sig.wcdma = Some(WcdmaSignal {
                    signal_strength: v(0)?,
                    bit_error_rate: v(1)?,
                    ..Default::default()
                });
            }
            if rat_mask & (1 << 3) != 0 {
                sig.lte = Some(LteSignal {
                    signal_strength: v(7)?,
                    rsrp: v(8)?,
                    rsrq: v(9)?,
                    rssnr: v(10)?,
                    cqi_table_index: None,
                    cqi: v(11)?,
                    timing_advance: v(12)?,
                });
            }
        }
        n @ (108 | 196 | 200) => {
            sig.version = if n == 108 {
                2
            } else if n == 196 {
                4
            } else {
                5
            };
            if rat_mask & (1 << 0) != 0 {
                sig.gsm = Some(GsmSignal {
                    signal_strength: v(0)?,
                    bit_error_rate: v(1)?,
                    timing_advance: Some(v(2)?),
                });
            }
            if rat_mask & (1 << 1) != 0 {
                sig.wcdma = Some(WcdmaSignal {
                    signal_strength: v(3)?,
                    bit_error_rate: v(4)?,
                    rscp: v(5)?,
                    ecno: v(6)?,
                });
            }
            if rat_mask & (1 << 2) != 0 {
                let (cqi_table_index, cqi, timing_advance) = if n == 108 {
                    (None, v(19)?, v(20)?)
                } else {
                    (Some(v(19)?), v(20)?, v(21)?)
                };
                sig.lte = Some(LteSignal {
                    signal_strength: v(15)?,
                    rsrp: v(16)?,
                    rsrq: v(17)?,
                    rssnr: v(18)?,
                    cqi_table_index,
                    cqi,
                    timing_advance,
                });
            }
            if rat_mask & (1 << 6) != 0 {
                let base = if n == 108 { 21 } else { 22 };
                sig.nr5g = Some(Nr5gSignal {
                    ss_rsrp: v(base)?,
                    ss_rsrq: v(base + 1)?,
                    ss_sinr: v(base + 2)?,
                    csi_rsrp: v(base + 3)?,
                    csi_rsrq: v(base + 4)?,
                    csi_sinr: v(base + 5)?,
                    timing_advance: if n == 200 { Some(v(49)?) } else { None },
                });
            }
        }
        other => {
            return Err(SitError::Unsupported {
                what: "signal layout size",
                value: other,
            })
        }
    }

    Ok(sig)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resp(size: usize, mask: u16) -> Vec<u8> {
        let mut f = vec![0u8; size];
        f[0] = msg_type::RESPONSE;
        f[2..4].copy_from_slice(&msg_id::GET_SIGNAL_STRENGTH.to_le_bytes());
        f[4..6].copy_from_slice(&(size as u16).to_le_bytes());
        f[12..14].copy_from_slice(&mask.to_le_bytes());
        f
    }
    fn set_val(f: &mut [u8], index: usize, value: i32) {
        let off = 14 + index * 4;
        f[off..off + 4].copy_from_slice(&value.to_le_bytes());
    }

    #[test]
    fn lte_v5() {
        let mut f = resp(214, 1 << 2);
        for (i, val) in [
            (15, 27),
            (16, 83),
            (17, 11),
            (18, 10),
            (19, 1),
            (20, 11),
            (21, 2),
        ] {
            set_val(&mut f, i, val);
        }
        let s = parse_signal(&f).unwrap();
        assert_eq!(s.version, 5);
        assert!(s.gsm.is_none());
        let lte = s.lte.unwrap();
        assert_eq!(lte.signal_strength, 27);
        assert_eq!(lte.rsrp, 83);
        assert_eq!(lte.rsrq, 11);
        assert_eq!(lte.rssnr, 10);
        assert_eq!(lte.cqi_table_index, Some(1));
        assert_eq!(lte.cqi, 11);
        assert_eq!(lte.timing_advance, 2);
    }

    #[test]
    fn lte_v2_has_no_cqi_table_index() {
        let mut f = resp(122, 1 << 2);
        set_val(&mut f, 16, 101);
        let s = parse_signal(&f).unwrap();
        assert_eq!(s.version, 2);
        let lte = s.lte.unwrap();
        assert_eq!(lte.rsrp, 101);
        assert_eq!(lte.cqi_table_index, None);
    }

    #[test]
    fn lte_v1() {
        let mut f = resp(74, 1 << 3);
        set_val(&mut f, 8, 105);
        let s = parse_signal(&f).unwrap();
        assert_eq!(s.version, 1);
        assert_eq!(s.lte.unwrap().rsrp, 105);
    }

    #[test]
    fn unsupported_layout() {
        let f = resp(114, 0);
        assert!(matches!(
            parse_signal(&f),
            Err(SitError::Unsupported { value: 100, .. })
        ));
    }
}
