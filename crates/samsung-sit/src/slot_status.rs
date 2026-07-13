//! SIM physical-slot inventory: `GET_SIM_SLOT_STATUS` (0x024d) response and
//! `SIM_SLOT_STATUS_CHANGED` (0x024e) indication.
//!
//! The record array always holds 4 physical-slot records; a count byte says how
//! many are valid, and the array's total length selects the modern (105 B, MEP
//! port-aware) or legacy (65 B) record layout. Each record is a dense sequence
//! with length-prefixed ATR/EID/ICCID -- a natural binrw derive.

use binrw::BinRead;

use crate::{
    binrw_err, expect_message, msg_id, msg_type, SitError, HEADER_SIZE, MAX_PORTS, MAX_SLOTS,
    STATUS_SIZE,
};

/// One port within a physical SIM slot (modern MEP layout; legacy slots have a
/// single port). `iccid` holds only the valid BCD bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimPort {
    pub iccid: Vec<u8>,
    /// Logical SIT stack this port is mapped to; `0xff` means unmapped.
    pub logical_slot_id: u8,
    /// `1` when the port is active.
    pub state: u8,
}

/// One physical UICC/eUICC slot. `atr`/`eid` hold only their valid bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimSlot {
    pub card_state: u8,
    pub atr: Vec<u8>,
    pub eid: Vec<u8>,
    pub ports: Vec<SimPort>,
}

/// The decoded physical-slot inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimSlotStatus {
    pub legacy: bool,
    pub slots: Vec<SimSlot>,
}

// ---- wire records ----

#[derive(BinRead)]
struct ModernPort {
    iccid_len: u8,
    iccid: [u8; 10],
    logical_slot_id: u8,
    state: u8,
}

#[derive(BinRead)]
struct ModernSlot {
    card_state: u8,
    atr_len: u8,
    atr: [u8; 33],
    eid_len: u8,
    eid: [u8; 16],
    port_count: u8,
    ports: [ModernPort; 4],
}

#[derive(BinRead)]
struct LegacySlot {
    card_state: u8,
    state: u8,
    atr_len: u8,
    atr: [u8; 33],
    logical_slot_id: u8,
    iccid_len: u8,
    iccid: [u8; 10],
    eid_len: u8,
    eid: [u8; 16],
}

/// Copy the first `len` bytes of a fixed wire slot, rejecting an over-long len.
/// The array size `N` *is* the field maximum (ATR 33, EID 16, ICCID 10).
fn valid_slice<const N: usize>(
    buf: &[u8; N],
    len: u8,
    field: &'static str,
) -> Result<Vec<u8>, SitError> {
    let n = len as usize;
    if n > N {
        return Err(SitError::FieldTooLong(field));
    }
    Ok(buf[..n].to_vec())
}

struct Framing<'a> {
    legacy: bool,
    slot_count: usize,
    records: &'a [u8],
}

fn frame_slot_status(frame: &[u8]) -> Result<Framing<'_>, SitError> {
    let hdr = expect_message(
        frame,
        &[
            (msg_id::GET_SIM_SLOT_STATUS, msg_type::RESPONSE),
            (msg_id::SIM_SLOT_STATUS_CHANGED, msg_type::INDICATION),
        ],
    )?;
    let is_response = hdr.msg_type == msg_type::RESPONSE;

    let payload = frame.get(HEADER_SIZE..).ok_or(SitError::Truncated)?;
    let prefix = if is_response { STATUS_SIZE } else { 0 };

    let slot_count = *payload.get(prefix).ok_or(SitError::Truncated)? as usize;
    if slot_count > MAX_SLOTS {
        return Err(SitError::TooManySlots(slot_count as u8));
    }

    let records = payload.get(prefix + 1..).ok_or(SitError::Truncated)?;
    let legacy = match records.len() {
        n if n == MAX_SLOTS * 105 => false,
        n if n == MAX_SLOTS * 65 => true,
        n => {
            return Err(SitError::Unsupported {
                what: "slot-status layout size",
                value: n,
            })
        }
    };

    Ok(Framing {
        legacy,
        slot_count,
        records,
    })
}

/// Parse a physical-slot inventory (0x024d response / 0x024e indication).
pub fn parse_sim_slot_status(frame: &[u8]) -> Result<SimSlotStatus, SitError> {
    let f = frame_slot_status(frame)?;
    let mut cur = binrw::io::Cursor::new(f.records);
    let mut slots = Vec::with_capacity(f.slot_count);

    for _ in 0..f.slot_count {
        if f.legacy {
            let w = LegacySlot::read_le(&mut cur).map_err(binrw_err)?;
            slots.push(SimSlot {
                card_state: w.card_state,
                atr: valid_slice(&w.atr, w.atr_len, "atr")?,
                eid: valid_slice(&w.eid, w.eid_len, "eid")?,
                ports: vec![SimPort {
                    iccid: valid_slice(&w.iccid, w.iccid_len, "iccid")?,
                    logical_slot_id: w.logical_slot_id,
                    state: w.state,
                }],
            });
        } else {
            let w = ModernSlot::read_le(&mut cur).map_err(binrw_err)?;
            if w.port_count as usize > MAX_PORTS {
                return Err(SitError::FieldTooLong("port_count"));
            }
            let ports = w.ports[..w.port_count as usize]
                .iter()
                .map(|p| {
                    Ok(SimPort {
                        iccid: valid_slice(&p.iccid, p.iccid_len, "iccid")?,
                        logical_slot_id: p.logical_slot_id,
                        state: p.state,
                    })
                })
                .collect::<Result<Vec<_>, SitError>>()?;
            slots.push(SimSlot {
                card_state: w.card_state,
                atr: valid_slice(&w.atr, w.atr_len, "atr")?,
                eid: valid_slice(&w.eid, w.eid_len, "eid")?,
                ports,
            });
        }
    }

    Ok(SimSlotStatus {
        legacy: f.legacy,
        slots,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_le16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    // Synthetic EID / ICCID bytes -- only round-tripped, never decoded here.
    const EID: [u8; 16] = [
        0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67,
        0x89,
    ];
    const ICCID: [u8; 10] = [0x12, 0x34, 0x56, 0x78, 0x90, 0xab, 0xcd, 0xef, 0x12, 0x34];

    // The canonical modern-layout indication frame.
    fn modern_indication() -> [u8; 429] {
        let mut ind = [0u8; 429];
        ind[0] = msg_type::INDICATION;
        set_le16(&mut ind, 2, msg_id::SIM_SLOT_STATUS_CHANGED);
        set_le16(&mut ind, 4, 429);
        ind[8] = 2;

        let s0 = 9;
        ind[s0] = 1;
        ind[s0 + 1] = 2;
        ind[s0 + 2] = 0x3b;
        ind[s0 + 3] = 0x9f;
        ind[s0 + 35] = EID.len() as u8;
        ind[s0 + 36..s0 + 36 + 16].copy_from_slice(&EID);
        ind[s0 + 52] = 2;
        ind[s0 + 53 + 11] = 0xff;
        ind[s0 + 66 + 11] = 0xff;

        let s1 = 9 + 105;
        ind[s1] = 1;
        ind[s1 + 1] = 1;
        ind[s1 + 2] = 0x3b;
        ind[s1 + 52] = 1;
        ind[s1 + 53] = ICCID.len() as u8;
        ind[s1 + 54..s1 + 54 + 10].copy_from_slice(&ICCID);
        ind[s1 + 53 + 12] = 1;
        ind
    }

    #[test]
    fn modern_indication_decodes() {
        let s = parse_sim_slot_status(&modern_indication()).unwrap();
        assert!(!s.legacy);
        assert_eq!(s.slots.len(), 2);
        assert_eq!(s.slots[0].eid, EID);
        assert_eq!(s.slots[0].ports.len(), 2);
        assert_eq!(s.slots[0].ports[0].logical_slot_id, 0xff);
        assert_eq!(s.slots[1].ports.len(), 1);
        assert_eq!(s.slots[1].ports[0].logical_slot_id, 0);
        assert_eq!(s.slots[1].ports[0].state, 1);
        assert_eq!(s.slots[1].ports[0].iccid, ICCID);
    }

    #[test]
    fn response_prefix_is_stripped_and_overcount_rejected() {
        let ind = modern_indication();
        let mut resp = [0u8; 433];
        resp[0] = msg_type::RESPONSE;
        set_le16(&mut resp, 2, msg_id::GET_SIM_SLOT_STATUS);
        set_le16(&mut resp, 4, 433);
        set_le16(&mut resp, 6, 7);
        resp[12] = ind[8];
        resp[13..13 + (429 - 9)].copy_from_slice(&ind[9..429]);

        let s = parse_sim_slot_status(&resp).unwrap();
        assert_eq!(s.slots[1].ports[0].logical_slot_id, 0);

        resp[12] = (MAX_SLOTS + 1) as u8;
        assert!(matches!(
            parse_sim_slot_status(&resp),
            Err(SitError::TooManySlots(5))
        ));
    }

    #[test]
    fn legacy_indication_decodes() {
        let mut leg = [0u8; 269];
        leg[0] = msg_type::INDICATION;
        set_le16(&mut leg, 2, msg_id::SIM_SLOT_STATUS_CHANGED);
        set_le16(&mut leg, 4, 269);
        leg[8] = 2;

        let s0 = 9;
        leg[s0] = 1;
        leg[s0 + 2] = 1;
        leg[s0 + 3] = 0x3b;
        leg[s0 + 36] = 0xff;
        leg[s0 + 48] = EID.len() as u8;
        leg[s0 + 49..s0 + 49 + 16].copy_from_slice(&EID);

        let s1 = 9 + 65;
        leg[s1] = 1;
        leg[s1 + 1] = 1;
        leg[s1 + 36] = 0;
        leg[s1 + 37] = ICCID.len() as u8;
        leg[s1 + 38..s1 + 38 + 10].copy_from_slice(&ICCID);

        let s = parse_sim_slot_status(&leg).unwrap();
        assert!(s.legacy);
        assert_eq!(s.slots.len(), 2);
        assert_eq!(s.slots[1].ports[0].logical_slot_id, 0);
        assert_eq!(s.slots[1].ports[0].state, 1);
    }
}
