//! Data-call decode: `SETUP_DATA_CALL` (0x0600) response and
//! `DATA_CALL_LIST_CHANGED` (0x0604) indication.
//!
//! Wire layout reverse-engineered from `GetDataCallFromDataCallList_v11` in
//! `vendor.radio.protocol.sit.stream.so`. Both messages carry the same
//! **dense, fixed-layout** 132-byte (`0x84`) per-call item -- every field is at
//! a constant offset -- so it reads as a plain sequential struct with no seeks.
//! The three `*_type` bytes are a PDP-family *hint* (1=v4, 2=v6, 3=v4v6);
//! per-address presence is gated on non-zero bytes, not on them -- the CP sends
//! e.g. `gw_type=3` with an all-zero gateway when there is none. Only the item's
//! base offset differs: `0x0c` for the response (8-byte header + 4-byte status)
//! and `0x09` for the indication (header + a 1-byte call count).
//!
//! All v4/v6/DNS offsets are confirmed against captured v4, v6-only and
//! dual-stack responses (see docs/subsystems/modem/reference/sit-protocol.md); the LP-retry / AMBR /
//! QoS extensions past byte 132 (sized by `DetermineDCTypeBySize`) remain
//! unmodeled.
//!
//! The two regions at `+0x43` and `+0x4f` were long read as a gateway, because
//! they are always zero on an ordinary APN and the CP reports no next hop. They
//! are the **P-CSCF list**: on an `ims` PDN they carry the three SIP proxy
//! addresses the network sent in the PCO, which is exactly the set Android turns
//! around and hands back to the CP in AIMS `ADD_PDN_INFO`. Three slots per
//! family, and this is where IMS registration gets its proxies from.

use std::net::{Ipv4Addr, Ipv6Addr};

use binrw::BinRead;

use crate::{
    binrw_err, expect_message, expect_ok_response, msg_id, msg_type, SitError, SitHeader,
    HEADER_SIZE, STATUS_SIZE,
};

/// An address slot that reserves room for both families; the CP fills v4, v6, or
/// both according to the slot's PDP type.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct IpPair {
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
}

/// The SIP proxies a PDN was granted, as many as the CP filled in. Empty on an
/// ordinary APN; an `ims` PDN comes back with the network's P-CSCF set.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Pcscf {
    pub v4: Vec<Ipv4Addr>,
    pub v6: Vec<Ipv6Addr>,
}

/// A decoded data call. Idiomatic Rust; the FFI crate reshapes it for C callers
/// at the boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataCall {
    pub cause: u16,
    pub cid: u8,
    pub active: bool,
    pub address: IpPair,
    pub dns: [IpPair; 2],
    pub pcscf: Pcscf,
    pub mtu: u32,
}

/// The 132-byte v11 base item (offsets are item-relative; add `0x0c` for the
/// frame offset). Dense -- binrw reads it field by field.
#[derive(BinRead)]
#[br(little)]
struct DataCallItem {
    cause: u16,        // +0x00
    cid: u8,           // +0x02
    active: u8,        // +0x03  wire 1<->2 vs RIL; nonzero = up
    _addr_type: u8,    // +0x04  PDP type hint; presence is byte-gated, not this
    ipv4: [u8; 4],     // +0x05
    ipv6: [u8; 16],    // +0x09
    _dns_type: u8,     // +0x19
    dns1_v4: [u8; 4],  // +0x1a
    dns1_v6: [u8; 16], // +0x1e
    dns2_v4: [u8; 4],  // +0x2e
    dns2_v6: [u8; 16],  // +0x32
    _pcscf_type: u8,    // +0x42
    pcscf_v4: [u8; 12], // +0x43  three IPv4 P-CSCF slots
    pcscf_v6: [u8; 48], // +0x4f  three IPv6 P-CSCF slots
    mtu: u32,           // +0x7f
    _flag: u8,          // +0x83  end of the 132-byte base
}

/// Build an [`IpPair`], treating an all-zero slot as absent: presence is gated
/// on the address bytes, not the layout's `*_type` bytes (see the module docs).
fn pair(v4: [u8; 4], v6: [u8; 16]) -> IpPair {
    IpPair {
        v4: (v4 != [0u8; 4]).then(|| Ipv4Addr::from(v4)),
        v6: (v6 != [0u8; 16]).then(|| Ipv6Addr::from(v6)),
    }
}

/// Collect the filled slots of a fixed address region, in wire order. Unused
/// slots are zero, and a slot the CP left empty is not an address of all zeros.
fn slots<const N: usize, A: From<[u8; N]>>(region: &[u8]) -> Vec<A> {
    region
        .chunks_exact(N)
        .filter(|s| s.iter().any(|&b| b != 0))
        .map(|s| A::from(<[u8; N]>::try_from(s).unwrap()))
        .collect()
}

fn item_to_call(it: DataCallItem) -> DataCall {
    DataCall {
        cause: it.cause,
        cid: it.cid,
        active: it.active != 0,
        address: pair(it.ipv4, it.ipv6),
        dns: [pair(it.dns1_v4, it.dns1_v6), pair(it.dns2_v4, it.dns2_v6)],
        pcscf: Pcscf {
            v4: slots::<4, Ipv4Addr>(&it.pcscf_v4),
            v6: slots::<16, Ipv6Addr>(&it.pcscf_v6),
        },
        mtu: it.mtu,
    }
}

/// A `DATA_CALL_LIST_CHANGED` indication whose count is zero: no active call.
fn empty_data_call() -> DataCall {
    DataCall {
        cause: 0,
        cid: 0,
        active: false,
        address: IpPair::default(),
        dns: [IpPair::default(), IpPair::default()],
        pcscf: Pcscf::default(),
        mtu: 0,
    }
}

/// The dense base item is 132 bytes; a per-call record is at least this large.
const ITEM_BASE: usize = 132;

fn decode_item(bytes: &[u8]) -> Result<DataCall, SitError> {
    let it = DataCallItem::read(&mut binrw::io::Cursor::new(bytes)).map_err(binrw_err)?;
    Ok(item_to_call(it))
}

/// Parse every data call from a `SETUP_DATA_CALL` (0x0600) response or a
/// `DATA_CALL_LIST_CHANGED` (0x0604) indication. The response carries a single
/// call; the indication is count-prefixed and may carry several at once (e.g. a
/// default APN alongside an IMS or tethering PDN). All items in one message
/// share a size (`DetermineDCTypeBySize`), so the per-item stride is the record
/// region divided by the count. An empty indication yields an empty list.
pub fn parse_data_call_list(frame: &[u8]) -> Result<Vec<DataCall>, SitError> {
    let hdr = SitHeader::parse(frame)?;
    match hdr.id {
        msg_id::SETUP_DATA_CALL => {
            expect_ok_response(frame, msg_id::SETUP_DATA_CALL)?;
            let item = frame
                .get(HEADER_SIZE + STATUS_SIZE..)
                .ok_or(SitError::Truncated)?;
            Ok(vec![decode_item(item)?])
        }
        msg_id::DATA_CALL_LIST_CHANGED => {
            expect_message(
                frame,
                &[(msg_id::DATA_CALL_LIST_CHANGED, msg_type::INDICATION)],
            )?;
            let count = *frame.get(HEADER_SIZE).ok_or(SitError::Truncated)? as usize;
            let items = frame.get(HEADER_SIZE + 1..).ok_or(SitError::Truncated)?;
            if count == 0 {
                return Ok(Vec::new());
            }
            let stride = items.len() / count;
            if stride < ITEM_BASE {
                return Err(SitError::Malformed("data-call list item stride"));
            }
            (0..count)
                .map(|i| decode_item(items.get(i * stride..).ok_or(SitError::Truncated)?))
                .collect()
        }
        got => Err(SitError::UnexpectedMessage {
            want: msg_id::SETUP_DATA_CALL,
            got,
        }),
    }
}

/// Parse a single data call -- the first (default) call of a
/// `SETUP_DATA_CALL`/`DATA_CALL_LIST_CHANGED` message, or an inactive placeholder
/// for an empty list. For the full list use [`parse_data_call_list`].
pub fn parse_data_call(frame: &[u8]) -> Result<DataCall, SitError> {
    Ok(parse_data_call_list(frame)?
        .into_iter()
        .next()
        .unwrap_or_else(empty_data_call))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Frame built to the RE'd layout (item at frame+0x0c). Offsets in comments
    // are absolute frame offsets.
    fn base_frame() -> [u8; 304] {
        let mut f = [0u8; 304];
        f[..8].copy_from_slice(&[1, 0, 0, 6, 0x30, 0x01, 1, 0]); // RESPONSE 0x0600, len 304
        f[14] = 1; // cid
        f[15] = 1; // active
        f
    }

    #[test]
    fn ipv4_only_pdp() {
        let mut f = base_frame();
        f[16] = 1; // addr_type = v4
        f[17..21].copy_from_slice(&[10, 20, 30, 40]); // ipv4
        f[37] = 1; // dns_type = v4
        f[38..42].copy_from_slice(&[8, 8, 8, 8]); // dns1 v4
        f[58..62].copy_from_slice(&[1, 1, 1, 1]); // dns2 v4
        f[78] = 1; // pcscf_type = v4
        f[79..83].copy_from_slice(&[192, 168, 1, 1]); // P-CSCF v4 slot 0
        f[139..143].copy_from_slice(&1500u32.to_le_bytes()); // mtu

        let dc = parse_data_call(&f).unwrap();
        assert_eq!(dc.cid, 1);
        assert!(dc.active);
        assert_eq!(dc.address.v4, Some(Ipv4Addr::new(10, 20, 30, 40)));
        assert_eq!(dc.address.v6, None);
        assert_eq!(dc.dns[0].v4, Some(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(dc.dns[1].v4, Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert_eq!(dc.dns[0].v6, None);
        assert_eq!(dc.pcscf.v4, [Ipv4Addr::new(192, 168, 1, 1)]);
        assert_eq!(dc.mtu, 1500);
    }

    #[test]
    fn ipv4v6_pdp_decodes_both_families() {
        let v6a = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
        let v6dns = Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888);

        let mut f = base_frame();
        f[16] = 3; // addr_type = v4v6
        f[17..21].copy_from_slice(&[10, 20, 30, 40]);
        f[21..37].copy_from_slice(&v6a.octets());
        f[37] = 3; // dns_type = v4v6
        f[38..42].copy_from_slice(&[8, 8, 8, 8]);
        f[42..58].copy_from_slice(&v6dns.octets());
        f[58..62].copy_from_slice(&[1, 1, 1, 1]);
        f[78] = 2; // pcscf_type = v6 only
        f[91..107].copy_from_slice(&v6a.octets());
        f[139..143].copy_from_slice(&1428u32.to_le_bytes());

        let dc = parse_data_call(&f).unwrap();
        assert_eq!(dc.address.v4, Some(Ipv4Addr::new(10, 20, 30, 40)));
        assert_eq!(dc.address.v6, Some(v6a));
        assert_eq!(dc.dns[0].v4, Some(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(dc.dns[0].v6, Some(v6dns));
        assert_eq!(dc.dns[1].v4, Some(Ipv4Addr::new(1, 1, 1, 1)));
        assert!(dc.pcscf.v4.is_empty());
        assert_eq!(dc.pcscf.v6, [v6a]);
        assert_eq!(dc.mtu, 1428);
    }

    // Mirrors a real dual-stack `internet` response: dns2 carries a v6 slot at
    // frame 0x3e, and pcscf_type=3 accompanies an all-zero P-CSCF region -- so
    // presence is byte-gated, not type-gated. (Synthetic documentation
    // addresses.)
    #[test]
    fn pcscf_absent_when_zero_despite_type() {
        let dns2_v6 = Ipv6Addr::new(0x2001, 0xdb8, 0x3018, 0x40ff, 0, 0, 0, 0xbbbb);
        let mut f = base_frame();
        f[16] = 3; // addr_type = v4v6
        f[17..21].copy_from_slice(&[10, 20, 30, 40]);
        f[21..37].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1).octets());
        f[37] = 3; // dns_type = v4v6
        f[58..62].copy_from_slice(&[9, 9, 9, 9]); // dns2 v4
        f[62..78].copy_from_slice(&dns2_v6.octets()); // dns2 v6 @ 0x3e
        f[78] = 3; // pcscf_type = 3, but the region is left all-zero
        f[139..143].copy_from_slice(&1500u32.to_le_bytes());

        let dc = parse_data_call(&f).unwrap();
        assert_eq!(dc.dns[1].v4, Some(Ipv4Addr::new(9, 9, 9, 9)));
        assert_eq!(dc.dns[1].v6, Some(dns2_v6));
        assert_eq!(dc.pcscf, Pcscf::default()); // absent despite pcscf_type=3
    }

    // The `ims` PDN case this field exists for: three IPv6 proxies, in slots,
    // exactly as captured from o2_de (documentation prefix substituted).
    #[test]
    fn ims_pdn_carries_three_ipv6_proxies() {
        let proxies = [
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0x25fc, 0, 0, 0, 3),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0x22fe, 0, 0, 0, 3),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0x203, 0, 0, 0, 3),
        ];
        let mut f = base_frame();
        f[16] = 2; // addr_type = v6
        f[21..37].copy_from_slice(&Ipv6Addr::new(0x2001, 0xdb8, 0x5b69, 0, 0, 0, 0, 1).octets());
        f[78] = 2; // pcscf_type = v6
        for (i, p) in proxies.iter().enumerate() {
            f[91 + i * 16..107 + i * 16].copy_from_slice(&p.octets());
        }

        let dc = parse_data_call(&f).unwrap();
        assert!(dc.pcscf.v4.is_empty());
        assert_eq!(dc.pcscf.v6, proxies);
    }

    #[test]
    fn rejects_cp_error_status() {
        let mut f = base_frame();
        f[10] = 2; // GENERIC_FAILURE, the shape a refused request comes back in
        assert!(matches!(parse_data_call(&f), Err(SitError::CpStatus(2))));
    }

    #[test]
    fn list_changed_indication_decodes_item_at_frame_9() {
        // 0x0604 indication: header + count(1) + dense item at frame+9.
        let mut f = [0u8; 300];
        f[..8].copy_from_slice(&[2, 0, 0x04, 0x06, 0x2c, 0x01, 0, 0]); // INDICATION 0x0604
        f[8] = 1; // count = 1 active call
        f[11] = 2; // cid  (item+0x02 = frame+9+2)
        f[12] = 1; // active  (item+0x03)
        f[13] = 1; // addr_type = v4  (item+0x04)
        f[14..18].copy_from_slice(&[100, 64, 0, 5]); // ipv4 (item+0x05 = frame+14)
        f[136..140].copy_from_slice(&1500u32.to_le_bytes()); // mtu (item+0x7f = frame+136)

        let dc = parse_data_call(&f).unwrap();
        assert_eq!(dc.cid, 2);
        assert!(dc.active);
        assert_eq!(dc.address.v4, Some(Ipv4Addr::new(100, 64, 0, 5)));
        assert_eq!(dc.mtu, 1500);
    }

    #[test]
    fn list_changed_empty_is_an_inactive_call() {
        let f = [2, 0, 0x04, 0x06, 9, 0, 0, 0, 0]; // 0x0604, count = 0
        let dc = parse_data_call(&f).unwrap();
        assert!(!dc.active);
        assert_eq!(dc.cid, 0);
        assert_eq!(dc.address.v4, None);
        assert!(parse_data_call_list(&f).unwrap().is_empty());
    }

    #[test]
    fn list_changed_two_calls_decode_by_stride() {
        // count=2 (e.g. default + IMS/tethering); items are back-to-back at the
        // per-item stride = record_region / count. Synthetic private addresses.
        const STRIDE: usize = 132; // base item, no extensions
        let total = 9 + 2 * STRIDE;
        let mut f = vec![0u8; total];
        f[..8].copy_from_slice(&[2, 0, 0x04, 0x06, 0, 0, 0, 0]); // 0x0604 indication
        f[4..6].copy_from_slice(&(total as u16).to_le_bytes());
        f[8] = 2; // count

        for (i, (cid, last, mtu)) in [(2u8, 2u8, 1500u32), (3, 3, 1428)].iter().enumerate() {
            let it = 9 + i * STRIDE;
            f[it + 0x02] = *cid;
            f[it + 0x03] = 1; // active
            f[it + 0x04] = 1; // addr_type v4
            f[it + 0x05..it + 0x09].copy_from_slice(&[10, 0, 0, *last]);
            f[it + 0x7f..it + 0x83].copy_from_slice(&mtu.to_le_bytes());
        }

        let calls = parse_data_call_list(&f).unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].cid, 2);
        assert_eq!(calls[0].address.v4, Some(Ipv4Addr::new(10, 0, 0, 2)));
        assert_eq!(calls[0].mtu, 1500);
        assert_eq!(calls[1].cid, 3);
        assert_eq!(calls[1].address.v4, Some(Ipv4Addr::new(10, 0, 0, 3)));
        assert_eq!(calls[1].mtu, 1428);

        // The single-call accessor still returns the first (default) call.
        assert_eq!(parse_data_call(&f).unwrap().cid, 2);
    }
}
