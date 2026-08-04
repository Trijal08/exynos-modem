// SPDX-License-Identifier: GPL-2.0-or-later
//
//! `ADD_PDN_INFO` (0x0d08) -- tell the CP's IMS stack which PDN to register
//! over, and through which proxies.
//!
//! This is the message that makes an `ims` context usable. The CP activates the
//! PDN itself and reports the result over SIT, but its IMS stack does not read
//! that back: the AP hands the address and the P-CSCF list to it here, which is
//! why the capture always shows this frame within ~200 ms of the `ims`
//! `SETUP_DATA_CALL` response and the registration ~700 ms after that.
//!
//! Layout from `RilReqAddPdnInfo.getBytes()` in `ShannonIms.apk`, little-endian
//! throughout, and pinned against the captured 723-byte frames: the fixed part
//! decodes to exactly 223 bytes with three IPv6 proxies, and the trailing
//! 488 bytes are the remains of the fixed 500-byte additional-field buffer the
//! vendor always writes in full.
//!
//! Only the cellular shape is modelled. `ims_net_type == 2` is Wi-Fi calling and
//! moves four blocks around (last access network, two timestamps, TAC, cell id,
//! MCC/MNC, country, MTU, and four extra TLVs); building that needs a VoWiFi
//! capture we do not have.

use std::net::{Ipv4Addr, Ipv6Addr};

use samsung_sit::SitError;

use crate::{frame, msg_id};

/// `PCSCF_ADDRESSES_NUM_MAX` in the vendor builder.
const PCSCF_MAX: usize = 8;
/// `getAdditionalField()` returns a fixed 500-byte buffer and the writer emits
/// all of it, so every cellular frame is the same size regardless of content.
const ADDITIONAL_BUF: usize = 500;
/// Cellular. The other value, 2, is Wi-Fi and is not modelled here.
const IMS_NET_TYPE_CELLULAR: u8 = 1;

/// What a PDN is for, in `ApnNetType`'s `mApnCategory` numbering -- the value
/// the CP echoes back in its response and the one `ApnNetType.getEnum` matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ApnCategory {
    Internet = 0,
    Emergency = 1,
    Ims = 2,
    RcsInternet = 3,
}

/// The PDN as the IMS stack needs to see it.
///
/// [`PdnInfo::for_ims`] fills in the constants the capture shows and leaves the
/// caller only the fields that come from their own data call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdnInfo {
    pub category: ApnCategory,
    /// Address families granted, in the CP's own numbering (1 v4, 2 v6, 3 both)
    /// -- i.e. the `addr_type` the data-call response came back with, not what
    /// was asked for.
    pub ip_type: u8,
    pub address_v4: Ipv4Addr,
    pub address_v6: Ipv6Addr,
    /// SIP proxies, straight from the data call's P-CSCF slots.
    pub pcscf_v4: Vec<Ipv4Addr>,
    pub pcscf_v6: Vec<Ipv6Addr>,
    pub dns_v4: [Ipv4Addr; 2],
    pub dns_v6: [Ipv6Addr; 2],
    /// `mHdInternetEnabled`. Named for a boolean but 17 in every captured
    /// frame, so it is passed through as the byte it is rather than guessed at.
    pub hd_internet: u8,
    pub operator_id: u8,
    pub reg_style: u8,
    /// 1 when this context has just come up, which is the only case captured.
    pub pdn_new: u8,
    pub require_volte_auto_config: u8,
    pub require_rcs_auto_config: u8,
    pub offering_type: u16,
    pub reg_type: u8,
    pub init_type: u8,
    pub sip_delegate_capability: u64,
}

impl PdnInfo {
    /// An IMS PDN, with every constant set to what the capture sends.
    ///
    /// The unexplained values -- `hd_internet` 17, `offering_type` 51 -- are
    /// carried over deliberately: they are stable across all ten captured
    /// frames and across both SIMs, so a replay that changes them would be
    /// testing two things at once.
    pub fn for_ims(address_v6: Ipv6Addr, pcscf_v6: Vec<Ipv6Addr>) -> Self {
        PdnInfo {
            category: ApnCategory::Ims,
            ip_type: 2,
            address_v4: Ipv4Addr::UNSPECIFIED,
            address_v6,
            pcscf_v4: Vec::new(),
            pcscf_v6,
            dns_v4: [Ipv4Addr::UNSPECIFIED; 2],
            dns_v6: [Ipv6Addr::UNSPECIFIED; 2],
            hd_internet: 17,
            operator_id: 0,
            reg_style: 0,
            pdn_new: 1,
            require_volte_auto_config: 0,
            require_rcs_auto_config: 0,
            offering_type: 51,
            reg_type: 0,
            init_type: 0,
            sip_delegate_capability: 0,
        }
    }

    fn encode(&self) -> Result<Vec<u8>, SitError> {
        if self.pcscf_v4.len() > PCSCF_MAX || self.pcscf_v6.len() > PCSCF_MAX {
            return Err(SitError::ArgTooLong("P-CSCF list"));
        }
        let mut p = Vec::with_capacity(700);
        p.push(self.category as u8);
        p.push(self.ip_type);
        p.extend_from_slice(&self.address_v4.octets());
        p.extend_from_slice(&self.address_v6.octets());
        p.push(self.hd_internet);
        p.push(self.operator_id);
        p.push(self.reg_style);
        p.push(self.pdn_new);
        p.push(self.require_volte_auto_config);
        p.push(self.require_rcs_auto_config);
        p.extend_from_slice(&self.offering_type.to_le_bytes());
        p.push(self.reg_type);
        p.push(self.init_type);
        p.push(IMS_NET_TYPE_CELLULAR);
        p.extend_from_slice(&[0u8; 6]); // Wi-Fi MAC, absent on cellular

        p.push(self.pcscf_v4.len() as u8);
        for a in &self.pcscf_v4 {
            p.extend_from_slice(&a.octets());
        }
        p.push(self.pcscf_v6.len() as u8);
        for a in &self.pcscf_v6 {
            p.extend_from_slice(&a.octets());
        }

        p.extend_from_slice(&self.dns_v4[0].octets());
        p.extend_from_slice(&self.dns_v6[0].octets());
        p.extend_from_slice(&self.dns_v4[1].octets());
        p.extend_from_slice(&self.dns_v6[1].octets());

        // The Wi-Fi block: last access network, its timestamp, a second
        // timestamp, TAC and cell id. Zeroed on cellular, as the vendor does.
        p.extend_from_slice(&[0u8; 23]);
        p.extend_from_slice(&0u32.to_le_bytes()); // remaining emergency reg timer
                                                  // MCC/MNC, country code and MTU: also Wi-Fi-only.
        p.extend_from_slice(&[0u8; 10]);

        p.extend_from_slice(&0u32.to_le_bytes()); // RCS capability mask
        p.extend_from_slice(&0u16.to_le_bytes()); // vendor-specific capability mask
        p.extend_from_slice(&0u32.to_le_bytes()); // extended RCS capability mask
        p.push(0); // VoWiFi MDN/E911 address id length
        p.extend_from_slice(&[0u8; 32]);

        // One TLV -- the SIP delegate capability -- inside a buffer that is
        // always written at its full length.
        let mut additional = Vec::with_capacity(ADDITIONAL_BUF);
        additional.extend_from_slice(&1u16.to_le_bytes()); // tag
        additional.extend_from_slice(&8u16.to_le_bytes()); // length
        additional.extend_from_slice(&self.sip_delegate_capability.to_le_bytes());
        let used = additional.len() as u16;
        additional.resize(ADDITIONAL_BUF, 0);
        p.extend_from_slice(&used.to_le_bytes());
        p.extend_from_slice(&additional);
        Ok(p)
    }
}

/// Build `ADD_PDN_INFO` (0x0d08).
pub fn build_add_pdn_info(token: u16, info: &PdnInfo) -> Result<Vec<u8>, SitError> {
    Ok(frame(msg_id::ADD_PDN_INFO, token, &info.encode()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proxies() -> Vec<Ipv6Addr> {
        vec![
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0x25fc, 0, 0, 0, 3),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0x22fe, 0, 0, 0, 3),
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0x203, 0, 0, 0, 3),
        ]
    }

    /// The captured frame is 723 bytes with three IPv6 proxies and none in v4.
    /// Getting that exact size back is the whole-layout check: every field
    /// before the padding has to be the right width for it to land.
    #[test]
    fn an_ims_pdn_is_the_captured_frame_size() {
        let info = PdnInfo::for_ims(Ipv6Addr::new(0x2001, 0xdb8, 0x5b69, 0, 0, 0, 0, 1), proxies());
        let f = build_add_pdn_info(1, &info).unwrap();
        assert_eq!(f.len(), 723);
    }

    /// Field-by-field against the captured bytes, at frame offsets.
    #[test]
    fn the_fixed_fields_match_the_capture() {
        let addr = Ipv6Addr::new(0x2001, 0xdb8, 0x5b69, 0, 0, 0, 0, 1);
        let info = PdnInfo::for_ims(addr, proxies());
        let f = build_add_pdn_info(1, &info).unwrap();

        assert_eq!(&f[8..12], &[0, 0, 0, 0]); // reserved word
        assert_eq!(f[12], ApnCategory::Ims as u8);
        assert_eq!(f[13], 2); // granted family: v6
        assert_eq!(&f[14..18], &[0, 0, 0, 0]); // no v4 address
        assert_eq!(&f[18..34], &addr.octets());
        assert_eq!(f[34], 17); // hd_internet, as captured
        assert_eq!(f[40], 51); // offering_type low byte
        assert_eq!(f[44], 1); // ims_net_type = cellular
        assert_eq!(&f[45..51], &[0u8; 6]); // no Wi-Fi MAC
        assert_eq!(f[51], 0); // no v4 proxies
        assert_eq!(f[52], 3); // three v6 proxies
        // 0x35 is where the capture's first proxy sits, which is what makes
        // this an offset check rather than a restatement of the encoder.
        assert_eq!(&f[0x35..0x45], &proxies()[0].octets());
        assert_eq!(&f[85..101], &proxies()[2].octets());
    }

    /// The vendor caps the list at eight; a longer one would silently write
    /// past what the CP reads.
    #[test]
    fn too_many_proxies_is_an_error() {
        let mut info = PdnInfo::for_ims(Ipv6Addr::LOCALHOST, Vec::new());
        info.pcscf_v6 = vec![Ipv6Addr::LOCALHOST; 9];
        assert!(build_add_pdn_info(1, &info).is_err());
    }
}
