//! Request builders -- one per SIT request id. Bodies are reverse-engineered
//! from the downstream RIL and pinned against captured frames.

use crate::{frame_header, msg_id, RadioState, SitError, MAX_APN_LEN, MAX_SLOTS, SHA1_LEN};

/// A logical-stack -> physical-slot/port mapping entry for `0x0250`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LogicalSlotMapping {
    pub physical_slot_id: u8,
    pub port_id: u8,
}

/// PDP type of a context: which address families the AP asks the network for.
///
/// The numbering is the RIL's own `GetPdpType()`, which maps the APN's protocol
/// string: `IP` (or empty) to 1, `IPV6` to 2, `IPV4V6` to 3 and `NON-IP` to 5.
/// Only the three IP ones are modelled; the same value reaches the CP in
/// `SETUP_DATA_CALL`, `SET_INITIAL_ATTACH_APN` and `SET_DATA_PROFILE`, and the
/// data-call response comes back with its `addr_type` set to what was granted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum PdpType {
    Ipv4 = 1,
    Ipv6 = 2,
    #[default]
    Ipv4v6 = 3,
}

fn le32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

/// Copy an APN into a NUL-padded fixed field, with the CP's length rules.
fn copy_apn(dst: &mut [u8], apn: &str) -> Result<(), SitError> {
    if apn.is_empty() {
        return Err(SitError::ApnRequired);
    }
    let bytes = apn.as_bytes();
    if bytes.len() > MAX_APN_LEN || bytes.len() >= dst.len() {
        return Err(SitError::ArgTooLong("APN"));
    }
    dst[..bytes.len()].copy_from_slice(bytes);
    Ok(())
}

/// A bare query request: 4 reserved zero bytes.
pub fn build_query(id: u16, token: u16) -> Vec<u8> {
    frame_header(id, token, &[0u8; 4])
}

pub fn build_set_radio_power(token: u16, state: RadioState) -> Vec<u8> {
    let mut body = [0u8; 10];
    le32(&mut body, 4, state as u32);
    frame_header(msg_id::SET_RADIO_POWER, token, &body)
}

pub fn build_set_preferred_modem(token: u16, modem_index: u8) -> Vec<u8> {
    let mut body = [0u8; 5];
    body[4] = modem_index;
    frame_header(msg_id::SET_PREFERRED_DATA_MODEM, token, &body)
}

/// `pdp` fills both the profile's protocol (`@0x75`) and its roaming protocol
/// (`@0x76`); the corpus always sets the two together.
pub fn build_set_data_profile(token: u16, apn: &str, pdp: PdpType) -> Result<Vec<u8>, SitError> {
    let mut body = vec![0u8; 238];
    body[4..8].fill(0xff); // profile id: automatic
    copy_apn(&mut body[8..109], apn)?;
    body[109] = pdp as u8;
    body[110] = pdp as u8;
    body[225] = 1;
    body[226] = 7;
    body[227] = 1;
    Ok(frame_header(msg_id::SET_DATA_PROFILE, token, &body))
}

/// `pdp` fills both the attach protocol (`@0xda`) and its roaming counterpart
/// (`@0xf8`).
pub fn build_set_initial_attach_apn(
    token: u16,
    apn: &str,
    pdp: PdpType,
) -> Result<Vec<u8>, SitError> {
    let mut body = vec![0u8; 243];
    body[4] = 1;
    body[5] = 0x0e;
    copy_apn(&mut body[8..210], apn)?;
    body[210] = pdp as u8;
    body[240] = pdp as u8;
    Ok(frame_header(msg_id::SET_INITIAL_ATTACH_APN, token, &body))
}

/// Build a `SETUP_DATA_CALL` (0x0600) request. The 975-byte body is a sparse
/// template with fixed markers and the APN at offset 8, filled imperatively.
/// `pdp` is the requested PDP type at `@0xda`; the CP answers with the family it
/// actually granted, which can be narrower (an IPv4v6 request on an IPv4-only
/// APN comes back `addr_type = 1`).
///
/// The tail from `@0x105` is the traffic-descriptor block that
/// `ProtocolPsBuilder::FillSliceInfo` writes, and leaving it zero is not
/// neutral. `@0x105` is `matchAllRuleAllowed` -- the builder names it in its own
/// log line -- and a zero there tells the CP it may *not* fall back on the
/// catch-all URSP rule. With no attach APN there is nothing else to match, so
/// the CP refuses the call with `MATCH_ALL_RULE_NOT_ALLOWED` (2253) and returns
/// no address at all. All 44 captured downstream requests send 1 here, a
/// `td_mask` of 2 (a DNN follows) and the APN again as that DNN.
pub fn build_setup_data_call(token: u16, apn: &str, pdp: PdpType) -> Result<Vec<u8>, SitError> {
    let mut body = vec![0u8; 975];
    body[4] = 1;
    body[5] = 0x0e;
    copy_apn(&mut body[8..210], apn)?;
    body[210] = pdp as u8;
    body[233] = 7;
    body[234] = 1;
    body[237] = 2;
    body[244..248].fill(0xff);
    body[249..253].fill(0xff);
    body[253] = 1; // @0x105 match_all_rule_allowed
    body[254] = 2; // @0x106 td_mask: a DNN follows
    copy_apn(&mut body[258..359], apn)?; // @0x10a DNN, the APN again
    Ok(frame_header(msg_id::SETUP_DATA_CALL, token, &body))
}

/// Why a data call is being torn down, in the CP's own numbering (`@0x0d`).
///
/// Downstream sends [`Normal`](DeactReason::Normal) for an ordinary teardown.
/// [`PdpReset`](DeactReason::PdpReset) is named in the RIL binary --
/// `PsService::tryDeactPdpOnAbnormalState` logs `"IPv4 is 0000,
/// DEACT_REASON_PDP_RESET"` before passing 2 -- and is what it reaches for when
/// a context is up but broken. That distinction is load-bearing: a context the
/// CP declines to drop for `Normal` (status 2, `GENERIC_FAILURE`) does go down
/// for `PdpReset`, which is the only way to make it renegotiate its address
/// families. HW-confirmed 2026-07-31.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum DeactReason {
    #[default]
    Normal = 0,
    PdpReset = 2,
}

pub fn build_deactivate_data_call(token: u16, cid: u8, reason: DeactReason) -> Vec<u8> {
    let mut body = [0u8; 6];
    body[4] = cid;
    body[5] = reason as u8;
    frame_header(msg_id::DEACTIVATE_DATA_CALL, token, &body)
}

pub fn build_get_data_call_list(token: u16) -> Vec<u8> {
    build_query(msg_id::GET_DATA_CALL_LIST, token)
}

pub fn build_set_fast_dormancy_info(token: u16) -> Vec<u8> {
    frame_header(
        msg_id::SET_FAST_DORMANCY_INFO,
        token,
        &[0, 0, 0, 0, 0x0a, 0x0a, 0x0a, 0x0a],
    )
}

pub fn build_set_indication_filter(token: u16, filter: u32) -> Vec<u8> {
    let mut body = [0u8; 8];
    le32(&mut body, 4, filter);
    frame_header(msg_id::SET_INDICATION_FILTER, token, &body)
}

pub fn build_set_screen_state(token: u16, screen_on: bool) -> Vec<u8> {
    let mut body = [0u8; 8];
    le32(&mut body, 4, screen_on as u32);
    frame_header(msg_id::SET_SCREEN_STATE, token, &body)
}

/// AP system time. `year` is the full year (1900..=2155) and `month` is 1-12;
/// the rest are the usual calendar/clock values. The CP wants *local* time, not
/// UTC -- that is what downstream sends.
///
/// Both the year and the month are rebased on the wire: the year against 1900
/// and the month against zero (`tm`'s convention). A captured downstream frame
/// taken on 2026-07-13 carries `7e 06 0d` for year/month/day, so July is 6.
pub fn build_set_ap_system_time(
    token: u16,
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
) -> Result<Vec<u8>, SitError> {
    if !(1900..=1900 + 0xff).contains(&year) {
        return Err(SitError::ArgOutOfRange("AP system time year"));
    }
    if !(1..=12).contains(&month) {
        return Err(SitError::ArgOutOfRange("AP system time month"));
    }
    let mut body = [0u8; 10];
    body[4] = (year - 1900) as u8;
    body[5] = month - 1;
    body[6] = day;
    body[7] = hour;
    body[8] = minute;
    body[9] = second;
    Ok(frame_header(msg_id::SET_AP_SYSTEM_TIME, token, &body))
}

pub fn build_oem_config(token: u16) -> Vec<u8> {
    // Software-version handshake: ASCII "33" @12, constant in the corpus.
    frame_header(msg_id::OEM_CONFIG, token, &[0, 0, 0, 0, 0x33, 0x33])
}

pub fn build_set_modem_config(token: u16) -> Vec<u8> {
    frame_header(msg_id::SET_MODEM_CONFIG, token, &[0u8; 5])
}

pub fn build_device_info(token: u16, model: &str, build: &str) -> Result<Vec<u8>, SitError> {
    if model.len() > 31 {
        return Err(SitError::ArgTooLong("device model"));
    }
    if build.len() > 95 {
        return Err(SitError::ArgTooLong("device build"));
    }
    let mut body = vec![0u8; 132];
    body[4..4 + model.len()].copy_from_slice(model.as_bytes());
    body[36..36 + build.len()].copy_from_slice(build.as_bytes());
    Ok(frame_header(msg_id::DEVICE_INFO, token, &body))
}

pub fn build_carrier_manifest(
    token: u16,
    directory: &str,
    sha1: &[u8; SHA1_LEN],
) -> Result<Vec<u8>, SitError> {
    let dir = directory.as_bytes();
    if dir.is_empty() || dir.len() > 255 {
        return Err(SitError::ArgOutOfRange("carrier-config directory length"));
    }
    let mut body = vec![0u8; 524];
    le32(&mut body, 4, dir.len() as u32);
    body[8..8 + dir.len()].copy_from_slice(dir);
    le32(&mut body, 264, SHA1_LEN as u32);
    body[268..268 + SHA1_LEN].copy_from_slice(sha1);
    Ok(frame_header(msg_id::CARRIER_CONFIG_MANIFEST, token, &body))
}

pub fn build_set_logical_slot_mapping(
    token: u16,
    mappings: &[LogicalSlotMapping],
) -> Result<Vec<u8>, SitError> {
    if mappings.is_empty() || mappings.len() > MAX_SLOTS {
        return Err(SitError::ArgOutOfRange("slot mapping count"));
    }
    let mut body = [0u8; 13];
    body[4] = mappings.len() as u8;
    for (i, m) in mappings.iter().enumerate() {
        body[5 + 2 * i] = m.physical_slot_id;
        body[6 + 2 * i] = m.port_id;
    }
    Ok(frame_header(msg_id::SET_LOGICAL_SLOT_MAPPING, token, &body))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_requests() {
        let profile = build_set_data_profile(1, "internet", PdpType::Ipv4).unwrap();
        assert_eq!(profile.len(), 246);
        assert_eq!(&profile[16..24], b"internet");
        assert_eq!(profile[12], 0xff);
        assert_eq!(profile[0x75], 1);
        assert_eq!(profile[0xe9], 1);

        let attach = build_set_initial_attach_apn(2, "internet", PdpType::Ipv4).unwrap();
        assert_eq!(attach.len(), 251);
        assert_eq!(&attach[16..24], b"internet");
        assert_eq!(attach[0xda], 1);
        assert_eq!(attach[0xf8], 1);

        let setup = build_setup_data_call(3, "internet", PdpType::Ipv4).unwrap();
        assert_eq!(setup.len(), 983);
        assert_eq!(setup[0xf1], 7);
        assert_eq!(setup[0xfc], 0xff);
        assert_eq!(setup[0x101], 0xff);
        // The traffic descriptor: without these the CP answers 2253.
        assert_eq!(setup[0x105], 1);
        assert_eq!(u32::from_le_bytes(setup[0x106..0x10a].try_into().unwrap()), 2);
        assert_eq!(&setup[0x10a..0x112], b"internet");

        let deact = build_deactivate_data_call(4, 1, DeactReason::Normal);
        assert_eq!(deact.len(), 14);
        assert_eq!(deact[12], 1);

        assert_eq!(build_get_data_call_list(5).len(), 12);

        let fd = build_set_fast_dormancy_info(6);
        assert_eq!(fd.len(), 16);
        assert_eq!(&fd[12..16], &[0x0a, 0x0a, 0x0a, 0x0a]);
    }

    #[test]
    fn config_requests() {
        let info = build_device_info(2, "Pixel 9a", "TEST.BUILD").unwrap();
        assert_eq!(info.len(), 140);
        assert_eq!(&info[12..20], b"Pixel 9a");
        assert_eq!(&info[44..54], b"TEST.BUILD");

        let sha1: [u8; 20] = std::array::from_fn(|i| i as u8);
        let manifest = build_carrier_manifest(3, "/vendor/firmware/carrierconfig", &sha1).unwrap();
        assert_eq!(manifest.len(), 532);
        assert_eq!(manifest[12], 30);
        assert_eq!(manifest[0x110], 20);
        assert_eq!(&manifest[0x114..0x128], &sha1);

        let screen = build_set_screen_state(4, false);
        assert_eq!(screen.len(), 16);
        assert_eq!(screen[2], 0x02);
        assert_eq!(screen[3], 0x09);
        assert_eq!(&screen[12..16], &[0, 0, 0, 0]);
    }

    #[test]
    fn boot_config_requests() {
        // July, which the CP numbers 6.
        let time = build_set_ap_system_time(0x42, 2026, 7, 8, 15, 38, 12).unwrap();
        assert_eq!(
            time,
            &[
                0x00, 0x00, 0x49, 0x09, 0x12, 0x00, 0x42, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7e, 0x06,
                0x08, 0x0f, 0x26, 0x0c
            ]
        );
        assert!(build_set_ap_system_time(0x42, 2026, 0, 8, 15, 38, 12).is_err());
        assert!(build_set_ap_system_time(0x42, 2026, 13, 8, 15, 38, 12).is_err());
        assert_eq!(
            build_oem_config(0x43),
            &[0x00, 0x00, 0x05, 0x46, 0x0e, 0x00, 0x43, 0x00, 0x00, 0x00, 0x00, 0x00, 0x33, 0x33]
        );
        assert_eq!(
            build_set_modem_config(0x44),
            &[0x00, 0x00, 0x3f, 0x09, 0x0d, 0x00, 0x44, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn radio_and_slot_mapping() {
        let power = build_set_radio_power(9, RadioState::On);
        assert_eq!(power.len(), 18);
        assert_eq!(power[12], 2); // On

        let map = build_set_logical_slot_mapping(
            0xa,
            &[LogicalSlotMapping {
                physical_slot_id: 1,
                port_id: 0,
            }],
        )
        .unwrap();
        assert_eq!(map.len(), 21);
        assert_eq!(map[12], 1); // count
        assert_eq!(map[13], 1); // physical slot
        assert_eq!(map[14], 0); // port

        assert_eq!(build_set_preferred_modem(1, 0)[12], 0);
        assert!(matches!(
            build_set_data_profile(1, "", PdpType::Ipv4v6),
            Err(SitError::ApnRequired)
        ));
    }

    /// The PDP type reaches all three data requests, at the offset each uses.
    /// Values are the RIL's own: 1 = IP, 2 = IPV6, 3 = IPV4V6.
    #[test]
    fn pdp_type_selects_the_address_families() {
        for (pdp, want) in [(PdpType::Ipv4, 1), (PdpType::Ipv6, 2), (PdpType::Ipv4v6, 3)] {
            let profile = build_set_data_profile(1, "internet", pdp).unwrap();
            assert_eq!((profile[0x75], profile[0x76]), (want, want));

            let attach = build_set_initial_attach_apn(2, "internet", pdp).unwrap();
            assert_eq!((attach[0xda], attach[0xf8]), (want, want));

            let setup = build_setup_data_call(3, "internet", pdp).unwrap();
            assert_eq!(setup[0xda], want);
        }
    }
}
