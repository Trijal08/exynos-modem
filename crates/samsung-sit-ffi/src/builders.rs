//! Request builders -- one C entry point per SIT request. Each writes a heap
//! frame to `out`/`out_len` (free with `samsung_sit_buf_free`) and returns a
//! [`SamsungSitStatus`].

use core::ffi::c_char;

use samsung_sit as sit;

use crate::{
    SamsungSitManualBandMode,
    cstr, emit_bytes, emit_result, in_slice, status_from_err, SamsungSitApnAuth, SamsungSitDeactReason,
    SamsungSitLogicalSlotMapping, SamsungSitNetworkGenerations, SamsungSitPdpType,
    SamsungSitRadioState, SamsungSitStatus,
};

/// Borrow an optional C string as `&str`, treating NULL as empty. Credentials
/// are absent far more often than present, so NULL is not an error here the way
/// it is for an APN.
pub(crate) unsafe fn cstr_or_empty<'a>(s: *const c_char) -> Result<&'a str, SamsungSitStatus> {
    if s.is_null() {
        return Ok("");
    }
    cstr(s)
}

/// Convert the C credential struct, with NULL meaning "no authentication".
unsafe fn apn_auth<'a>(auth: *const SamsungSitApnAuth) -> Result<sit::ApnAuth<'a>, SamsungSitStatus> {
    if auth.is_null() {
        return Ok(sit::ApnAuth::default());
    }
    let auth = &*auth;
    Ok(sit::ApnAuth {
        auth: match auth.auth_type {
            0 => sit::AuthType::None,
            1 => sit::AuthType::Pap,
            2 => sit::AuthType::Chap,
            3 => sit::AuthType::PapOrChap,
            _ => return Err(SamsungSitStatus::ArgOutOfRange),
        },
        user: cstr_or_empty(auth.user)?,
        password: cstr_or_empty(auth.password)?,
    })
}

/// Wrap an arbitrary body in the 8-byte SIT request header.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_request(
    id: u16,
    token: u16,
    body: *const u8,
    body_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let body: &[u8] = if body_len == 0 {
        &[]
    } else {
        match in_slice(body, body_len) {
            Ok(b) => b,
            Err(s) => return s,
        }
    };
    let total = sit::HEADER_SIZE + body.len();
    if total > u16::MAX as usize {
        return SamsungSitStatus::ArgOutOfRange;
    }
    let hdr = sit::SitHeader {
        msg_type: sit::msg_type::REQUEST,
        reserved: 0,
        id,
        length: total as u16,
        token,
    };
    let mut frame = hdr
        .to_bytes()
        .expect("SIT header serialization is infallible");
    frame.extend_from_slice(body);
    emit_bytes(frame, out, out_len)
}

/// Build `GET_BASE_BAND_VERSION` (0x0901). The selector is mandatory; pass
/// SAMSUNG_SIT_VERSION_ALL_FIELDS unless there is a reason not to.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_get_base_band_version(
    token: u16,
    selector: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_get_base_band_version(token, selector), out, out_len)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_query(
    id: u16,
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_query(id, token), out, out_len)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_radio_power(
    token: u16,
    state: SamsungSitRadioState,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let state = match state {
        SamsungSitRadioState::Unknown => sit::RadioState::Unknown,
        SamsungSitRadioState::Off => sit::RadioState::Off,
        SamsungSitRadioState::On => sit::RadioState::On,
    };
    emit_bytes(sit::build_set_radio_power(token, state), out, out_len)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_preferred_modem(
    token: u16,
    modem_index: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(
        sit::build_set_preferred_modem(token, modem_index),
        out,
        out_len,
    )
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_data_profile(
    token: u16,
    apn: *const c_char,
    pdp: SamsungSitPdpType,
    apn_types: u32,
    bearers: u32,
    auth: *const SamsungSitApnAuth,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let apn = match cstr(apn) {
        Ok(a) => a,
        Err(s) => return s,
    };
    let auth = match apn_auth(auth) {
        Ok(a) => a,
        Err(s) => return s,
    };
    emit_result(
        sit::build_set_data_profile(token, apn, pdp.into(), apn_types, bearers, &auth),
        out,
        out_len,
    )
}

/// `SET_DATA_PROFILE` with the carrier's roaming protocol named separately;
/// see `build_set_data_profile_roaming`. The older symbol above copies the home
/// protocol and is kept so nothing that links against it has to change.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn samsung_sit_build_set_data_profile_roaming(
    token: u16,
    apn: *const c_char,
    pdp: SamsungSitPdpType,
    roaming_pdp: SamsungSitPdpType,
    apn_types: u32,
    bearers: u32,
    auth: *const SamsungSitApnAuth,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let apn = match cstr(apn) {
        Ok(a) => a,
        Err(s) => return s,
    };
    let auth = match apn_auth(auth) {
        Ok(a) => a,
        Err(s) => return s,
    };
    emit_result(
        sit::build_set_data_profile_roaming(
            token,
            apn,
            pdp.into(),
            roaming_pdp.into(),
            apn_types,
            bearers,
            &auth,
        ),
        out,
        out_len,
    )
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_initial_attach_apn(
    token: u16,
    apn: *const c_char,
    pdp: SamsungSitPdpType,
    auth: *const SamsungSitApnAuth,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let apn = match cstr(apn) {
        Ok(a) => a,
        Err(s) => return s,
    };
    let auth = match apn_auth(auth) {
        Ok(a) => a,
        Err(s) => return s,
    };
    emit_result(
        sit::build_set_initial_attach_apn(token, apn, pdp.into(), &auth),
        out,
        out_len,
    )
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_initial_attach_apn_for_stack(
    token: u16,
    stack: u8,
    apn: *const c_char,
    pdp: SamsungSitPdpType,
    pcscf: u8,
    auth: *const SamsungSitApnAuth,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let apn = match cstr(apn) {
        Ok(a) => a,
        Err(s) => return s,
    };
    let auth = match apn_auth(auth) {
        Ok(a) => a,
        Err(s) => return s,
    };
    emit_result(
        sit::build_set_initial_attach_apn_for_stack(token, stack, apn, pdp.into(), pcscf, &auth),
        out,
        out_len,
    )
}

/// As `samsung_sit_build_set_initial_attach_apn_for_stack`, with the carrier's
/// roaming protocol named separately. The older symbol stays, so nothing that
/// links against it has to change.
#[no_mangle]
#[allow(clippy::too_many_arguments)]
pub unsafe extern "C" fn samsung_sit_build_set_initial_attach_apn_roaming(
    token: u16,
    stack: u8,
    apn: *const c_char,
    pdp: SamsungSitPdpType,
    roaming_pdp: SamsungSitPdpType,
    pcscf: u8,
    auth: *const SamsungSitApnAuth,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let apn = match cstr(apn) {
        Ok(a) => a,
        Err(s) => return s,
    };
    let auth = match apn_auth(auth) {
        Ok(a) => a,
        Err(s) => return s,
    };
    emit_result(
        sit::build_set_initial_attach_apn_roaming(
            token,
            stack,
            apn,
            pdp.into(),
            roaming_pdp.into(),
            pcscf,
            &auth,
        ),
        out,
        out_len,
    )
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_setup_data_call(
    token: u16,
    cid: u8,
    apn: *const c_char,
    pdp: SamsungSitPdpType,
    apn_types: u32,
    auth: *const SamsungSitApnAuth,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let apn = match cstr(apn) {
        Ok(a) => a,
        Err(s) => return s,
    };
    let auth = match apn_auth(auth) {
        Ok(a) => a,
        Err(s) => return s,
    };
    emit_result(
        sit::build_setup_data_call(token, cid, apn, pdp.into(), apn_types, &auth),
        out,
        out_len,
    )
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_deactivate_data_call(
    token: u16,
    cid: u8,
    reason: SamsungSitDeactReason,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(
        sit::build_deactivate_data_call(token, cid, reason.into()),
        out,
        out_len,
    )
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_get_data_call_list(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_get_data_call_list(token), out, out_len)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_fast_dormancy_info(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_set_fast_dormancy_info(token), out, out_len)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_indication_filter(
    token: u16,
    filter: u32,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(
        sit::build_set_indication_filter(token, filter),
        out,
        out_len,
    )
}

/// `screen_on` is a boolean: nonzero = screen on.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_screen_state(
    token: u16,
    screen_on: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(
        sit::build_set_screen_state(token, screen_on != 0),
        out,
        out_len,
    )
}

/// `year` is the full year (1900..=2155) and `month` is 1-12; the C caller
/// supplies the decomposed calendar fields, in *local* time. Both are rebased
/// on the wire (year against 1900, month against zero).
#[allow(clippy::too_many_arguments)]
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_ap_system_time(
    token: u16,
    year: u16,
    month: u8,
    day: u8,
    hour: u8,
    minute: u8,
    second: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_result(
        sit::build_set_ap_system_time(token, year, month, day, hour, minute, second),
        out,
        out_len,
    )
}

/// `software_version` is the CP firmware's two-digit software version, as
/// `samsung_sit_parse_software_version` reads it out of a `GET_IMEISV` reply.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_oem_config(
    token: u16,
    software_version: *const c_char,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let software_version = match cstr(software_version) {
        Ok(a) => a,
        Err(s) => return s,
    };
    emit_result(sit::build_oem_config(token, software_version), out, out_len)
}

/// Build a `SET_MANUAL_BAND_MODE` (0x0731) restricting the modem to exactly
/// `lte` and `wcdma`, or -- when both are empty -- lifting any restriction.
///
/// Everything not named is cleared: this is a "use exactly these" setter, not
/// a per-RAT overlay. `mode` must come from
/// `samsung_sit_parse_manual_band_mode`, because the request is built *from* a
/// read. Band numbers are 3GPP; one the part does not support is refused.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_manual_band_mode(
    token: u16,
    mode: *const SamsungSitManualBandMode,
    lte: *const u16,
    lte_len: usize,
    wcdma: *const u16,
    wcdma_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    if mode.is_null()
        || (lte.is_null() && lte_len != 0)
        || (wcdma.is_null() && wcdma_len != 0)
    {
        return SamsungSitStatus::NullPointer;
    }
    let m = &*mode;
    let parsed = match sit::manual_band_mode_from_payload(
        &m.payload[..m.payload_len.min(m.payload.len())],
    ) {
        Ok(p) => p,
        Err(e) => return status_from_err(&e),
    };
    let payload = if lte_len == 0 && wcdma_len == 0 {
        parsed.payload_unrestricted()
    } else {
        let l = if lte_len == 0 { &[][..] } else { core::slice::from_raw_parts(lte, lte_len) };
        let w = if wcdma_len == 0 { &[][..] } else { core::slice::from_raw_parts(wcdma, wcdma_len) };
        match parsed.payload_with_selection(l, w) {
            Ok(p) => p,
            Err(e) => return status_from_err(&e),
        }
    };
    emit_result(
        sit::build_set_manual_band_mode_raw(token, &payload),
        out,
        out_len,
    )
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_modem_config(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_set_modem_config(token), out, out_len)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_modem_config_count(
    token: u16,
    count: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_result(sit::build_set_modem_config_count(token, count), out, out_len)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_device_info(
    token: u16,
    model: *const c_char,
    build: *const c_char,
    codename: *const c_char,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let model = match cstr(model) {
        Ok(a) => a,
        Err(s) => return s,
    };
    let build = match cstr(build) {
        Ok(a) => a,
        Err(s) => return s,
    };
    let codename = match cstr(codename) {
        Ok(a) => a,
        Err(s) => return s,
    };
    emit_result(
        sit::build_device_info(token, model, build, codename, ""),
        out,
        out_len,
    )
}

/// As `samsung_sit_build_device_info`, plus the fourth 32-byte field of 0x0922
/// (a vendor software-version string; stock komodo sends `17`).
///
/// A separate entry point rather than a signature change, so that an older
/// ModemManager keeps linking against the same library.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_device_info_sw(
    token: u16,
    model: *const c_char,
    build: *const c_char,
    codename: *const c_char,
    sw_version: *const c_char,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let model = match cstr(model) {
        Ok(a) => a,
        Err(s) => return s,
    };
    let build = match cstr(build) {
        Ok(a) => a,
        Err(s) => return s,
    };
    let codename = match cstr(codename) {
        Ok(a) => a,
        Err(s) => return s,
    };
    let sw_version = match cstr(sw_version) {
        Ok(a) => a,
        Err(s) => return s,
    };
    emit_result(
        sit::build_device_info(token, model, build, codename, sw_version),
        out,
        out_len,
    )
}

/// `sha1` must point to [`sit::SHA1_LEN`] (20) bytes.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_carrier_manifest(
    token: u16,
    directory: *const c_char,
    sha1: *const u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let directory = match cstr(directory) {
        Ok(a) => a,
        Err(s) => return s,
    };
    if sha1.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let mut digest = [0u8; sit::SHA1_LEN];
    core::ptr::copy_nonoverlapping(sha1, digest.as_mut_ptr(), sit::SHA1_LEN);
    emit_result(
        sit::build_carrier_manifest(token, directory, &digest),
        out,
        out_len,
    )
}

/// `mappings` points to `count` entries (1..=4).
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_logical_slot_mapping(
    token: u16,
    mappings: *const SamsungSitLogicalSlotMapping,
    count: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    if mappings.is_null() && count > 0 {
        return SamsungSitStatus::NullPointer;
    }
    let slice = if count == 0 {
        &[]
    } else {
        core::slice::from_raw_parts(mappings, count)
    };
    let mappings: Vec<sit::LogicalSlotMapping> = slice
        .iter()
        .map(|m| sit::LogicalSlotMapping {
            physical_slot_id: m.physical_slot_id,
            port_id: m.port_id,
        })
        .collect();
    emit_result(
        sit::build_set_logical_slot_mapping(token, &mappings),
        out,
        out_len,
    )
}

/// Build a `DIAL` (0x0001) request. `number` is a NUL-terminated dial string;
/// a leading `+` is kept and selects the international TON. Voice call type.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_dial(
    token: u16,
    number: *const c_char,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let number = match cstr(number) {
        Ok(s) => s,
        Err(s) => return s,
    };
    emit_result(sit::build_dial(token, number), out, out_len)
}

/// Build an `ANSWER` (0x0004) request: header only, no payload.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_answer(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_answer(token), out, out_len)
}

/// Build a `DTMF` (0x0003) request carrying a run of keypad digits.
///
/// The self-timed burst form: the CP times each tone itself, so there is no
/// release to pair with it. `digits` are the keys' ASCII characters -- pass
/// "2012", not the values -- and at most 64 of them.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_dtmf(
    token: u16,
    digits: *const c_char,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let digits = match cstr(digits) {
        Ok(s) => s,
        Err(s) => return s,
    };
    emit_result(sit::build_dtmf(token, digits), out, out_len)
}

/// Build a `HANGUP` (0x0008) request for one call id.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_hangup(
    token: u16,
    call_id: u32,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_hangup(token, call_id), out, out_len)
}

/// Build a `GET_CALL_LIST` (0x0000) request; the response carries the list.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_get_call_list(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_get_call_list(token), out, out_len)
}

/// Build a `SET_NETWORK_SELECTION_AUTO` (0x0704) request: header only.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_network_selection_auto(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_set_network_selection_auto(token), out, out_len)
}

/// Build a `SET_NETWORK_SELECTION_MANUAL` (0x0705) request for one PLMN on one
/// radio technology (the registration `rat` numbering, e.g. 14 = LTE).
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_network_selection_manual(
    token: u16,
    plmn: *const c_char,
    rat: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let plmn = match cstr(plmn) {
        Ok(s) => s,
        Err(s) => return s,
    };
    emit_result(
        sit::build_set_network_selection_manual(token, plmn, rat),
        out,
        out_len,
    )
}

/// Build a `NETWORK_SCAN` (0x0734) request that starts a PLMN search. Results
/// arrive as `NET_SCAN_RESULT` (0x0736) indications.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_start_network_scan(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_start_network_scan(token), out, out_len)
}

/// Build a `NETWORK_SCAN` (0x0734) request that stops a running search.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_stop_network_scan(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_stop_network_scan(token), out, out_len)
}

/// Build a `GET_ALLOWED_NETWORK_TYPE_BITMAP` (0x0750) request.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_get_allowed_network_type_bitmap(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(
        sit::build_get_allowed_network_type_bitmap(token),
        out,
        out_len,
    )
}

/// Build a `SET_ALLOWED_NETWORK_TYPE_BITMAP` (0x074f) request from the radio
/// generations to allow. Rejects an empty set.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_allowed_network_type_bitmap(
    token: u16,
    generations: SamsungSitNetworkGenerations,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_result(
        sit::build_set_allowed_network_type_bitmap(token, generations.into()),
        out,
        out_len,
    )
}

/// Build a `GET_FACILITY_LOCK` (0x0209) request for one facility code.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_get_facility_lock(
    token: u16,
    facility: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_get_facility_lock(token, facility), out, out_len)
}

/// As `samsung_sit_build_get_facility_lock`, naming the application via its
/// AID (`aid_len` 0 keeps the old all-zero field).
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_get_facility_lock_aid(
    token: u16,
    facility: u8,
    aid: *const u8,
    aid_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let aid = if aid.is_null() || aid_len == 0 {
        &[][..]
    } else {
        std::slice::from_raw_parts(aid, aid_len)
    };
    emit_bytes(
        sit::build_get_facility_lock_aid(token, facility, aid),
        out,
        out_len,
    )
}

/// Build a send request: `SEND_SMS` (0x0100), `SEND_SMS_EXPECT_MORE` (0x0101)
/// when more parts of the same message follow, or the IMS `SEND_SMS` (0x0d1b)
/// when `over_ims` is set.
///
/// `smsc` is the TS 23.040 service-centre field as
/// `samsung_sit_parse_smsc_address` returns it, and may be NULL with a zero
/// length to let the CP use the card's own. `tpdu` is passed to the network
/// untouched.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_send_sms(
    token: u16,
    smsc: *const u8,
    smsc_len: usize,
    tpdu: *const u8,
    tpdu_len: usize,
    expect_more: u8,
    over_ims: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let smsc: &[u8] = if smsc_len == 0 {
        &[]
    } else {
        match in_slice(smsc, smsc_len) {
            Ok(b) => b,
            Err(s) => return s,
        }
    };
    let tpdu = match in_slice(tpdu, tpdu_len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    let frame = if over_ims != 0 {
        sit::build_ims_send_sms(token, smsc, tpdu)
    } else {
        sit::build_send_sms(token, smsc, tpdu, expect_more != 0)
    };
    emit_result(frame, out, out_len)
}

/// Build the acknowledgement a delivered message must be answered with, on the
/// transport that delivered it. Only the success case exists; see the codec.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_sms_ack(
    token: u16,
    over_ims: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_sms_ack(token, over_ims != 0), out, out_len)
}

/// Build a `GET_BROADCAST_SMS_CONFIG` (0x0105) query.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_get_broadcast_sms_config(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_get_broadcast_sms_config(token), out, out_len)
}

/// Build a `SET_BROADCAST_SMS_CONFIG` (0x0106) accepting `ranges`, which must
/// hold `count` entries and at most SAMSUNG_SIT_MAX_BROADCAST_RANGES of them.
///
/// `mcc` is the country whose identifier assignment applies -- 0 when it is
/// not known, which falls back to AOSP's default table. It matters: a
/// category's identifier moves between countries, so the same `ranges` do not
/// mean the same channels everywhere.
///
/// Pass NULL for `ranges` (or `count == 0`) to send what that country accepts
/// by default: real alerts on, tests and exercises off.
///
/// Any other list is spelled out the way stock spells one out -- the given
/// ranges accepted and every other identifier the country uses named and
/// refused -- because all nineteen captured Android frames carry their
/// refusals. `count` therefore bounds the input, not the frame.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_set_broadcast_sms_config(
    token: u16,
    mcc: u16,
    ranges: *const crate::SamsungSitBroadcastRange,
    count: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let mcc = if mcc == 0 { None } else { Some(mcc) };
    let list: Vec<sit::BroadcastRange> = if ranges.is_null() || count == 0 {
        sit::default_ranges_for_mcc(mcc)
    } else {
        if count > crate::MAX_BROADCAST_RANGES {
            return SamsungSitStatus::ArgTooLong;
        }
        let asked: Vec<sit::BroadcastRange> = core::slice::from_raw_parts(ranges, count)
            .iter()
            .map(|&r| r.into())
            .collect();
        sit::ranges_for(&asked, mcc)
    };
    match sit::build_set_broadcast_sms_config(token, &list) {
        Ok(f) => emit_bytes(f, out, out_len),
        Err(e) => crate::status_from_err(&e),
    }
}

/// The `SET_BROADCAST_SMS_CONFIG` payload body a country accepts by default:
/// a count byte then seven bytes per range, which is everything after the
/// reserved word.
///
/// For a caller that assembles the frame itself -- the boot-parity replay
/// states payload bodies, not frames -- so that it and the CellBroadcast
/// interface derive their channels from the same table instead of each
/// carrying its own. `out` must have room for
/// `1 + 7 * SAMSUNG_SIT_MAX_BROADCAST_RANGES` bytes. `mcc` of 0 means the
/// country is not known yet and falls back to AOSP's default table.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_broadcast_config_body(
    mcc: u16,
    out: *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    if out.is_null() || out_len.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let mcc = if mcc == 0 { None } else { Some(mcc) };
    let ranges = sit::default_ranges_for_mcc(mcc);
    if ranges.is_empty() || ranges.len() > crate::MAX_BROADCAST_RANGES {
        return SamsungSitStatus::ArgOutOfRange;
    }
    // Reuse the one writer, so the body can never drift from the frame
    // builder's: take the frame and drop its header and reserved word.
    let frame = match sit::build_set_broadcast_sms_config(0, &ranges) {
        Ok(f) => f,
        Err(e) => return crate::status_from_err(&e),
    };
    let body = &frame[12..];
    core::ptr::copy_nonoverlapping(body.as_ptr(), out, body.len());
    out_len.write(body.len());
    SamsungSitStatus::Ok
}

/// Build an `SMS_BROADCAST_ACTIVATION` (0x0107).
///
/// `activate` non-zero turns reception on. The wire value is inverted -- zero
/// is on -- which is the downstream RIL's polarity and what the captured
/// Android sends; the caller does not see that.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_sms_broadcast_activation(
    token: u16,
    activate: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(
        sit::build_sms_broadcast_activation(token, activate != 0),
        out,
        out_len,
    )
}

/// Build a `GET_SMSC_ADDRESS` (0x0108) query.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_get_smsc_address(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_bytes(sit::build_get_smsc_address(token), out, out_len)
}

/// Build a `SIM_IO` (0x0208) request -- one elementary-file access, the fields
/// of `+CRSM`.
///
/// `path` is the chain of file ids from the MF down to the file's parent (e.g.
/// `{0x3f00, 0x7fff}`), `data` is only used by the update commands, and `aid`
/// selects the application. `path`, `data` and `aid` may each be NULL with a
/// zero length; the CP resolves the file without the path and without the AID.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_build_sim_io(
    token: u16,
    command: u8,
    file_id: u16,
    path: *const u16,
    path_len: usize,
    p1: u8,
    p2: u8,
    p3: u8,
    data: *const u8,
    data_len: usize,
    aid: *const u8,
    aid_len: usize,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let path: &[u16] = if path_len == 0 {
        &[]
    } else if path.is_null() {
        return SamsungSitStatus::NullPointer;
    } else {
        core::slice::from_raw_parts(path, path_len)
    };
    let data: &[u8] = if data_len == 0 {
        &[]
    } else {
        match in_slice(data, data_len) {
            Ok(b) => b,
            Err(s) => return s,
        }
    };
    let aid: &[u8] = if aid_len == 0 {
        &[]
    } else {
        match in_slice(aid, aid_len) {
            Ok(b) => b,
            Err(s) => return s,
        }
    };

    emit_result(
        sit::build_sim_io(
            token,
            &sit::SimIoRequest {
                command,
                file_id,
                path,
                p1,
                p2,
                p3,
                data,
                aid,
            },
        ),
        out,
        out_len,
    )
}
