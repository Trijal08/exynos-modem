// SPDX-License-Identifier: GPL-2.0-or-later
//
//! C ABI over [`samsung_aims`] -- the IMS protocol tunnelled through SIT.
//!
//! AIMS is a different protocol from SIT and has its own codec crate, but it
//! shares this shim rather than getting a second one: it already reports
//! [`SitError`], so the status codes, the thread-local error message, the byte
//! buffers and their `samsung_sit_buf_free` are the same plumbing. Duplicating
//! all of that to keep the file names tidy would be the worse trade. Symbols are
//! prefixed `samsung_aims_` so the two protocols stay distinguishable at the
//! call site, which is where it matters.

use core::ffi::{c_char, CStr};
use std::net::{Ipv4Addr, Ipv6Addr};

use samsung_aims as aims;
use samsung_sit as sit;
use samsung_sit::SitError;

use crate::{
    copy_cstr, emit_result, in_slice, status_from_err, SamsungSitStatus, SAMSUNG_SIT_PCSCF_MAX,
};

/// Number field of a ring or a dial; the vendor's own cap.
pub const AIMS_MAX_NUMBER: usize = 514;
/// P-Associated-URI list of a registration indication.
pub const AIMS_MAX_URIS: usize = 1001;
/// Release-reason text of a registration indication.
pub const AIMS_MAX_REASON: usize = 257;
/// Caller display name of a ring.
pub const AIMS_MAX_DISPLAY_NAME: usize = 130;

/// Which of a [`SamsungAimsConfigEntry`]'s value fields carries the value. The
/// wire has no type byte -- a reader needs the tag table -- so the caller has to
/// say, exactly as the vendor's builder does.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SamsungAimsValueType {
    Int = 0,
    Str = 1,
    Bytes = 2,
}

/// One hidden-menu configuration entry.
///
/// Only the field named by `value_type` is read. `str_value` must be a
/// NUL-terminated UTF-8 string; `bytes_value`/`bytes_len` describe a readable
/// buffer.
#[repr(C)]
pub struct SamsungAimsConfigEntry {
    pub tag: u16,
    pub value_type: SamsungAimsValueType,
    pub int_value: u32,
    pub str_value: *const c_char,
    pub bytes_value: *const u8,
    pub bytes_len: usize,
}

/// The IMS PDN as `ADD_PDN_INFO` describes it.
///
/// Addresses are the CP's own text form, NUL-terminated: `address_v4`/`v6` are
/// what the data call was granted, and the P-CSCF lists come straight from its
/// response. An empty or unset address string means "none" and is sent as all
/// zeros. Only the cellular shape is modelled; Wi-Fi calling moves four blocks
/// around and needs a capture we do not have.
#[repr(C)]
pub struct SamsungAimsPdnInfo {
    /// `ApnNetType`'s category: 0 internet, 1 emergency, 2 IMS, 3 RCS.
    pub category: u8,
    /// Address families granted -- the data-call response's `addr_type`, not
    /// what was requested.
    pub ip_type: u8,
    pub address_v4: [c_char; 16],
    pub address_v6: [c_char; 46],
    pub pcscf_v4_count: u8,
    pub pcscf_v4: [[c_char; 16]; SAMSUNG_SIT_PCSCF_MAX],
    pub pcscf_v6_count: u8,
    pub pcscf_v6: [[c_char; 46]; SAMSUNG_SIT_PCSCF_MAX],
    pub dns_v4: [[c_char; 16]; 2],
    pub dns_v6: [[c_char; 46]; 2],
}

/// A decoded `REGISTRATION` (0x0d05) indication.
#[repr(C)]
pub struct SamsungAimsRegistration {
    /// 1 not registered, 2 registered; anything else is the CP's own value.
    pub state: u8,
    pub registered: u8,
    pub feature: u8,
    pub feature_bitmask: u32,
    /// SIP status of the last attempt; 0 on success.
    pub status_code: u16,
    /// P-Associated-URI list from the 200 OK, comma-separated as the CP sends
    /// it. Empty unless registered.
    pub uris: [c_char; AIMS_MAX_URIS],
    pub reason: [c_char; AIMS_MAX_REASON],
}

/// A decoded `CALL_RING` (0x0d01) indication.
#[repr(C)]
pub struct SamsungAimsCallRing {
    pub call_type: u16,
    pub call_id: u8,
    /// The caller's number as presented; empty when withheld.
    pub number: [c_char; AIMS_MAX_NUMBER],
    pub display_name: [c_char; AIMS_MAX_DISPLAY_NAME],
}

/// A decoded `CALL_STATUS` (0x0d04) indication.
#[repr(C)]
pub struct SamsungAimsCallStatus {
    pub call_type: u16,
    pub call_id: u8,
    /// 0 active, 1 holding, 2 dialing, 3 alerting, 4 incoming, 5 waiting,
    /// 6 released, 7/8 held by MO/MT.
    pub state: u8,
    pub state_reason: u8,
    /// Q.850 cause once released; the CP leaves 31 here while a call is up, so
    /// it only means anything on a release.
    pub end_cause: u8,
    pub media_direction: u16,
    pub connected_number: [c_char; AIMS_MAX_NUMBER],
    /// Non-zero once this call is a conference, or a leg merged into one.
    pub multiparty: u8,
    /// Parties in the conference; zero unless `multiparty`.
    pub user_count: u8,
}

/// A set of frames a single logical request became. Freed with
/// [`samsung_aims_frame_list_free`].
#[repr(C)]
pub struct SamsungAimsFrameList {
    pub frames: *mut *mut u8,
    pub lens: *mut usize,
    pub count: usize,
}

unsafe fn opt_str<'a>(s: *const c_char) -> Result<&'a str, SamsungSitStatus> {
    if s.is_null() {
        return Ok("");
    }
    CStr::from_ptr(s)
        .to_str()
        .map_err(|_| SamsungSitStatus::Utf8)
}

fn field_str(field: &[c_char]) -> Result<&str, SamsungSitStatus> {
    let bytes: &[u8] = unsafe { core::slice::from_raw_parts(field.as_ptr().cast(), field.len()) };
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    core::str::from_utf8(&bytes[..end]).map_err(|_| SamsungSitStatus::Utf8)
}

/// Parse an address field, treating empty as absent.
fn field_v4(field: &[c_char]) -> Result<Ipv4Addr, SamsungSitStatus> {
    let s = field_str(field)?;
    if s.is_empty() {
        return Ok(Ipv4Addr::UNSPECIFIED);
    }
    s.parse().map_err(|_| SamsungSitStatus::ArgOutOfRange)
}

fn field_v6(field: &[c_char]) -> Result<Ipv6Addr, SamsungSitStatus> {
    let s = field_str(field)?;
    if s.is_empty() {
        return Ok(Ipv6Addr::UNSPECIFIED);
    }
    s.parse().map_err(|_| SamsungSitStatus::ArgOutOfRange)
}

/// `STACK_START_REQ` (0x0d39) -- bring the CP's IMS stack up.
///
/// `stack_type` is the SIT port's stack, numbered from one, and `sim_status` is
/// 1 once the SIM is usable.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_stack_start(
    token: u16,
    sim_status: u8,
    stack_type: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let stack = aims::Stack {
        sim_status,
        stack_type,
    };
    emit_result(Ok(aims::build_stack_start(token, stack)), out, out_len)
}

/// `STACK_STOP_REQ` (0x0d3a).
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_stack_stop(
    token: u16,
    sim_status: u8,
    stack_type: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let stack = aims::Stack {
        sim_status,
        stack_type,
    };
    emit_result(Ok(aims::build_stack_stop(token, stack)), out, out_len)
}

/// `DEREGISTRATION` (0x0d06) -- leave the network before the stack stops, so it
/// sees a REGISTER with `Expires: 0` rather than a silent disappearance.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_deregistration(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let frame = aims::frame(aims::msg_id::DEREGISTRATION, token, &[2, 0x7e, 0, 0]);
    emit_result(Ok(frame), out, out_len)
}

/// `HIDDEN_MENU` (0x0d07) -- the CP's IMS configuration, including the SIP
/// User-Agent it cannot invent.
///
/// A set larger than one segment becomes several frames, all but the last
/// flagged `more_expected`; send them in order. Free the result with
/// [`samsung_aims_frame_list_free`]. Tokens run from `token` upwards, one per
/// frame.
/// Build `SET_GEO_LOCATION_INFO` (0x0d62): the emergency location the CP
/// puts in an emergency INVITE. Stock sends one per stack at boot.
///
/// `entity` is the presence URI and `country` an ISO 3166-1 alpha-2 code;
/// either may be empty. The buffer is freed with `samsung_sit_buf_free`.
///
/// # Safety
/// `entity`/`country` must be NUL-terminated UTF-8; `out`/`out_len` writable.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_geo_location_info(
    token: u16,
    entity: *const c_char,
    country: *const c_char,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    if out.is_null() || out_len.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let entity = match crate::builders::cstr_or_empty(entity) {
        Ok(v) => v,
        Err(s) => return s,
    };
    let country = match crate::builders::cstr_or_empty(country) {
        Ok(v) => v,
        Err(s) => return s,
    };
    let f = samsung_aims::geoloc::build_set_geo_location_info(token, entity, country);
    emit_result(Ok(f), out, out_len)
}

#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_hidden_menu(
    token: u16,
    entries: *const SamsungAimsConfigEntry,
    n_entries: usize,
    out: *mut SamsungAimsFrameList,
) -> SamsungSitStatus {
    if out.is_null() || (n_entries > 0 && entries.is_null()) {
        return SamsungSitStatus::NullPointer;
    }
    let entries = core::slice::from_raw_parts(entries, n_entries);

    let mut menu = aims::HiddenMenu::new();
    for e in entries {
        menu = match e.value_type {
            SamsungAimsValueType::Int => menu.int(e.tag, e.int_value),
            SamsungAimsValueType::Str => match opt_str(e.str_value) {
                Ok(s) => menu.string(e.tag, s),
                Err(s) => return s,
            },
            SamsungAimsValueType::Bytes => {
                let b = match in_slice(e.bytes_value, e.bytes_len) {
                    Ok(b) => b,
                    Err(s) => return s,
                };
                menu.bytes(e.tag, b)
            }
        };
    }

    let frames = match aims::build_hidden_menu(token, &menu) {
        Ok(f) => f,
        Err(e) => return status_from_err(&e),
    };

    let count = frames.len();
    let mut ptrs: Vec<*mut u8> = Vec::with_capacity(count);
    let mut lens: Vec<usize> = Vec::with_capacity(count);
    for f in frames {
        let boxed = f.into_boxed_slice();
        lens.push(boxed.len());
        ptrs.push(Box::into_raw(boxed).cast::<u8>());
    }
    out.write(SamsungAimsFrameList {
        frames: Box::into_raw(ptrs.into_boxed_slice()).cast::<*mut u8>(),
        lens: Box::into_raw(lens.into_boxed_slice()).cast::<usize>(),
        count,
    });
    SamsungSitStatus::Ok
}

/// Free a [`SamsungAimsFrameList`] and every frame in it.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_frame_list_free(list: *mut SamsungAimsFrameList) {
    if list.is_null() {
        return;
    }
    let l = &mut *list;
    if !l.frames.is_null() && !l.lens.is_null() {
        let lens = Box::from_raw(core::ptr::slice_from_raw_parts_mut(l.lens, l.count));
        let frames = Box::from_raw(core::ptr::slice_from_raw_parts_mut(l.frames, l.count));
        for (p, &n) in frames.iter().zip(lens.iter()) {
            if !p.is_null() {
                drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(*p, n)));
            }
        }
    }
    l.frames = core::ptr::null_mut();
    l.lens = core::ptr::null_mut();
    l.count = 0;
}

/// `ADD_PDN_INFO` (0x0d08) -- hand the IMS stack the PDN it registers over.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_add_pdn_info(
    token: u16,
    info: *const SamsungAimsPdnInfo,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    if info.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let i = &*info;

    let mut pcscf_v6 = Vec::new();
    for slot in i.pcscf_v6.iter().take(i.pcscf_v6_count as usize) {
        match field_v6(slot) {
            Ok(a) => pcscf_v6.push(a),
            Err(s) => return s,
        }
    }
    let address_v6 = match field_v6(&i.address_v6) {
        Ok(a) => a,
        Err(s) => return s,
    };

    let mut pdn = aims::PdnInfo::for_ims(address_v6, pcscf_v6);
    pdn.category = match i.category {
        0 => aims::ApnCategory::Internet,
        1 => aims::ApnCategory::Emergency,
        3 => aims::ApnCategory::RcsInternet,
        _ => aims::ApnCategory::Ims,
    };
    pdn.ip_type = i.ip_type;
    match field_v4(&i.address_v4) {
        Ok(a) => pdn.address_v4 = a,
        Err(s) => return s,
    }
    for slot in i.pcscf_v4.iter().take(i.pcscf_v4_count as usize) {
        match field_v4(slot) {
            Ok(a) => pdn.pcscf_v4.push(a),
            Err(s) => return s,
        }
    }
    for (dst, src) in pdn.dns_v4.iter_mut().zip(i.dns_v4.iter()) {
        match field_v4(src) {
            Ok(a) => *dst = a,
            Err(s) => return s,
        }
    }
    for (dst, src) in pdn.dns_v6.iter_mut().zip(i.dns_v6.iter()) {
        match field_v6(src) {
            Ok(a) => *dst = a,
            Err(s) => return s,
        }
    }

    emit_result(aims::build_add_pdn_info(token, &pdn), out, out_len)
}

/// `DIAL` (0x0d00). `clir` is 0 network default, 1 invocation, 2 suppression.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_dial(
    token: u16,
    number: *const c_char,
    clir: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let number = match crate::cstr(number) {
        Ok(n) => n,
        Err(s) => return s,
    };
    let clir = match clir {
        1 => aims::Clir::Invocation,
        2 => aims::Clir::Suppression,
        _ => aims::Clir::NetworkDefault,
    };
    emit_result(aims::build_dial(token, number, clir), out, out_len)
}

/// `ANSWER` (0x0d02).
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_answer(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_result(Ok(aims::build_answer(token)), out, out_len)
}

/// `HANGUP` (0x0d03). `reason` is the CP's release reason: 0 for an ordinary
/// local hang-up, 2 for declining a ringing call.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_hangup(
    token: u16,
    call_id: u8,
    reason: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_result(
        Ok(aims::build_hangup(token, call_id, reason)),
        out,
        out_len,
    )
}

/// `CALL_MANAGE` (0x0d09) -- hold, resume, or merge into a conference.
///
/// `op` is 1 hold, 2 resume, 6 conference. A conference is addressed to call
/// id 0xff, every call. The captured dialler holds the active call and only
/// then sends the conference, so send the pair rather than the merge alone.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_call_manage(
    token: u16,
    op: u8,
    call_id: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let op = match op {
        1 => aims::CallManageOp::Hold,
        2 => aims::CallManageOp::Resume,
        6 => aims::CallManageOp::Conference,
        _ => return SamsungSitStatus::ArgOutOfRange,
    };
    emit_result(
        Ok(aims::build_call_manage(token, op, call_id)),
        out,
        out_len,
    )
}

/// `CONF_CALL_ADD_REMOVE_USER` (0x0d12) -- add or drop one conference member
/// while leaving the conference up for everybody else.
///
/// `op` is 0 add, 1 remove. `conf_call_id` is the *conference's* call id, and
/// the member is named by both its own call id and its number, because the
/// vendor layout carries both.
///
/// This is how a member is hung up one at a time. `samsung_aims_build_hangup`
/// aimed at a swallowed leg is dropped by the CP without an answer, and aimed
/// at the conference it ends the whole call.
///
/// Only one participant per frame: that is all the captured dialler ever sent,
/// and the count field is written accordingly.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_conf_call_add_remove_user(
    token: u16,
    op: u8,
    conf_call_id: u8,
    member_call_id: u8,
    member_number: *const c_char,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    let op = match op {
        0 => aims::ConfCallOp::Add,
        1 => aims::ConfCallOp::Remove,
        _ => return SamsungSitStatus::ArgOutOfRange,
    };
    let number = match crate::cstr(member_number) {
        Ok(n) => n,
        Err(s) => return s,
    };
    emit_result(
        aims::build_conf_call_add_remove_user(
            token,
            op,
            conf_call_id,
            &[aims::ConfParticipant {
                call_id: member_call_id,
                number,
            }],
        ),
        out,
        out_len,
    )
}

/// `SEND_DTMF` (0x0d0a) -- press or release a DTMF key on an established call.
///
/// `kind` is 0 for one self-timed tone, 1 for key down and 2 for key up.
/// `digit` is the key's ASCII character, not its value: pass `'2'`, not 2.
/// Both are rejected rather than guessed at when out of range.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_send_dtmf(
    token: u16,
    call_id: u8,
    kind: u8,
    digit: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    use aims::call::DtmfType;

    let kind = match kind {
        0 => DtmfType::Burst,
        1 => DtmfType::Start,
        2 => DtmfType::Stop,
        _ => return status_from_err(&SitError::Malformed("dtmf type")),
    };
    emit_result(
        aims::call::build_send_dtmf(token, call_id, kind, digit as char),
        out,
        out_len,
    )
}

/// `MEDIA_STATE_IND` (0x0d30) -- tell the CP what a call's media is doing.
///
/// An indication, not a request: the CP sends no response, and it dispatches
/// on the header's type byte, so this cannot be sent through the ordinary
/// request path.  `state` takes the values observed on Android: 2 just after
/// the dial, 4 while alerting, 0 as the call becomes active, 6 at hangup.
/// Any other value is rejected rather than guessed at.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_media_state_ind(
    state: u8,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    use aims::media::MediaState;

    let state = match state {
        0 => MediaState::Connected,
        2 => MediaState::Setup,
        4 => MediaState::Alerting,
        6 => MediaState::Ended,
        _ => return emit_result(Err(SitError::Malformed("media state")), out, out_len),
    };
    emit_result(Ok(aims::media::build_media_state_ind(state)), out, out_len)
}

/// `SET_FRAME_TIME` (0x0d0b) -- sent straight after the dial, before the call
/// connects.  The payload is replayed from a capture; see the crate docs.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_set_frame_time(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_result(Ok(aims::media::build_set_frame_time(token)), out, out_len)
}

/// `SET_RTP_THRESHOLD` (0x0d72) -- sent as the call becomes active.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_build_set_rtp_threshold(
    token: u16,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    emit_result(Ok(aims::media::build_set_rtp_threshold(token)), out, out_len)
}

/// Parse a `REGISTRATION` (0x0d05) indication.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_parse_registration(
    data: *const u8,
    len: usize,
    out: *mut SamsungAimsRegistration,
) -> SamsungSitStatus {
    if out.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match aims::parse_registration(buf) {
        Ok(r) => {
            let o = &mut *out;
            o.state = match r.state {
                aims::RegState::NotRegistered => 1,
                aims::RegState::Registered => 2,
                aims::RegState::Unknown(v) => v,
            };
            o.registered = u8::from(r.state == aims::RegState::Registered);
            o.feature = r.feature;
            o.feature_bitmask = r.feature_bitmask;
            o.status_code = r.status_code;
            copy_cstr(&mut o.uris, &r.uris);
            copy_cstr(&mut o.reason, &r.reason);
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

/// Parse a `CALL_RING` (0x0d01) indication.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_parse_call_ring(
    data: *const u8,
    len: usize,
    out: *mut SamsungAimsCallRing,
) -> SamsungSitStatus {
    if out.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match aims::parse_call_ring(buf) {
        Ok(r) => {
            let o = &mut *out;
            o.call_type = r.call_type;
            o.call_id = r.call_id;
            copy_cstr(&mut o.number, &r.number);
            copy_cstr(&mut o.display_name, &r.display_name);
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

/// Parse a `CALL_STATUS` (0x0d04) indication.
#[no_mangle]
pub unsafe extern "C" fn samsung_aims_parse_call_status(
    data: *const u8,
    len: usize,
    out: *mut SamsungAimsCallStatus,
) -> SamsungSitStatus {
    if out.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match aims::parse_call_status(buf) {
        Ok(s) => {
            let o = &mut *out;
            o.call_type = s.call_type;
            o.call_id = s.call_id;
            o.state = match s.state {
                aims::CallState::Active => 0,
                aims::CallState::Holding => 1,
                aims::CallState::Dialing => 2,
                aims::CallState::Alerting => 3,
                aims::CallState::Incoming => 4,
                aims::CallState::Waiting => 5,
                aims::CallState::Released => 6,
                aims::CallState::HeldByMo => 7,
                aims::CallState::HeldByMt => 8,
                aims::CallState::Unknown(v) => v,
            };
            o.state_reason = s.state_reason;
            o.end_cause = s.end_cause;
            o.media_direction = s.media_direction;
            copy_cstr(&mut o.connected_number, &s.connected_number);
            o.multiparty = u8::from(s.multiparty);
            o.user_count = s.user_count;
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}

/// A static name for an AIMS message id, or null for one outside the group.
#[no_mangle]
pub extern "C" fn samsung_aims_message_name(id: u16) -> *const c_char {
    match aims::message_name(id) {
        // The codec's names are string literals, so a NUL-terminated copy of
        // each lives in this table rather than being allocated per call.
        Some(_) => aims_name_cstr(id),
        None => core::ptr::null(),
    }
}

/// A static name for any message id either codec knows, or null.
///
/// The single lookup every C consumer should use. SIT ids and AIMS ids share
/// one number space, and the two tables live in different crates only because
/// `samsung-aims` is built on `samsung-sit` and cannot be consulted from it --
/// an accident of layering that callers should not have to know about. This is
/// the one place that sees both, so it is the one place that joins them.
#[no_mangle]
pub extern "C" fn samsung_sit_message_name(id: u16) -> *const c_char {
    match sit::message_name(id) {
        Some(_) => sit_name_cstr(id),
        None => samsung_aims_message_name(id),
    }
}

fn sit_name_cstr(id: u16) -> *const c_char {
    use std::sync::OnceLock;
    static NAMES: OnceLock<std::collections::HashMap<u16, std::ffi::CString>> = OnceLock::new();
    let map = NAMES.get_or_init(|| {
        (0u16..=u16::MAX)
            .filter_map(|i| {
                sit::message_name(i)
                    .and_then(|n| std::ffi::CString::new(n).ok())
                    .map(|c| (i, c))
            })
            .collect()
    });
    map.get(&id)
        .map(|c| c.as_ptr())
        .unwrap_or(core::ptr::null())
}

/// Whether a message id belongs to the AIMS group at all, so a caller can route
/// an indication without a table of its own. A C boolean, matching the rest of
/// this ABI -- the header carries no <stdbool.h> and its consumers build as
/// gnu89, where `bool` is not a keyword.
#[no_mangle]
pub extern "C" fn samsung_aims_is_aims_message(id: u16) -> u8 {
    u8::from((0x0d00..=0x0dff).contains(&id))
}

fn aims_name_cstr(id: u16) -> *const c_char {
    use std::sync::OnceLock;
    static NAMES: OnceLock<std::collections::HashMap<u16, std::ffi::CString>> = OnceLock::new();
    let map = NAMES.get_or_init(|| {
        (0x0d00u16..=0x0dff)
            .filter_map(|i| {
                aims::message_name(i)
                    .and_then(|n| std::ffi::CString::new(n).ok())
                    .map(|c| (i, c))
            })
            .collect()
    });
    map.get(&id)
        .map(|c| c.as_ptr())
        .unwrap_or(core::ptr::null())
}

/// The codec reports [`SitError`], which is what makes sharing this shim's
/// error plumbing correct rather than merely convenient: an AIMS failure maps
/// through exactly the same table a SIT one does.
fn _aims_errors_are_sit_errors(e: &SitError) -> SamsungSitStatus {
    SamsungSitStatus::from(e)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    unsafe fn take(out: *mut u8, len: usize) -> Vec<u8> {
        let v = core::slice::from_raw_parts(out, len).to_vec();
        crate::samsung_sit_buf_free(out, len);
        v
    }

    #[test]
    fn stack_start_reaches_the_wire() {
        let (mut p, mut n) = (core::ptr::null_mut(), 0usize);
        unsafe {
            assert_eq!(
                samsung_aims_build_stack_start(1, 1, 1, &mut p, &mut n),
                SamsungSitStatus::Ok
            );
            assert_eq!(take(p, n), samsung_aims::build_stack_start(1, samsung_aims::Stack::for_port(0)));
        }
    }

    /// The three value types have to survive the crossing, including the two
    /// that are pointers -- which is the only part of this the codec cannot
    /// already vouch for.
    #[test]
    fn hidden_menu_entries_survive_the_crossing() {
        let ua = CString::new("Google Pixel9a").unwrap();
        let blob = [0x68u8, 0x01, 0xff, 0x00];
        let entries = [
            SamsungAimsConfigEntry {
                tag: 10,
                value_type: SamsungAimsValueType::Int,
                int_value: 5060,
                str_value: core::ptr::null(),
                bytes_value: core::ptr::null(),
                bytes_len: 0,
            },
            SamsungAimsConfigEntry {
                tag: 519,
                value_type: SamsungAimsValueType::Str,
                int_value: 0,
                str_value: ua.as_ptr(),
                bytes_value: core::ptr::null(),
                bytes_len: 0,
            },
            SamsungAimsConfigEntry {
                tag: 1060,
                value_type: SamsungAimsValueType::Bytes,
                int_value: 0,
                str_value: core::ptr::null(),
                bytes_value: blob.as_ptr(),
                bytes_len: blob.len(),
            },
        ];

        let mut list = SamsungAimsFrameList {
            frames: core::ptr::null_mut(),
            lens: core::ptr::null_mut(),
            count: 0,
        };
        unsafe {
            assert_eq!(
                samsung_aims_build_hidden_menu(7, entries.as_ptr(), entries.len(), &mut list),
                SamsungSitStatus::Ok
            );
            assert_eq!(list.count, 1);
            let frame = core::slice::from_raw_parts(*list.frames, *list.lens);
            let want = samsung_aims::build_hidden_menu(
                7,
                &samsung_aims::HiddenMenu::new()
                    .int(10, 5060)
                    .string(519, "Google Pixel9a")
                    .bytes(1060, &blob),
            )
            .unwrap();
            assert_eq!(frame, want[0].as_slice());
            samsung_aims_frame_list_free(&mut list);
            assert_eq!(list.count, 0);
            assert!(list.frames.is_null());
        }
    }

    /// Addresses cross as text and have to come back as the same bytes the
    /// codec would have produced from the typed form.
    #[test]
    fn pdn_info_addresses_round_trip_through_text() {
        let mut info: SamsungAimsPdnInfo = unsafe { core::mem::zeroed() };
        info.category = 2;
        info.ip_type = 2;
        copy_cstr(&mut info.address_v6, "2001:db8:5b69::1");
        info.pcscf_v6_count = 2;
        copy_cstr(&mut info.pcscf_v6[0], "2001:db8:0:25fc::3");
        copy_cstr(&mut info.pcscf_v6[1], "2001:db8:0:22fe::3");

        let (mut p, mut n) = (core::ptr::null_mut(), 0usize);
        unsafe {
            assert_eq!(
                samsung_aims_build_add_pdn_info(1, &info, &mut p, &mut n),
                SamsungSitStatus::Ok
            );
            let got = take(p, n);
            let want = samsung_aims::build_add_pdn_info(
                1,
                &samsung_aims::PdnInfo::for_ims(
                    "2001:db8:5b69::1".parse().unwrap(),
                    vec![
                        "2001:db8:0:25fc::3".parse().unwrap(),
                        "2001:db8:0:22fe::3".parse().unwrap(),
                    ],
                ),
            )
            .unwrap();
            assert_eq!(got, want);
        }
    }

    /// An unparseable address must be refused rather than silently sent as
    /// zeros -- the CP would register against nothing.
    #[test]
    fn a_bad_address_is_refused() {
        let mut info: SamsungAimsPdnInfo = unsafe { core::mem::zeroed() };
        copy_cstr(&mut info.address_v6, "not-an-address");
        let (mut p, mut n) = (core::ptr::null_mut(), 0usize);
        unsafe {
            assert_eq!(
                samsung_aims_build_add_pdn_info(1, &info, &mut p, &mut n),
                SamsungSitStatus::ArgOutOfRange
            );
        }
    }

    #[test]
    fn a_registration_indication_crosses_whole() {
        let uris = "<sip:+441632960001@example.net>,<tel:+441632960001>";
        let mut p = vec![2u8, 19, 0, 0, 0, 0, 0, 0];
        p.extend_from_slice(&(uris.len() as u16).to_le_bytes());
        p.extend_from_slice(&0u16.to_le_bytes());
        p.extend_from_slice(uris.as_bytes());
        let mut f = vec![2u8, 0, 0x05, 0x0d];
        f.extend_from_slice(&((8 + p.len()) as u16).to_le_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&p);

        let mut out: SamsungAimsRegistration = unsafe { core::mem::zeroed() };
        unsafe {
            assert_eq!(
                samsung_aims_parse_registration(f.as_ptr(), f.len(), &mut out),
                SamsungSitStatus::Ok
            );
        }
        assert_eq!(out.state, 2);
        assert_eq!(out.registered, 1);
        assert_eq!(field_str(&out.uris).unwrap(), uris);
    }

    #[test]
    fn message_names_and_group_membership() {
        unsafe {
            let n = samsung_aims_message_name(0x0d39);
            assert_eq!(CStr::from_ptr(n).to_str().unwrap(), "AIMS_STACK_START_REQ");
        }
        assert!(samsung_aims_message_name(0x0600).is_null());
        assert_eq!(samsung_aims_is_aims_message(0x0d05), 1);
        assert_eq!(samsung_aims_is_aims_message(0x0009), 0);
    }
}
