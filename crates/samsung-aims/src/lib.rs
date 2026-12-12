// SPDX-License-Identifier: GPL-2.0-or-later
//
//! AIMS -- Samsung's "Android IMS" protocol -- as spoken over the Exynos SIT
//! control ports.
//!
//! **This is not SIT.** It shares SIT's transport, framing and message-id space,
//! and nothing else: `ProtocolImsBuilder::BuildAimsPDU` looks the AIMS id up in a
//! translation table, writes the 12-byte SIT envelope and `memcpy`s an opaque
//! blob. The SIT protocol library has no typed accessor for a single AIMS field.
//! The payload ABI lives a layer up, in `ShannonIms.apk` -- Java, little-endian,
//! fixed-size fields -- which is where every layout here comes from. Hence a
//! separate crate: same pipe, different protocol, exactly like several QMI
//! services over one transport.
//!
//! Ids are `0x0dxx` on the wire. They are *not* AIMS's own numbering: AIMS ids
//! start at 10300 and a 76-row table in `vendor.radio.protocol.sit.stream.so`
//! maps them to SIT ids, with a second 59-row table for indications. Both tables
//! are joined against `ImsRilHelper.RilMessageId` in [`msg_id`] and [`ind_id`],
//! so every name here is the vendor's own rather than inferred from a capture.
//!
//! Scope: what an IMS registration and a voice call need. Requests are built,
//! indications are parsed, and nothing here does I/O.

use samsung_sit::{frame_header, SitError};

pub mod call;
pub mod geoloc;
pub mod hidden_menu;
pub mod media;
pub mod pdn;
pub mod registration;

pub use call::{
    build_call_manage, CallManageOp, CALL_ID_ALL,
    build_conf_call_add_remove_user, ConfCallOp, ConfParticipant,
    build_answer, build_dial, build_hangup, parse_call_ring, parse_call_status, CallRing,
    CallState, CallStatus, Clir,
};
pub use hidden_menu::{build_hidden_menu, HiddenMenu, Value, HIDDEN_MENU_MAX_DATA};
pub use pdn::{build_add_pdn_info, ApnCategory, PdnInfo};
pub use registration::{parse_registration, RegState, Registration};

/// Request ids, as SIT message ids.
///
/// Named by joining the AIMS->SIT table at file offset `0x2af88` (76 rows of
/// `{u32 aims_id, u32 sit_id}`) against `ImsRilHelper.RilMessageId`, whose
/// request opcodes satisfy `aims_id = 10200 + opcode`. Two independent sources
/// agree on the first three, which is what pins the join.
pub mod msg_id {
    pub const DIAL: u16 = 0x0d00;
    pub const ANSWER: u16 = 0x0d02;
    pub const HANGUP: u16 = 0x0d03;
    pub const DEREGISTRATION: u16 = 0x0d06;
    pub const HIDDEN_MENU: u16 = 0x0d07;
    pub const ADD_PDN_INFO: u16 = 0x0d08;
    pub const CALL_MANAGE: u16 = 0x0d09;
    pub const SEND_DTMF: u16 = 0x0d0a;
    pub const SET_FRAME_TIME: u16 = 0x0d0b;
    pub const GET_FRAME_TIME: u16 = 0x0d0c;
    pub const CONF_CALL_ADD_REMOVE_USER: u16 = 0x0d12;
    pub const SET_CALL_WAITING: u16 = 0x0d17;
    pub const MEDIA_STATE_IND: u16 = 0x0d30;
    pub const SET_HIDDEN_MENU_ITEM: u16 = 0x0d36;
    pub const GET_HIDDEN_MENU_ITEM: u16 = 0x0d37;
    pub const DEL_PDN_INFO: u16 = 0x0d38;
    pub const STACK_START_REQ: u16 = 0x0d39;
    pub const STACK_STOP_REQ: u16 = 0x0d3a;
    pub const XCAPM_START_REQ: u16 = 0x0d3b;
    pub const XCAPM_STOP_REQ: u16 = 0x0d3c;
    pub const SET_GEO_LOCATION_INFO: u16 = 0x0d62;
    pub const SET_PDN_EST_STATUS: u16 = 0x0d71;
    pub const SET_RTP_THRESHOLD: u16 = 0x0d72;
    pub const COMMON_IMS_SVC_INFO: u16 = 0x0d96;
}

/// Indication ids, as SIT message ids.
///
/// From the second table at file offset `0x2a534` -- the one
/// `ProtocolAimsIndAdapter::GetResultId` walks -- whose result ids satisfy
/// `result_id = 17290 + RILC_UNSOL_*`.
pub mod ind_id {
    pub const CALL_RING: u16 = 0x0d01;
    pub const CALL_STATUS: u16 = 0x0d04;
    pub const REGISTRATION: u16 = 0x0d05;
    pub const CALL_MODIFY: u16 = 0x0d0e;
    pub const FRAME_TIME: u16 = 0x0d11;
    pub const SUPP_SVC_NOTIFICATION: u16 = 0x0d1a;
    pub const NEW_SMS: u16 = 0x0d1e;
    pub const NEW_SMS_STATUS_REPORT: u16 = 0x0d20;
    pub const ON_USSD: u16 = 0x0d21;
    pub const CONFERENCE_CALL_EVENT: u16 = 0x0d23;
    pub const CALL_MANAGE: u16 = 0x0d2f;
    pub const DTMF_EVENT: u16 = 0x0d35;
    pub const VOICE_RTP_QUALITY: u16 = 0x0d74;
    pub const MEDIA_STATUS: u16 = 0x0d75;
    pub const RTP_HEADER_EXTENSION_TYPE: u16 = 0x0d97;
}

/// Name of an AIMS id this crate knows, for diagnostics. `None` for an id
/// outside the group or one the tables do not name.
pub fn message_name(id: u16) -> Option<&'static str> {
    use ind_id as i;
    use msg_id as m;
    Some(match id {
        m::DIAL => "AIMS_DIAL",
        m::ANSWER => "AIMS_ANSWER",
        m::HANGUP => "AIMS_HANGUP",
        m::DEREGISTRATION => "AIMS_DEREGISTRATION",
        m::HIDDEN_MENU => "AIMS_HIDDEN_MENU",
        m::ADD_PDN_INFO => "AIMS_ADD_PDN_INFO",
        m::CALL_MANAGE => "AIMS_CALL_MANAGE",
        m::SEND_DTMF => "AIMS_SEND_DTMF",
        m::SET_FRAME_TIME => "AIMS_SET_FRAME_TIME",
        m::GET_FRAME_TIME => "AIMS_GET_FRAME_TIME",
        m::CONF_CALL_ADD_REMOVE_USER => "AIMS_CONF_CALL_ADD_REMOVE_USER",
        m::SET_CALL_WAITING => "AIMS_SET_CALL_WAITING",
        m::MEDIA_STATE_IND => "AIMS_MEDIA_STATE_IND",
        m::SET_HIDDEN_MENU_ITEM => "AIMS_SET_HIDDEN_MENU_ITEM",
        m::GET_HIDDEN_MENU_ITEM => "AIMS_GET_HIDDEN_MENU_ITEM",
        m::DEL_PDN_INFO => "AIMS_DEL_PDN_INFO",
        m::STACK_START_REQ => "AIMS_STACK_START_REQ",
        m::STACK_STOP_REQ => "AIMS_STACK_STOP_REQ",
        m::XCAPM_START_REQ => "AIMS_XCAPM_START_REQ",
        m::XCAPM_STOP_REQ => "AIMS_XCAPM_STOP_REQ",
        m::SET_GEO_LOCATION_INFO => "AIMS_SET_GEO_LOCATION_INFO",
        m::SET_PDN_EST_STATUS => "AIMS_SET_PDN_EST_STATUS",
        m::SET_RTP_THRESHOLD => "AIMS_SET_RTP_THRESHOLD",
        m::COMMON_IMS_SVC_INFO => "AIMS_COMMON_IMS_SVC_INFO",
        i::CALL_RING => "AIMS_CALL_RING",
        i::CALL_STATUS => "AIMS_CALL_STATUS",
        i::REGISTRATION => "AIMS_REGISTRATION",
        i::CALL_MODIFY => "AIMS_CALL_MODIFY",
        i::FRAME_TIME => "AIMS_FRAME_TIME",
        i::SUPP_SVC_NOTIFICATION => "AIMS_SUPP_SVC_NOTIFICATION",
        i::NEW_SMS => "AIMS_NEW_SMS",
        i::NEW_SMS_STATUS_REPORT => "AIMS_NEW_SMS_STATUS_REPORT",
        i::ON_USSD => "AIMS_ON_USSD",
        i::CONFERENCE_CALL_EVENT => "AIMS_CONFERENCE_CALL_EVENT",
        i::CALL_MANAGE => "AIMS_IND_CALL_MANAGE",
        i::DTMF_EVENT => "AIMS_DTMF_EVENT",
        i::VOICE_RTP_QUALITY => "AIMS_VOICE_RTP_QUALITY",
        i::MEDIA_STATUS => "AIMS_MEDIA_STATUS",
        i::RTP_HEADER_EXTENSION_TYPE => "AIMS_RTP_HEADER_EXTENSION_TYPE",
        _ => return None,
    })
}

/// Wrap an AIMS payload in its SIT envelope.
///
/// The four bytes between the SIT header and the payload are `00000000` on every
/// captured AIMS request on both ports, so there is no in-band stack selector:
/// which of the two SIT ports the frame goes out on *is* the stack. Callers
/// therefore pick a port, not a field.
pub fn frame(id: u16, token: u16, payload: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 4];
    body.extend_from_slice(payload);
    frame_header(id, token, &body)
}

/// Which IMS stack a request is for. The CP numbers them from one, and the
/// capture shows port 0 sending `stack_type` 1 and port 1 sending 2 -- so this
/// agrees with the port rather than replacing it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stack {
    /// `RilReqStackStartReq.mSimStatus`. 1 once the SIM is usable; the one
    /// capture of a 0 is a stop issued before the card came up.
    pub sim_status: u8,
    /// `RilReqStackStartReq.mStackType`.
    pub stack_type: u8,
}

impl Stack {
    /// The stack belonging to a SIT port, with the SIM reported ready.
    pub fn for_port(port: u8) -> Self {
        Stack {
            sim_status: 1,
            stack_type: port + 1,
        }
    }

    fn payload(&self) -> [u8; 2] {
        [self.sim_status, self.stack_type]
    }
}

/// `STACK_START_REQ` (0x0d39) -- bring the CP's IMS stack up.
pub fn build_stack_start(token: u16, stack: Stack) -> Vec<u8> {
    frame(msg_id::STACK_START_REQ, token, &stack.payload())
}

/// `STACK_STOP_REQ` (0x0d3a) -- take it down again.
pub fn build_stack_stop(token: u16, stack: Stack) -> Vec<u8> {
    frame(msg_id::STACK_STOP_REQ, token, &stack.payload())
}

/// `XCAPM_START_REQ` (0x0d3b) -- the XCAP manager, which carries supplementary
/// services (call forwarding, barring) over HTTP. Independent of registration;
/// downstream starts it alongside the stack.
pub fn build_xcapm_start(token: u16, stack: Stack) -> Vec<u8> {
    frame(msg_id::XCAPM_START_REQ, token, &stack.payload())
}

/// `XCAPM_STOP_REQ` (0x0d3c).
pub fn build_xcapm_stop(token: u16, stack: Stack) -> Vec<u8> {
    frame(msg_id::XCAPM_STOP_REQ, token, &stack.payload())
}

/// `GET_HIDDEN_MENU_ITEM` (0x0d37) -- read back one configuration tag.
///
/// Cheap and read-only, which makes it the safe way to ask whether the CP holds
/// any IMS configuration at all: an unprovisioned CP answers success with an
/// all-zero value block.
pub fn build_get_hidden_menu_item(token: u16, tag: u16) -> Vec<u8> {
    frame(msg_id::GET_HIDDEN_MENU_ITEM, token, &tag.to_le_bytes())
}

/// The AIMS payload of a frame: everything after the SIT header and the
/// reserved word for a request/response, or after the header alone for an
/// indication -- the same split SIT itself uses.
pub(crate) fn payload_of(frame: &[u8], indication: bool) -> Result<&[u8], SitError> {
    let off = if indication { 8 } else { 12 };
    frame.get(off..).ok_or(SitError::Truncated)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stack_request_is_two_bytes_after_the_envelope() {
        let f = build_stack_start(0x1b7, Stack::for_port(0));
        assert_eq!(f.len(), 14); // exactly the captured frame size
        assert_eq!(&f[8..], &[0, 0, 0, 0, 1, 1]);

        // Port 1's stack is 2, which is what the second SIT port carried.
        assert_eq!(&build_stack_start(1, Stack::for_port(1))[12..], &[1, 2]);
    }

    #[test]
    fn ids_are_named_from_both_tables() {
        assert_eq!(message_name(0x0d39), Some("AIMS_STACK_START_REQ"));
        assert_eq!(message_name(0x0d05), Some("AIMS_REGISTRATION"));
        assert_eq!(message_name(0x0d62), Some("AIMS_SET_GEO_LOCATION_INFO"));
        assert_eq!(message_name(0x0600), None);
    }
}
