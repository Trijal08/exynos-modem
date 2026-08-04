//! Pure, I/O-free codec for the Samsung SIT wire protocol -- the application
//! layer the Exynos "Shannon" modem's RIL speaks over the WWAN SIT ports
//! (`wwan0sit0`/`wwan0sit1`).
//!
//! This crate owns *only* bytes <-> typed structs. It never touches a file
//! descriptor, a mainloop, or GLib. Transport -- opening the SIT ports, matching
//! responses to tokens, routing unsolicited indications, command timeouts --
//! stays in the caller. Every builder maps one request id and every parser one
//! response/indication id; the types are idiomatic Rust and get reshaped for C
//! at the FFI boundary in a separate crate.
//!
//! Wire layouts are reverse-engineered from the downstream RIL library
//! (`vendor.radio.protocol.sit.*.so`) and pinned against captured frames.

use binrw::{BinRead, BinWrite};

mod bands;
mod builders;
mod call;
mod cell_info;
mod data_call;
mod identity;
mod network;
mod radio;
mod registration;
mod signal;
mod sim;
mod slot_status;
mod sms;
mod time;
mod uicc;
mod versions;

pub use bands::{
    build_set_manual_band_mode_raw, manual_band_mode_from_payload, parse_manual_band_mode,
    BandBlock, ManualBandMode, BLOCKS,
    BLOCK_LEN, PAYLOAD_LEN as MANUAL_BAND_PAYLOAD_LEN,
};
pub use builders::{
    build_carrier_manifest, build_deactivate_data_call, build_device_info,
    build_get_base_band_version, build_get_data_call_list, build_oem_config, build_query,
    build_set_ap_system_time,
    build_set_data_profile, build_set_fast_dormancy_info, build_set_indication_filter,
    build_set_initial_attach_apn, build_set_logical_slot_mapping, build_set_modem_config,
    build_set_preferred_modem, build_set_radio_power, build_set_screen_state,
    build_setup_data_call, apn_type, ApnAuth, AuthType, DeactReason, LogicalSlotMapping,
    PdpType, DEVICE_INFO_FIELD,
};
pub use call::{
    build_answer, build_dial, build_get_call_list, build_hangup, parse_call_list, Call, CallState,
};
pub use cell_info::{
    parse_cell_info, parse_cell_info_list, parse_cell_info_nr_list, CellInfoGsm, CellInfoList,
    CellInfoLte, CellInfoNr, CellInfoWcdma,
};
pub use data_call::{parse_data_call, parse_data_call_list, DataCall, IpPair, Pcscf};
pub use identity::{
    parse_base_band_version, parse_imei, parse_software_version, BaseBandVersion, MAX_IMEI_LEN,
    MAX_IMEISV_LEN, SOFTWARE_VERSION_LEN, VERSION_ALL_FIELDS,
};
pub use network::{
    build_get_allowed_network_type_bitmap, build_set_allowed_network_type_bitmap,
    build_set_network_selection_auto, build_set_network_selection_manual, build_start_network_scan,
    build_stop_network_scan, parse_allowed_network_type_bitmap, parse_net_scan_result,
    parse_network_selection_manual_ack, parse_network_selection_mode, parse_ps_service,
    parse_radio_capability,
    NetworkGenerations, NetworkSelectionMode, ScannedNetwork, SCAN_RAT_LTE,
};
pub use radio::{parse_radio_state, RadioState};
pub use registration::{
    parse_operator, parse_registration, parse_registration_failed, Operator, Registration,
    RegistrationFailure,
};
pub use signal::{parse_signal, GsmSignal, LteSignal, Nr5gSignal, Signal, WcdmaSignal};
pub use sim::{
    app_state, build_get_facility_lock, build_sim_io, parse_carrier_sim_info, parse_facility_lock,
    parse_sim_io, parse_sim_status, pin_state, sim_io_cmd, CarrierSimInfo, SimApp, SimIoRequest,
    SimIoResponse, SimStatus, SIM_IO_MAX_AID, SIM_IO_MAX_DATA, SIM_IO_MAX_PATH,
};
pub use slot_status::{parse_sim_slot_status, SimPort, SimSlot, SimSlotStatus};
pub use sms::{
    build_get_smsc_address, build_ims_send_sms, build_send_sms, build_sms_ack, parse_new_sms,
    parse_send_sms_result, parse_smsc_address, SmsDeliver, MAX_SMSC_LEN, MAX_TPDU_LEN,
};
pub use time::{parse_nitz_time, NitzTime};
pub use uicc::{parse_file_control_parameters, EfStructure, FileControlParameters};
pub use versions::{
    parse_struct_versions, StructVersions, CELL_INFO_VERSION, SIGNAL_STRENGTH_VERSION,
};

/// Bytes before an *indication*'s payload: type, rfu, id, length, and the two
/// low bytes of the token slot. A request/response header is really 10 bytes
/// (see [`SitHeader`]), but every builder here writes its four `@8..=11` bytes
/// as part of the body, so this stays the framing unit.
pub const HEADER_SIZE: usize = 8;
/// Bytes between [`HEADER_SIZE`] and a *response*'s payload: the token's high
/// half, the status byte and its pad.
pub const STATUS_SIZE: usize = 4;
/// Offset of a response's status byte: immediately after the 10-byte header.
pub const STATUS_OFFSET: usize = 10;
/// Longest APN the CP accepts in a data profile / setup request.
pub const MAX_APN_LEN: usize = 100;
/// Longest username or password: the RIL copies at most 49 bytes into a
/// 50-byte slot, so the field is 49 characters plus a NUL.
pub const MAX_CREDENTIAL_LEN: usize = 49;
/// The slot-status table always carries this many physical-slot records.
pub const MAX_SLOTS: usize = 4;
/// Maximum ports per physical slot (modern MEP layout).
pub const MAX_PORTS: usize = 4;
/// SHA-1 length carried in the carrier-config manifest.
pub const SHA1_LEN: usize = 20;

/// SIT message type (first header byte).
pub mod msg_type {
    pub const REQUEST: u8 = 0;
    pub const RESPONSE: u8 = 1;
    pub const INDICATION: u8 = 2;
}

/// SIT message ids the crate builds or parses (full inventory in
/// `research/sit-protocol.md`).
pub mod msg_id {
    pub const GET_CALL_LIST: u16 = 0x0000;
    pub const DIAL: u16 = 0x0001;
    pub const LAST_CALL_FAIL_CAUSE: u16 = 0x0002;
    pub const ANSWER: u16 = 0x0004;
    pub const HANGUP: u16 = 0x0008;
    pub const CALL_STATE_CHANGED: u16 = 0x0009;
    pub const SEND_SMS: u16 = 0x0100;
    pub const SEND_SMS_EXPECT_MORE: u16 = 0x0101;
    pub const SMS_ACK: u16 = 0x0102;
    pub const GET_SMSC_ADDRESS: u16 = 0x0108;
    pub const NEW_SMS: u16 = 0x010c;
    pub const NEW_SMS_STATUS_REPORT: u16 = 0x010d;
    pub const GET_SIM_STATUS: u16 = 0x0200;
    pub const SIM_IO: u16 = 0x0208;
    pub const GET_FACILITY_LOCK: u16 = 0x0209;
    pub const GET_SIM_SLOT_STATUS: u16 = 0x024d;
    pub const SIM_SLOT_STATUS_CHANGED: u16 = 0x024e;
    pub const SET_LOGICAL_SLOT_MAPPING: u16 = 0x0250;
    pub const GET_IMEI: u16 = 0x0401;
    pub const GET_IMEISV: u16 = 0x0402;
    pub const GET_BASE_BAND_VERSION: u16 = 0x0901;
    pub const SETUP_DATA_CALL: u16 = 0x0600;
    pub const DEACTIVATE_DATA_CALL: u16 = 0x0601;
    pub const GET_DATA_CALL_LIST: u16 = 0x0602;
    pub const SET_INITIAL_ATTACH_APN: u16 = 0x0603;
    pub const DATA_CALL_LIST_CHANGED: u16 = 0x0604;
    pub const SET_FAST_DORMANCY_INFO: u16 = 0x0605;
    pub const SET_DATA_PROFILE: u16 = 0x0613;
    pub const GET_VOICE_REGISTRATION: u16 = 0x0700;
    pub const GET_DATA_REGISTRATION: u16 = 0x0701;
    pub const GET_OPERATOR: u16 = 0x0702;
    pub const QUERY_NETWORK_SELECTION_MODE: u16 = 0x0703;
    pub const SET_NETWORK_SELECTION_AUTO: u16 = 0x0704;
    pub const SET_NETWORK_SELECTION_MANUAL: u16 = 0x0705;
    pub const GET_RADIO_CAPABILITY: u16 = 0x0718;
    pub const GET_CELL_INFO_LIST: u16 = 0x070c;
    pub const SERVING_NETWORK: u16 = 0x070e;
    pub const GET_PS_SERVICE: u16 = 0x0711;
    pub const GET_MANUAL_BAND_MODE: u16 = 0x0730;
    pub const SET_MANUAL_BAND_MODE: u16 = 0x0731;
    pub const NETWORK_SCAN: u16 = 0x0734;
    pub const NET_SCAN_RESULT: u16 = 0x0736;
    pub const REGISTRATION_FAILED: u16 = 0x074a;
    pub const SET_ALLOWED_NETWORK_TYPE_BITMAP: u16 = 0x074f;
    pub const GET_ALLOWED_NETWORK_TYPE_BITMAP: u16 = 0x0750;
    pub const SET_PREFERRED_DATA_MODEM: u16 = 0x0740;
    pub const SET_RADIO_POWER: u16 = 0x0800;
    pub const GET_RADIO_POWER: u16 = 0x0801;
    pub const RADIO_STATE_CHANGED: u16 = 0x0802;
    pub const GET_SIGNAL_STRENGTH: u16 = 0x0900;
    pub const SET_SCREEN_STATE: u16 = 0x0902;
    pub const SIGNAL_STRENGTH_CHANGED: u16 = 0x0906;
    pub const DEVICE_INFO: u16 = 0x0922;
    pub const SET_INDICATION_FILTER: u16 = 0x0928;
    pub const SET_MODEM_CONFIG: u16 = 0x093f;
    pub const SET_AP_SYSTEM_TIME: u16 = 0x0949;
    pub const GET_NITZ_TIME: u16 = 0x0955;
    /// The CP pushing a NITZ as it arrives: the `GET_NITZ_TIME` payload with no
    /// status word, so 33 bytes rather than 37.
    pub const NITZ_TIME_RECEIVED: u16 = 0x0905;
    /// SMS over IMS: the same three roles as the classic group, used while the
    /// CP is IMS-registered.
    pub const IMS_SEND_SMS: u16 = 0x0d1b;
    pub const IMS_SMS_ACK: u16 = 0x0d1d;
    pub const IMS_NEW_SMS: u16 = 0x0d1e;
    pub const CARRIER_CONFIG_MANIFEST: u16 = 0x4600;
    pub const CARRIER_CONFIG_SIM_INFO: u16 = 0x4602;
    pub const OEM_CONFIG: u16 = 0x4605;
}

/// The application header, as this crate frames it: 8 bytes with a 16-bit
/// token.
///
/// The CP's own header is **10 bytes with a `u32` token at `@6`** --
/// `ProtocolBaseAdapter::GetToken` reads `*(u32 *)(msg + 6)`, and only for
/// request/response; an indication has no token and its payload starts at `@8`.
/// Keeping the low half here is safe because the token counter is a `u16`, so
/// `@8`/`@9` are always zero on the wire either way, and it keeps the builders'
/// body offsets unchanged. It does mean those two bytes are *not* a status:
/// a response's status is the single byte at [`STATUS_OFFSET`]. See
/// `research/sit-protocol.md`.
#[derive(Debug, Clone, PartialEq, Eq, BinRead, BinWrite)]
#[brw(little)]
pub struct SitHeader {
    pub msg_type: u8,
    pub reserved: u8,
    pub id: u16,
    /// Total frame length *including* this header.
    pub length: u16,
    /// Low half of the CP's 32-bit token.
    pub token: u16,
}

impl SitHeader {
    /// Parse just the header off the front of a frame.
    pub fn parse(frame: &[u8]) -> Result<Self, SitError> {
        SitHeader::read(&mut binrw::io::Cursor::new(frame)).map_err(binrw_err)
    }

    /// Serialize the 8-byte header.
    pub fn to_bytes(&self) -> Result<Vec<u8>, SitError> {
        let mut cur = binrw::io::Cursor::new(Vec::with_capacity(HEADER_SIZE));
        self.write(&mut cur).map_err(binrw_err)?;
        Ok(cur.into_inner())
    }
}

/// Errors this codec can produce.
#[derive(Debug)]
pub enum SitError {
    /// A data request needs a non-empty APN.
    ApnRequired,
    /// A fixed string field (APN/model/build/directory) exceeds its wire slot.
    ArgTooLong(&'static str),
    /// A count/index argument is out of range.
    ArgOutOfRange(&'static str),
    /// The frame's message id was not the one being parsed.
    UnexpectedMessage { want: u16, got: u16 },
    /// A response parser was handed a non-response frame.
    NotAResponse,
    /// An indication parser was handed a non-indication frame.
    NotAnIndication,
    /// The CP rejected the request: its status byte at [`STATUS_OFFSET`] was
    /// non-zero. The value is the RCM result code, which the downstream RIL
    /// maps to an Android `RIL_Errno` (see [`status_name`]).
    CpStatus(u8),
    /// The frame ended before a required field.
    Truncated,
    /// The slot-status count byte exceeds [`MAX_SLOTS`].
    TooManySlots(u8),
    /// A length-prefixed field exceeds its wire slot / the layout is unknown.
    FieldTooLong(&'static str),
    /// An unrecognized/unsupported layout size, record type, or field value;
    /// `what` names the axis and `value` is the offending number.
    Unsupported { what: &'static str, value: usize },
    /// A generic malformed-frame condition.
    Malformed(&'static str),
    /// The frame was malformed / truncated (binrw parser).
    Binrw(String),
}

impl std::fmt::Display for SitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SitError::ApnRequired => write!(f, "an APN is required"),
            SitError::ArgTooLong(what) => write!(f, "SIT {what} is too long for its field"),
            SitError::ArgOutOfRange(what) => write!(f, "SIT {what} is out of range"),
            SitError::UnexpectedMessage { want, got } => {
                write!(f, "expected SIT message 0x{want:04x}, got 0x{got:04x}")
            }
            SitError::NotAResponse => write!(f, "SIT message is not a response"),
            SitError::NotAnIndication => write!(f, "SIT message is not an indication"),
            SitError::CpStatus(s) => {
                write!(
                    f,
                    "SIT request rejected by the CP: status {s} ({})",
                    status_name(*s)
                )
            }
            SitError::Truncated => write!(f, "SIT frame is truncated"),
            SitError::TooManySlots(n) => write!(f, "SIT slot status reports {n} slots"),
            SitError::FieldTooLong(field) => write!(f, "SIT {field} field exceeds its wire slot"),
            SitError::Unsupported { what, value } => {
                write!(f, "unsupported SIT {what} ({value})")
            }
            SitError::Malformed(what) => write!(f, "malformed SIT {what}"),
            SitError::Binrw(e) => write!(f, "malformed SIT frame: {e}"),
        }
    }
}

impl std::error::Error for SitError {}

/// Name of an RCM result code, for error messages.
///
/// The downstream RIL turns this byte into an Android `RIL_Errno` through a
/// 33-entry table (`vendor.radio.protocol.sit.base.so`, `.rodata @ 0x80d8`):
/// the identity for 0..=17, then vendor-specific. Only the identity range is
/// named here -- above it the mapping is to error *values* the AOSP enum does
/// not name, so the number itself is the more honest thing to print.
pub fn status_name(code: u8) -> &'static str {
    match code {
        0 => "SUCCESS",
        1 => "RADIO_NOT_AVAILABLE",
        2 => "GENERIC_FAILURE",
        3 => "PASSWORD_INCORRECT",
        4 => "SIM_PIN2",
        5 => "SIM_PUK2",
        6 => "REQUEST_NOT_SUPPORTED",
        7 => "CANCELLED",
        8 => "OP_NOT_ALLOWED_DURING_VOICE_CALL",
        9 => "OP_NOT_ALLOWED_BEFORE_REG_TO_NW",
        10 => "SMS_SEND_FAIL_RETRY",
        11 => "SIM_ABSENT",
        12 => "SUBSCRIPTION_NOT_AVAILABLE",
        13 => "MODE_NOT_SUPPORTED",
        14 => "FDN_CHECK_FAILURE",
        15 => "ILLEGAL_SIM_OR_ME",
        16 => "MISSING_RESOURCE",
        17 => "NO_SUCH_ELEMENT",
        18 => "SIM_FULL",
        22 => "REQUEST_NOT_SUPPORTED",
        30 => "NO_MEMORY",
        32 => "NO_RESOURCES",
        19..=21 | 23 | 24 | 31 => "GENERIC_FAILURE",
        _ => "unknown",
    }
}

pub(crate) fn binrw_err(e: binrw::Error) -> SitError {
    SitError::Binrw(e.to_string())
}

/// Copy the first `len` bytes of a fixed wire slot, rejecting an over-long len.
/// The array size `N` *is* the field maximum (ATR 33, EID 16, ICCID 10, AID 16).
pub(crate) fn valid_slice<const N: usize>(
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

/// Wrap a request body in the 8-byte SIT header. Serializing a fixed header of
/// `u8`/`u16` fields cannot fail.
///
/// Note the body starts at `@8`, i.e. it *includes* the four reserved bytes
/// every documented layout shows before the payload at `@12`. A caller building
/// a probe by hand almost always wants four zero bytes first; see
/// [`build_query`], which is that frame with an empty payload.
pub fn frame_header(id: u16, token: u16, body: &[u8]) -> Vec<u8> {
    let total = HEADER_SIZE + body.len();
    let hdr = SitHeader {
        msg_type: msg_type::REQUEST,
        reserved: 0,
        id,
        length: total as u16,
        token,
    };
    let mut out = hdr
        .to_bytes()
        .expect("SIT header serialization is infallible");
    out.extend_from_slice(body);
    out
}

// ---- little-endian slice readers (bounds-checked) ----

pub(crate) fn le16(b: &[u8], off: usize) -> Result<u16, SitError> {
    Ok(u16::from_le_bytes([
        *b.get(off).ok_or(SitError::Truncated)?,
        *b.get(off + 1).ok_or(SitError::Truncated)?,
    ]))
}

pub(crate) fn le32(b: &[u8], off: usize) -> Result<u32, SitError> {
    Ok(u32::from_le_bytes([
        *b.get(off).ok_or(SitError::Truncated)?,
        *b.get(off + 1).ok_or(SitError::Truncated)?,
        *b.get(off + 2).ok_or(SitError::Truncated)?,
        *b.get(off + 3).ok_or(SitError::Truncated)?,
    ]))
}

/// Peek the declared total frame length (including the header) from a possibly
/// partial buffer, for stream reassembly on the transport side. Needs at least
/// the 8-byte header.
pub fn frame_length(buf: &[u8]) -> Result<u16, SitError> {
    if buf.len() < HEADER_SIZE {
        return Err(SitError::Truncated);
    }
    let len = le16(buf, 4)?;
    if (len as usize) < HEADER_SIZE {
        return Err(SitError::Malformed("frame length"));
    }
    Ok(len)
}

/// Validate that a frame matches one of the allowed `(id, msg_type)` pairs and --
/// for a response -- carries a zero transport status word. This is the shared
/// preamble behind every parser: whichever parser the caller reaches for, a
/// wrong id, wrong direction, or CP error status maps to the same
/// `UnexpectedMessage` / `NotAResponse` / `NotAnIndication` / `CpStatus`
/// error. Returns the parsed header so a caller accepting several ids can branch
/// on `hdr.id`.
pub(crate) fn expect_message(frame: &[u8], allowed: &[(u16, u8)]) -> Result<SitHeader, SitError> {
    let hdr = SitHeader::parse(frame)?;
    let Some(&(_, kind)) = allowed.iter().find(|(id, _)| *id == hdr.id) else {
        return Err(SitError::UnexpectedMessage {
            want: allowed[0].0,
            got: hdr.id,
        });
    };
    if hdr.msg_type != kind {
        return Err(if kind == msg_type::RESPONSE {
            SitError::NotAResponse
        } else {
            SitError::NotAnIndication
        });
    }
    if kind == msg_type::RESPONSE {
        let status = *frame.get(STATUS_OFFSET).ok_or(SitError::Truncated)?;
        if status != 0 {
            return Err(SitError::CpStatus(status));
        }
    }
    Ok(hdr)
}

/// Name of a message id this crate knows, for diagnostics.
///
/// Only covers ids in [`msg_id`] -- the ones this codec builds or parses. The
/// full downstream inventory is in `research/sit-protocol.md`; an id missing
/// here is not necessarily unknown, just not implemented.
pub fn message_name(id: u16) -> Option<&'static str> {
    match id {
        msg_id::GET_CALL_LIST => Some("GET_CALL_LIST"),
        msg_id::DIAL => Some("DIAL"),
        msg_id::LAST_CALL_FAIL_CAUSE => Some("LAST_CALL_FAIL_CAUSE"),
        msg_id::ANSWER => Some("ANSWER"),
        msg_id::HANGUP => Some("HANGUP"),
        msg_id::CALL_STATE_CHANGED => Some("CALL_STATE_CHANGED"),
        msg_id::SEND_SMS => Some("SEND_SMS"),
        msg_id::SEND_SMS_EXPECT_MORE => Some("SEND_SMS_EXPECT_MORE"),
        msg_id::SMS_ACK => Some("SMS_ACK"),
        msg_id::GET_SMSC_ADDRESS => Some("GET_SMSC_ADDRESS"),
        msg_id::NEW_SMS => Some("NEW_SMS"),
        msg_id::NEW_SMS_STATUS_REPORT => Some("NEW_SMS_STATUS_REPORT"),
        msg_id::GET_SIM_STATUS => Some("GET_SIM_STATUS"),
        msg_id::SIM_IO => Some("SIM_IO"),
        msg_id::GET_FACILITY_LOCK => Some("GET_FACILITY_LOCK"),
        msg_id::GET_SIM_SLOT_STATUS => Some("GET_SIM_SLOT_STATUS"),
        msg_id::SIM_SLOT_STATUS_CHANGED => Some("SIM_SLOT_STATUS_CHANGED"),
        msg_id::SET_LOGICAL_SLOT_MAPPING => Some("SET_LOGICAL_SLOT_MAPPING"),
        msg_id::GET_IMEI => Some("GET_IMEI"),
        msg_id::GET_IMEISV => Some("GET_IMEISV"),
        msg_id::GET_BASE_BAND_VERSION => Some("GET_BASE_BAND_VERSION"),
        msg_id::SETUP_DATA_CALL => Some("SETUP_DATA_CALL"),
        msg_id::DEACTIVATE_DATA_CALL => Some("DEACTIVATE_DATA_CALL"),
        msg_id::GET_DATA_CALL_LIST => Some("GET_DATA_CALL_LIST"),
        msg_id::SET_INITIAL_ATTACH_APN => Some("SET_INITIAL_ATTACH_APN"),
        msg_id::DATA_CALL_LIST_CHANGED => Some("DATA_CALL_LIST_CHANGED"),
        msg_id::SET_FAST_DORMANCY_INFO => Some("SET_FAST_DORMANCY_INFO"),
        msg_id::SET_DATA_PROFILE => Some("SET_DATA_PROFILE"),
        msg_id::GET_VOICE_REGISTRATION => Some("GET_VOICE_REGISTRATION"),
        msg_id::GET_DATA_REGISTRATION => Some("GET_DATA_REGISTRATION"),
        msg_id::GET_OPERATOR => Some("GET_OPERATOR"),
        msg_id::QUERY_NETWORK_SELECTION_MODE => Some("QUERY_NETWORK_SELECTION_MODE"),
        msg_id::SET_NETWORK_SELECTION_AUTO => Some("SET_NETWORK_SELECTION_AUTO"),
        msg_id::SET_NETWORK_SELECTION_MANUAL => Some("SET_NETWORK_SELECTION_MANUAL"),
        msg_id::GET_RADIO_CAPABILITY => Some("GET_RADIO_CAPABILITY"),
        msg_id::GET_CELL_INFO_LIST => Some("GET_CELL_INFO_LIST"),
        msg_id::SERVING_NETWORK => Some("SERVING_NETWORK"),
        msg_id::GET_PS_SERVICE => Some("GET_PS_SERVICE"),
        msg_id::GET_MANUAL_BAND_MODE => Some("GET_MANUAL_BAND_MODE"),
        msg_id::SET_MANUAL_BAND_MODE => Some("SET_MANUAL_BAND_MODE"),
        msg_id::NETWORK_SCAN => Some("NETWORK_SCAN"),
        msg_id::NET_SCAN_RESULT => Some("NET_SCAN_RESULT"),
        msg_id::REGISTRATION_FAILED => Some("REGISTRATION_FAILED"),
        msg_id::SET_ALLOWED_NETWORK_TYPE_BITMAP => Some("SET_ALLOWED_NETWORK_TYPE_BITMAP"),
        msg_id::GET_ALLOWED_NETWORK_TYPE_BITMAP => Some("GET_ALLOWED_NETWORK_TYPE_BITMAP"),
        msg_id::SET_PREFERRED_DATA_MODEM => Some("SET_PREFERRED_DATA_MODEM"),
        msg_id::SET_RADIO_POWER => Some("SET_RADIO_POWER"),
        msg_id::GET_RADIO_POWER => Some("GET_RADIO_POWER"),
        msg_id::RADIO_STATE_CHANGED => Some("RADIO_STATE_CHANGED"),
        msg_id::GET_SIGNAL_STRENGTH => Some("GET_SIGNAL_STRENGTH"),
        msg_id::SET_SCREEN_STATE => Some("SET_SCREEN_STATE"),
        msg_id::SIGNAL_STRENGTH_CHANGED => Some("SIGNAL_STRENGTH_CHANGED"),
        msg_id::DEVICE_INFO => Some("DEVICE_INFO"),
        msg_id::SET_INDICATION_FILTER => Some("SET_INDICATION_FILTER"),
        msg_id::SET_MODEM_CONFIG => Some("SET_MODEM_CONFIG"),
        msg_id::SET_AP_SYSTEM_TIME => Some("SET_AP_SYSTEM_TIME"),
        msg_id::GET_NITZ_TIME => Some("GET_NITZ_TIME"),
        msg_id::NITZ_TIME_RECEIVED => Some("NITZ_TIME_RECEIVED"),
        msg_id::IMS_SEND_SMS => Some("IMS_SEND_SMS"),
        msg_id::IMS_SMS_ACK => Some("IMS_SMS_ACK"),
        msg_id::IMS_NEW_SMS => Some("IMS_NEW_SMS"),
        msg_id::CARRIER_CONFIG_MANIFEST => Some("CARRIER_CONFIG_MANIFEST"),
        msg_id::CARRIER_CONFIG_SIM_INFO => Some("CARRIER_CONFIG_SIM_INFO"),
        msg_id::OEM_CONFIG => Some("OEM_CONFIG"),
        _ => None,
    }
}

/// Convenience wrapper over [`expect_message`] for the common single-id response.
pub(crate) fn expect_ok_response(frame: &[u8], want: u16) -> Result<SitHeader, SitError> {
    expect_message(frame, &[(want, msg_type::RESPONSE)])
}
