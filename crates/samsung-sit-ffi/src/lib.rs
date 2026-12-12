//! C ABI over [`samsung_sit`]: the boundary a C caller uses to build and parse
//! SIT frames without owning the wire codec.
//!
//! The ABI is plain C so this crate stays free of any host runtime: builders hand
//! back a heap byte buffer via out-params, parsers fill a caller-provided
//! `#[repr(C)]` struct (one per parsed message), and errors are a
//! [`SamsungSitStatus`] code plus a thread-local message. A caller wraps these in
//! its own types -- e.g. `GByteArray`/`GError` behind a thin C adapter -- so its
//! transport and mainloop code is untouched. See `include/samsung_sit_ffi.h`.
//!
//! ## Pointer contract (all functions)
//! * Every `*out`/`*out_len`/`out_*` pointer must be non-null and writable;
//!   a null one yields [`SamsungSitStatus::NullPointer`] and nothing is written.
//! * Input `data`/`len` must describe a readable buffer; C strings must be
//!   NUL-terminated and UTF-8 (else [`SamsungSitStatus::Utf8`]).
//! * Byte buffers returned by `samsung_sit_build_*` are freed with
//!   [`samsung_sit_buf_free`]; the cell-info array with
//!   [`samsung_sit_cell_info_list_free`]. Freeing anything else, or double
//!   freeing, is undefined.
//! * On any non-`Ok` return the out-params are left untouched.

#![allow(clippy::missing_safety_doc)]

use core::ffi::{c_char, CStr};
use std::cell::RefCell;
use std::ffi::CString;

use samsung_sit::SitError;

mod aims;
mod builders;
mod carrier_db;
mod ims_config;
mod parsers;
mod structs;

pub use aims::*;
pub use carrier_db::*;
pub use ims_config::*;
pub use structs::*;

/// SIM-slot table dimensions, surfaced to C for the fixed-size arrays in
/// [`SamsungSitSimSlotStatus`]. Defined here (not imported) so the generated
/// header carries their `#define`s; the asserts keep them locked to the codec.
pub const MAX_SLOTS: usize = 4;
pub const MAX_PORTS: usize = 4;
const _: () = assert!(MAX_SLOTS == samsung_sit::MAX_SLOTS);
const _: () = assert!(MAX_PORTS == samsung_sit::MAX_PORTS);

/// Applications a [`SamsungSitSimStatus`] carries. RIL's own cap; the captured
/// cards report two (a USIM and a PKCS-15 application).
pub const MAX_APPS: usize = 8;
/// Buffer a caller must provide to `samsung_sit_parse_smsc_address`.
pub const MAX_SMSC_LEN: usize = 12;
const _: () = assert!(MAX_SMSC_LEN == samsung_sit::MAX_SMSC_LEN);

/// Size of each string field in a [`SamsungSitBaseBandVersion`], the longest
/// the 0x0901 block carries plus a NUL.
pub const MAX_VERSION_FIELD: usize = 33;
/// Selector asking 0x0901 for every field; the only one downstream sends.
pub const VERSION_ALL_FIELDS: u8 = 0xff;
const _: () = assert!(VERSION_ALL_FIELDS == samsung_sit::VERSION_ALL_FIELDS);

/// Size of each string field in `samsung_sit_build_device_info`, NUL included.
pub const MAX_DEVICE_INFO_FIELD: usize = 32;
const _: () = assert!(MAX_DEVICE_INFO_FIELD == samsung_sit::DEVICE_INFO_FIELD);

/// Buffer a caller must provide to `samsung_sit_parse_imei`.
pub const MAX_IMEI_LEN: usize = 15;
const _: () = assert!(MAX_IMEI_LEN == samsung_sit::MAX_IMEI_LEN);

/// Band-list slots in a [`SamsungSitManualBandMode`]. The LTE bitmap is ten
/// bytes, so eighty is every band it can name.
pub const MAX_BANDS: usize = 80;
/// Payload slot in a [`SamsungSitManualBandMode`]: the 0x0730 response's own 87
/// bytes, which the setters build a request from.
pub const MAX_BAND_PAYLOAD: usize = 87;
const _: () = assert!(MAX_BAND_PAYLOAD == samsung_sit::MANUAL_BAND_PAYLOAD_LEN);

/// Buffer a caller must provide to `samsung_sit_parse_software_version`, and
/// the exact length `samsung_sit_build_oem_config` wants back.
pub const SOFTWARE_VERSION_LEN: usize = 2;
const _: () = assert!(SOFTWARE_VERSION_LEN == samsung_sit::SOFTWARE_VERSION_LEN);

/// PDU slot of a [`SamsungSitSmsDeliver`]. Both deliver indications are fixed
/// frames whose PDU cannot exceed this; a literal so it reaches the header.
pub const MAX_SMS_PDU: usize = 244;
const _: () = assert!(MAX_SMS_PDU == samsung_sit::MAX_TPDU_LEN);

/// Longest cell broadcast page a caller must have room for. A GSM CBS message
/// is 88 bytes; the UMTS and LTE forms carry up to 1252, and the CP reports the
/// length as a signed short, so this is the widest it can legitimately be.
pub const MAX_CBS_PAGE: usize = 1252;
/// Most cell broadcast ranges the CP accepts, and so the most it can report.
pub const MAX_BROADCAST_RANGES: usize = 50;
const _: () = assert!(MAX_BROADCAST_RANGES == samsung_sit::MAX_RANGES);

/// Data slot of a [`SamsungSitSimIoResponse`]. A literal so it reaches the
/// generated header; the assert keeps it locked to the codec's own maximum.
pub const MAX_SIM_IO_DATA: usize = 512;
const _: () = assert!(MAX_SIM_IO_DATA == samsung_sit::SIM_IO_MAX_DATA);

/// Result code returned by every FFI entry point. `Ok` is 0; the rest mirror
/// [`SitError`], with three extra codes for FFI-boundary faults.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SamsungSitStatus {
    Ok = 0,
    ApnRequired = 1,
    ArgTooLong = 2,
    ArgOutOfRange = 3,
    UnexpectedMessage = 4,
    NotAResponse = 5,
    NotAnIndication = 6,
    /// The CP rejected the request; its status byte said so.
    CpStatus = 7,
    Truncated = 8,
    TooManySlots = 9,
    FieldTooLong = 10,
    Unsupported = 11,
    Malformed = 12,
    Binrw = 13,
    /// A required pointer argument was null.
    NullPointer = 14,
    /// A C string argument was not valid UTF-8.
    Utf8 = 15,
}

/// Radio power state exposed to C.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SamsungSitRadioState {
    Unknown = 0,
    Off = 1,
    On = 2,
}

/// LTE voice-over-PS capability. Unknown is not an explicit network refusal.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SamsungSitVopsSupport {
    Unknown = 0,
    Unsupported = 1,
    Supported = 2,
}

impl From<Option<bool>> for SamsungSitVopsSupport {
    fn from(value: Option<bool>) -> Self {
        match value {
            None => Self::Unknown,
            Some(false) => Self::Unsupported,
            Some(true) => Self::Supported,
        }
    }
}

/// How the CP is choosing a network: the CP's own numbering.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SamsungSitNetworkSelectionMode {
    Automatic = 0,
    Manual = 1,
}

/// Address families to ask the network for in a data context. The values are
/// the CP's own (`IP`, `IPV6`, `IPV4V6`), so they also match the `addr_type` a
/// data-call response reports back.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SamsungSitPdpType {
    Ipv4 = 1,
    Ipv6 = 2,
    Ipv4v6 = 3,
}

/// Why a data call is being torn down. `PdpReset` is the RIL's own
/// `DEACT_REASON_PDP_RESET`, which a context the CP refuses to drop normally
/// does respond to.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SamsungSitDeactReason {
    Normal = 0,
    PdpReset = 2,
}

impl From<SamsungSitDeactReason> for samsung_sit::DeactReason {
    fn from(r: SamsungSitDeactReason) -> Self {
        match r {
            SamsungSitDeactReason::Normal => Self::Normal,
            SamsungSitDeactReason::PdpReset => Self::PdpReset,
        }
    }
}

impl From<SamsungSitPdpType> for samsung_sit::PdpType {
    fn from(p: SamsungSitPdpType) -> Self {
        match p {
            SamsungSitPdpType::Ipv4 => Self::Ipv4,
            SamsungSitPdpType::Ipv6 => Self::Ipv6,
            SamsungSitPdpType::Ipv4v6 => Self::Ipv4v6,
        }
    }
}

impl From<&SitError> for SamsungSitStatus {
    fn from(e: &SitError) -> Self {
        match e {
            SitError::ApnRequired => Self::ApnRequired,
            SitError::ArgTooLong(_) => Self::ArgTooLong,
            SitError::ArgOutOfRange(_) => Self::ArgOutOfRange,
            SitError::UnexpectedMessage { .. } => Self::UnexpectedMessage,
            SitError::NotAResponse => Self::NotAResponse,
            SitError::NotAnIndication => Self::NotAnIndication,
            SitError::CpStatus(_) => Self::CpStatus,
            SitError::Truncated => Self::Truncated,
            SitError::TooManySlots(_) => Self::TooManySlots,
            SitError::FieldTooLong(_) => Self::FieldTooLong,
            SitError::Unsupported { .. } => Self::Unsupported,
            SitError::Malformed(_) => Self::Malformed,
            SitError::Binrw(_) => Self::Binrw,
        }
    }
}

thread_local! {
    /// Last codec error on this thread, as a C string. Valid until the next
    /// `samsung_sit_*` call on the same thread replaces it.
    static LAST_ERROR: RefCell<Option<CString>> = const { RefCell::new(None) };
}

/// Record `e`'s full message for [`samsung_sit_last_error_message`] and map it
/// to a status code.
pub(crate) fn status_from_err(e: &SitError) -> SamsungSitStatus {
    set_last_error(e.to_string());
    SamsungSitStatus::from(e)
}

/// Record a message for [`samsung_sit_last_error_message`], for the callers
/// whose errors are not the codec's own.
pub(crate) fn set_last_error(message: String) {
    let msg = CString::new(message)
        .unwrap_or_else(|_| CString::new("malformed error message").expect("no interior NUL"));
    LAST_ERROR.with(|c| *c.borrow_mut() = Some(msg));
}

/// The full text of the last codec error on this thread, or null if none. The
/// pointer is owned by the shim and valid only until the next call on this
/// thread; copy it before then.
#[no_mangle]
pub extern "C" fn samsung_sit_last_error_message() -> *const c_char {
    LAST_ERROR.with(|c| match &*c.borrow() {
        Some(s) => s.as_ptr(),
        None => core::ptr::null(),
    })
}

/// A static, human-readable name for a status code (never null).
#[no_mangle]
pub extern "C" fn samsung_sit_status_name(status: SamsungSitStatus) -> *const c_char {
    let s: &[u8] = match status {
        SamsungSitStatus::Ok => b"ok\0",
        SamsungSitStatus::ApnRequired => b"apn required\0",
        SamsungSitStatus::ArgTooLong => b"argument too long\0",
        SamsungSitStatus::ArgOutOfRange => b"argument out of range\0",
        SamsungSitStatus::UnexpectedMessage => b"unexpected message id\0",
        SamsungSitStatus::NotAResponse => b"not a response\0",
        SamsungSitStatus::NotAnIndication => b"not an indication\0",
        SamsungSitStatus::CpStatus => b"CP rejected the request\0",
        SamsungSitStatus::Truncated => b"truncated frame\0",
        SamsungSitStatus::TooManySlots => b"too many slots\0",
        SamsungSitStatus::FieldTooLong => b"field too long\0",
        SamsungSitStatus::Unsupported => b"unsupported layout\0",
        SamsungSitStatus::Malformed => b"malformed frame\0",
        SamsungSitStatus::Binrw => b"malformed frame\0",
        SamsungSitStatus::NullPointer => b"null pointer argument\0",
        SamsungSitStatus::Utf8 => b"invalid utf-8 argument\0",
    };
    s.as_ptr().cast()
}

// ---- shared marshalling helpers ----

/// Hand a byte frame to the caller through `out`/`out_len` (freed with
/// [`samsung_sit_buf_free`]).
pub(crate) fn emit_bytes(
    bytes: Vec<u8>,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    if out.is_null() || out_len.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let boxed = bytes.into_boxed_slice();
    let len = boxed.len();
    let ptr = Box::into_raw(boxed).cast::<u8>();
    unsafe {
        *out = ptr;
        *out_len = len;
    }
    SamsungSitStatus::Ok
}

/// [`emit_bytes`] for the fallible builders.
pub(crate) fn emit_result(
    r: Result<Vec<u8>, SitError>,
    out: *mut *mut u8,
    out_len: *mut usize,
) -> SamsungSitStatus {
    match r {
        Ok(v) => emit_bytes(v, out, out_len),
        Err(e) => status_from_err(&e),
    }
}

/// Free a buffer produced by a `samsung_sit_build_*` function.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_buf_free(ptr: *mut u8, len: usize) {
    if ptr.is_null() {
        return;
    }
    drop(Box::from_raw(core::ptr::slice_from_raw_parts_mut(ptr, len)));
}

/// Borrow a C string argument as `&str`.
pub(crate) unsafe fn cstr<'a>(s: *const c_char) -> Result<&'a str, SamsungSitStatus> {
    if s.is_null() {
        return Err(SamsungSitStatus::NullPointer);
    }
    CStr::from_ptr(s)
        .to_str()
        .map_err(|_| SamsungSitStatus::Utf8)
}

/// Borrow an input frame as `&[u8]`.
pub(crate) unsafe fn in_slice<'a>(
    data: *const u8,
    len: usize,
) -> Result<&'a [u8], SamsungSitStatus> {
    if data.is_null() {
        return Err(SamsungSitStatus::NullPointer);
    }
    Ok(core::slice::from_raw_parts(data, len))
}

/// Peek the declared total length of a (possibly partial) frame, for stream
/// reassembly. Needs at least the 8-byte header.
#[no_mangle]
pub unsafe extern "C" fn samsung_sit_frame_peek_length(
    data: *const u8,
    len: usize,
    out_length: *mut u16,
) -> SamsungSitStatus {
    if out_length.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let buf = match in_slice(data, len) {
        Ok(b) => b,
        Err(s) => return s,
    };
    match samsung_sit::frame_length(buf) {
        Ok(l) => {
            *out_length = l;
            SamsungSitStatus::Ok
        }
        Err(e) => status_from_err(&e),
    }
}
