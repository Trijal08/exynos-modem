//! C ABI over [`samsung_carrier_db`]: which carrier manifest a SIM should be
//! configured with.
//!
//! Here for the same reason as the IMS resolver next door -- the vendor's
//! `cfg.db`, its four fallback tiers and its ranking are this project's
//! business, not a modem daemon's. A caller hands over a path and a SIM
//! identity and gets a manifest to feed the CP.

use core::ffi::{c_char, CStr};
use std::ffi::CString;

use samsung_carrier_db as db;

use crate::{set_last_error, SamsungSitStatus};

/// SHA1, in bytes, as the CP is given it.
pub const SAMSUNG_CARRIER_SHA1_LEN: usize = 20;

/// The SIM's identity, as the vendor resolvers match on it -- this one and
/// the IMS one next door, which ignores the privilege access rule.
///
/// The discriminators matter: several carriers share an MCCMNC and are told
/// apart only by SPN, GID or an IMSI prefix. Every field is a NUL-terminated
/// UTF-8 string, or null when the SIM does not carry it.
#[repr(C)]
pub struct SamsungCarrierIdentity {
    pub imsi: *const c_char,
    pub iccid: *const c_char,
    pub mccmnc: *const c_char,
    pub spn: *const c_char,
    pub gid1: *const c_char,
    pub gid2: *const c_char,
    pub privilege_access_rule: *const c_char,
    /// Non-zero when the card carries an ISIM application
    /// (AID `A000000087 1004`). Only the IMS resolver reads it: stock sends
    /// the IMS home domain for a card that has one and not otherwise.
    pub has_isim: u8,
    /// EF_DOMAIN as the ISIM states it, or null when the card did not answer
    /// it; the resolver then derives the 3GPP default form.
    pub isim_domain: *const c_char,
}

/// The manifest a SIM resolved to. Opaque: it owns its strings. Freed with
/// [`samsung_carrier_config_free`].
pub struct SamsungCarrierConfig {
    carrier_id: u32,
    carrier_name: CString,
    manifest_sha1: CString,
    manifest_path: CString,
    manifest_sha1_bytes: [u8; SAMSUNG_CARRIER_SHA1_LEN],
}

unsafe fn opt(s: *const c_char) -> Result<String, SamsungSitStatus> {
    if s.is_null() {
        return Ok(String::new());
    }
    CStr::from_ptr(s)
        .to_str()
        .map(str::to_owned)
        .map_err(|_| SamsungSitStatus::Utf8)
}

/// Resolve the carrier manifest for `identity` out of the `cfg.db` at
/// `database_path`.
///
/// The manifest file must be packaged beside the database: a name the CP
/// cannot then be given is not a successful resolution, and the status says
/// so rather than handing back a config that cannot be used.
///
/// On `Ok` the handle is written to `out` and must be freed with
/// [`samsung_carrier_config_free`]; on anything else `out` is untouched and
/// `samsung_sit_last_error_message` says why.
///
/// # Safety
/// `database_path` must be a NUL-terminated UTF-8 string, `out` writable.
#[no_mangle]
pub unsafe extern "C" fn samsung_carrier_config_resolve(
    database_path: *const c_char,
    identity: *const SamsungCarrierIdentity,
    out: *mut *mut SamsungCarrierConfig,
) -> SamsungSitStatus {
    if out.is_null() || database_path.is_null() || identity.is_null() {
        return SamsungSitStatus::NullPointer;
    }
    let path = match opt(database_path) {
        Ok(p) => p,
        Err(s) => return s,
    };
    let i = &*identity;
    let id = db::CarrierIdentity {
        imsi: match opt(i.imsi) { Ok(v) => v, Err(s) => return s },
        iccid: match opt(i.iccid) { Ok(v) => v, Err(s) => return s },
        mccmnc: match opt(i.mccmnc) { Ok(v) => v, Err(s) => return s },
        spn: match opt(i.spn) { Ok(v) => v, Err(s) => return s },
        gid1: match opt(i.gid1) { Ok(v) => v, Err(s) => return s },
        gid2: match opt(i.gid2) { Ok(v) => v, Err(s) => return s },
        privilege_access_rule: match opt(i.privilege_access_rule) {
            Ok(v) => v,
            Err(s) => return s,
        },
    };

    let resolved = match db::resolve(&path, &id) {
        Ok(c) => c,
        Err(e) => {
            let status = match e {
                db::Error::NoImsi => SamsungSitStatus::ArgOutOfRange,
                db::Error::NoManifest | db::Error::MissingManifest(_) => {
                    SamsungSitStatus::Unsupported
                }
                _ => SamsungSitStatus::Malformed,
            };
            set_last_error(e.to_string());
            return status;
        }
    };

    let handle = Box::new(SamsungCarrierConfig {
        carrier_id: resolved.carrier_id,
        carrier_name: CString::new(resolved.carrier_name).unwrap_or_default(),
        manifest_sha1: CString::new(resolved.manifest_sha1).unwrap_or_default(),
        manifest_path: CString::new(resolved.manifest_path.to_string_lossy().into_owned())
            .unwrap_or_default(),
        manifest_sha1_bytes: resolved.manifest_sha1_bytes,
    });
    out.write(Box::into_raw(handle));
    SamsungSitStatus::Ok
}

/// The vendor's own carrier id.
///
/// # Safety
/// `config` must come from [`samsung_carrier_config_resolve`] and not yet be freed.
#[no_mangle]
pub unsafe extern "C" fn samsung_carrier_config_id(config: *const SamsungCarrierConfig) -> u32 {
    if config.is_null() {
        return 0;
    }
    (*config).carrier_id
}

/// The carrier's name, for logging. Owned by `config`.
///
/// # Safety
/// As [`samsung_carrier_config_id`].
#[no_mangle]
pub unsafe extern "C" fn samsung_carrier_config_name(
    config: *const SamsungCarrierConfig,
) -> *const c_char {
    if config.is_null() {
        return core::ptr::null();
    }
    (*config).carrier_name.as_ptr()
}

/// The manifest's SHA1 as lowercase hex -- the manifest file's own name.
/// Owned by `config`.
///
/// # Safety
/// As [`samsung_carrier_config_id`].
#[no_mangle]
pub unsafe extern "C" fn samsung_carrier_config_sha1(
    config: *const SamsungCarrierConfig,
) -> *const c_char {
    if config.is_null() {
        return core::ptr::null();
    }
    (*config).manifest_sha1.as_ptr()
}

/// The same SHA1 in bytes, which is the form the CP is given it in.
/// [`SAMSUNG_CARRIER_SHA1_LEN`] of them, owned by `config`.
///
/// # Safety
/// As [`samsung_carrier_config_id`].
#[no_mangle]
pub unsafe extern "C" fn samsung_carrier_config_sha1_bytes(
    config: *const SamsungCarrierConfig,
) -> *const u8 {
    if config.is_null() {
        return core::ptr::null();
    }
    (*config).manifest_sha1_bytes.as_ptr()
}

/// Where the manifest is on disk. Owned by `config`.
///
/// # Safety
/// As [`samsung_carrier_config_id`].
#[no_mangle]
pub unsafe extern "C" fn samsung_carrier_config_path(
    config: *const SamsungCarrierConfig,
) -> *const c_char {
    if config.is_null() {
        return core::ptr::null();
    }
    (*config).manifest_path.as_ptr()
}

/// # Safety
/// `config` must come from [`samsung_carrier_config_resolve`], and be freed once.
#[no_mangle]
pub unsafe extern "C" fn samsung_carrier_config_free(config: *mut SamsungCarrierConfig) {
    if !config.is_null() {
        drop(Box::from_raw(config));
    }
}
