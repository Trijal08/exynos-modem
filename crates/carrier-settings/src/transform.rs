// SPDX-License-Identifier: GPL-2.0-or-later
//! The vendor's value transforms: carrier-config value -> the value the CP reads.
//!
//! Ported from the `*Updater` classes in `CpImsCarrierConfigConstant.java`. These
//! are the half of the mapping that is *not* a rename ([`crate::mapping`] is the
//! other half): an AOSP key whose CP value is computed rather than copied. The
//! session-refresher case is the readable example — carrier config 0 means "not
//! specified", which the CP spells 255, so copying the value across would set a
//! real refresher type of 0 (UAS) instead.
//!
//! Two shapes worth knowing before reading:
//!
//! * A transform may pick *which* tag to emit, not only the value.
//!   `SipPreferredTransportUpdater` writes `SIP_PREFERRED_TRANSPORT` for a pinned
//!   transport but `SIPMSG_MTU_CHECK` for AOSP's dynamic-UDP/TCP default.
//! * Several fold a set of booleans or an int array into one bitmask, so their
//!   inputs are keys that never appear as tags themselves.
//!
//! Every transform here reproduces a value decoded from a real `0x0d07` frame
//! (`mm-sit-ims-config.c`); see the tests at the foot of this file.

use std::collections::BTreeMap;

use crate::Value;

pub mod tag {
    pub const IPSEC_ENCRYPTION_ALGORITHM: u16 = 15;
    pub const IPSEC_AUTHENTICATION_ALGORITHM: u16 = 16;
    pub const SESSION_EXPIRES_TIMER_SEC: u16 = 517;
    pub const SESSION_REFRESHER_TYPE: u16 = 539;
    pub const SIP_URI_TYPE: u16 = 1026;
    pub const MINIMUM_SESSION_EXPIRES_TIMER_SEC: u16 = 1027;
    pub const SIP_PREFERRED_TRANSPORT: u16 = 1049;
    pub const SESSION_PRIVACY_TYPE: u16 = 1050;
    pub const VOICE_QOS_PRECONDITION_ENABLED: u16 = 1051;
    pub const MEDIA_ALLOWED_ON_DEFAULT_BEARER: u16 = 1052;
    pub const SRVCC_SUPPORT_ENABLED: u16 = 1055;
    pub const SESSION_REFRESH_METHOD: u16 = 1063;
    pub const SIPMSG_MTU_CHECK: u16 = 1083;
}

/// One entry destined for a `HIDDEN_MENU` frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Emitted {
    pub tag: u16,
    pub value: i64,
}

fn get_int(cfg: &BTreeMap<String, Value>, key: &str, default: i64) -> i64 {
    match cfg.get(key) {
        Some(Value::Int(v)) => *v as i64,
        Some(Value::Long(v)) => *v,
        _ => default,
    }
}

fn get_bool(cfg: &BTreeMap<String, Value>, key: &str, default: bool) -> bool {
    match cfg.get(key) {
        Some(Value::Bool(v)) => *v,
        _ => default,
    }
}

fn get_int_array<'a>(cfg: &'a BTreeMap<String, Value>, key: &str) -> Option<&'a [i32]> {
    match cfg.get(key) {
        Some(Value::IntArray(v)) => Some(v),
        _ => None,
    }
}

/// `SipUriTypeUpdater`: the CP numbers these the other way round, and the vendor
/// says so with an xor rather than a table.
fn sip_uri_type(cfg: &BTreeMap<String, Value>) -> Emitted {
    let v = get_int(cfg, "ims.request_uri_type_int", 1);
    Emitted { tag: tag::SIP_URI_TYPE, value: v ^ 1 }
}

/// `SipPreferredTransportUpdater`: AOSP's default is "dynamic UDP/TCP", which is
/// not a transport the CP can be pinned to -- so instead of a transport it is
/// told to size-check SIP messages, on a different tag.
fn sip_preferred_transport(cfg: &BTreeMap<String, Value>) -> Option<Emitted> {
    match get_int(cfg, "ims.sip_preferred_transport_int", 2) {
        v @ (0 | 1) => Some(Emitted { tag: tag::SIP_PREFERRED_TRANSPORT, value: v }),
        2 => Some(Emitted { tag: tag::SIPMSG_MTU_CHECK, value: 1 }),
        _ => None,
    }
}

/// `SessionRefresherTypeUpdater`: 0 is "unspecified", not UAS.
fn session_refresher_type(cfg: &BTreeMap<String, Value>) -> Emitted {
    let value = match get_int(cfg, "imsvoice.session_refresher_type_int", 0) {
        0 => 255, // CP_UNKNOWN
        2 => 0,   // CP_UAS
        _ => 1,   // CP_UAC
    };
    Emitted { tag: tag::SESSION_REFRESHER_TYPE, value }
}

/// `SessionRefreshMethodUpdater`: only INVITE and UPDATE are reachable; the CP's
/// third value (INVITE_UPDATE = 3) has no carrier-config spelling.
fn session_refresh_method(cfg: &BTreeMap<String, Value>) -> Emitted {
    let value = if get_int(cfg, "imsvoice.session_refresh_method_int", 1) == 0 { 1 } else { 2 };
    Emitted { tag: tag::SESSION_REFRESH_METHOD, value }
}

/// `SessionExpireTimerUpdater`: the timer is disabled by reporting -1 rather
/// than by a separate flag, so the supported bool folds into the value.
fn session_expiry(cfg: &BTreeMap<String, Value>) -> Vec<Emitted> {
    let supported = get_bool(cfg, "imsvoice.session_timer_supported_bool", true);
    let expires = if supported {
        get_int(cfg, "imsvoice.session_expires_timer_sec_int", -1)
    } else {
        -1
    };
    let mut out = vec![Emitted { tag: tag::SESSION_EXPIRES_TIMER_SEC, value: expires }];
    let min = get_int(cfg, "imsvoice.minimum_session_expires_timer_sec_int", -1);
    if min != -1 {
        out.push(Emitted { tag: tag::MINIMUM_SESSION_EXPIRES_TIMER_SEC, value: min });
    }
    out
}

/// `IpsecAuthAlgorithmUpdater` / `IpsecEncAlgorithmUpdater`: AOSP lists the
/// algorithms, the CP takes a bitmask -- and the bit order is not the list
/// order, which is why these cannot be a shift. An empty set means NULL rather
/// than "none", and an absent key means "leave it alone" (-1).
fn algorithm_bitmask(list: Option<&[i32]>, bits: &[(i32, i64)]) -> i64 {
    let Some(list) = list else { return -1 };
    let mut mask = 0;
    for v in list {
        if let Some((_, bit)) = bits.iter().find(|(k, _)| k == v) {
            mask |= bit;
        }
    }
    if mask == 0 {
        1 // CP_BITMASK_NULL
    } else {
        mask
    }
}

/// `SrvccSupportValUpdater`: here the bitmask *is* a shift of the listed values.
fn srvcc_support(cfg: &BTreeMap<String, Value>) -> Emitted {
    let value = get_int_array(cfg, "imsvoice.srvcc_type_int_array")
        .map(|l| l.iter().fold(0i64, |m, v| m | (1i64 << v)))
        .unwrap_or(0);
    Emitted { tag: tag::SRVCC_SUPPORT_ENABLED, value }
}

/// Fold a set of per-media booleans into one bitmask. Used twice with different
/// bit assignments, which is the only reason they are not one function upstream.
fn media_bitmask(cfg: &BTreeMap<String, Value>, media: &[(&str, bool, i64)]) -> i64 {
    media.iter().fold(0i64, |mask, (key, default, bit)| {
        if get_bool(cfg, key, *default) {
            mask | bit
        } else {
            mask
        }
    })
}

/// Everything the transforms produce, for a fully merged configuration.
///
/// `cfg` must already be AOSP defaults -> `default.pb` -> `<carrier>.pb`,
/// flattened: most of these keys exist only in the AOSP layer, so a map built
/// from the protobufs alone silently takes every default argument below.
pub fn apply(cfg: &BTreeMap<String, Value>) -> Vec<Emitted> {
    let mut out = vec![
        sip_uri_type(cfg),
        session_refresher_type(cfg),
        session_refresh_method(cfg),
        srvcc_support(cfg),
        Emitted {
            tag: tag::IPSEC_AUTHENTICATION_ALGORITHM,
            value: algorithm_bitmask(
                get_int_array(cfg, "ims.ipsec_authentication_algorithms_int_array"),
                &[(0, 2), (1, 4)], // MD5, SHA1
            ),
        },
        Emitted {
            tag: tag::IPSEC_ENCRYPTION_ALGORITHM,
            value: algorithm_bitmask(
                get_int_array(cfg, "ims.ipsec_encryption_algorithms_int_array"),
                &[(0, 1), (1, 4), (2, 2)], // NULL, DES-CBC, AES-CBC
            ),
        },
        Emitted {
            tag: tag::VOICE_QOS_PRECONDITION_ENABLED,
            value: media_bitmask(
                cfg,
                &[
                    ("imsvoice.voice_qos_precondition_supported_bool", true, 1),
                    ("imsvt.video_qos_precondition_supported_bool", true, 2),
                    ("imsrtt.text_qos_precondition_supported_bool", true, 4),
                    ("imsemergency.emergency_qos_precondition_supported_bool", true, 8),
                ],
            ),
        },
        Emitted {
            tag: tag::MEDIA_ALLOWED_ON_DEFAULT_BEARER,
            value: media_bitmask(
                cfg,
                &[
                    ("imsvoice.voice_on_default_bearer_supported_bool", false, 1),
                    ("imsvt.video_on_default_bearer_supported_bool", false, 2),
                    ("imsrtt.text_on_default_bearer_supported_bool", false, 4),
                ],
            ),
        },
        Emitted {
            tag: tag::SESSION_PRIVACY_TYPE,
            value: get_int(cfg, "imsvoice.session_privacy_type_int", 0),
        },
    ];
    out.extend(session_expiry(cfg));
    if let Some(e) = sip_preferred_transport(cfg) {
        out.push(e);
    }
    out.sort_by_key(|e| e.tag);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The AOSP defaults these transforms read, from
    /// CarrierConfigManager.getDefaults(). Values verified against a live
    /// `dumpsys carrier_config` (research/voice.md).
    fn aosp_defaults() -> BTreeMap<String, Value> {
        let mut m = BTreeMap::new();
        m.insert("ims.request_uri_type_int".into(), Value::Int(0));
        m.insert("ims.sip_preferred_transport_int".into(), Value::Int(2));
        m.insert(
            "ims.ipsec_authentication_algorithms_int_array".into(),
            Value::IntArray(vec![0, 1]),
        );
        m.insert(
            "ims.ipsec_encryption_algorithms_int_array".into(),
            Value::IntArray(vec![0, 1, 2]),
        );
        m.insert("imsvoice.session_expires_timer_sec_int".into(), Value::Int(1800));
        m.insert("imsvoice.minimum_session_expires_timer_sec_int".into(), Value::Int(90));
        m.insert("imsvoice.srvcc_type_int_array".into(), Value::IntArray(vec![0, 1, 2, 3]));
        m
    }

    fn value_of(out: &[Emitted], tag: u16) -> Option<i64> {
        out.iter().find(|e| e.tag == tag).map(|e| e.value)
    }

    /// Each expectation is a value decoded from a real HIDDEN_MENU frame and
    /// carried in mm-sit-ims-config.c's default set -- so this asserts the port
    /// against the wire, not against a re-reading of the same decompile.
    #[test]
    fn reproduces_the_captured_defaults() {
        let out = apply(&aosp_defaults());
        assert_eq!(value_of(&out, tag::SIP_URI_TYPE), Some(1));
        assert_eq!(value_of(&out, tag::IPSEC_AUTHENTICATION_ALGORITHM), Some(6));
        assert_eq!(value_of(&out, tag::IPSEC_ENCRYPTION_ALGORITHM), Some(7));
        assert_eq!(value_of(&out, tag::SIPMSG_MTU_CHECK), Some(1));
        assert_eq!(value_of(&out, tag::SESSION_EXPIRES_TIMER_SEC), Some(1800));
        assert_eq!(value_of(&out, tag::MINIMUM_SESSION_EXPIRES_TIMER_SEC), Some(90));
        assert_eq!(value_of(&out, tag::VOICE_QOS_PRECONDITION_ENABLED), Some(15));
        assert_eq!(value_of(&out, tag::SRVCC_SUPPORT_ENABLED), Some(15));
        assert_eq!(value_of(&out, tag::MEDIA_ALLOWED_ON_DEFAULT_BEARER), Some(0));
        assert_eq!(value_of(&out, tag::SESSION_REFRESHER_TYPE), Some(255));
        // A pinned transport goes to the other tag entirely.
        assert!(value_of(&out, tag::SIP_PREFERRED_TRANSPORT).is_none());
    }

    /// o2's own overrides, against the values mm-sit-ims-config.c holds for it.
    #[test]
    fn reproduces_the_o2_overrides() {
        let mut cfg = aosp_defaults();
        cfg.insert("imsvoice.minimum_session_expires_timer_sec_int".into(), Value::Int(600));
        cfg.insert("imsvoice.session_refresher_type_int".into(), Value::Int(0));
        let out = apply(&cfg);
        assert_eq!(value_of(&out, tag::MINIMUM_SESSION_EXPIRES_TIMER_SEC), Some(600));
        assert_eq!(value_of(&out, tag::SESSION_REFRESHER_TYPE), Some(255));
    }

    #[test]
    fn a_pinned_transport_selects_the_other_tag() {
        let mut cfg = aosp_defaults();
        cfg.insert("ims.sip_preferred_transport_int".into(), Value::Int(1));
        let out = apply(&cfg);
        assert_eq!(value_of(&out, tag::SIP_PREFERRED_TRANSPORT), Some(1));
        assert!(value_of(&out, tag::SIPMSG_MTU_CHECK).is_none());
    }

    #[test]
    fn an_absent_algorithm_list_is_left_alone() {
        let mut cfg = aosp_defaults();
        cfg.remove("ims.ipsec_authentication_algorithms_int_array");
        assert_eq!(
            value_of(&apply(&cfg), tag::IPSEC_AUTHENTICATION_ALGORITHM),
            Some(-1)
        );
    }
}
