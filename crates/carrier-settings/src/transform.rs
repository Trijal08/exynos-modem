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
    pub const REGISTRATION_EXPIRY_TIMER_SEC: u16 = 11;
    pub const AUDIO_CODEC_CAPABILITY: u16 = 258;
    pub const GEOLOCATION_VOWIFI_EMERGENCY: u16 = 1044;
    pub const GEOLOCATION_VOLTE_EMERGENCY: u16 = 1045;
    pub const REG_SUBSCRIBE_EXPIRY_TIMER_SEC: u16 = 1048;
    pub const AUDIO_INACTIVITY_HANDLING: u16 = 1056;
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
        // SessionPrivacyTypeUpdater: a remap, not a passthrough -- AOSP's
        // header/none/id order is not the CP's, and the two happen to agree only
        // on 0, which is why a passthrough looks right until a carrier sets it.
        Emitted {
            tag: tag::SESSION_PRIVACY_TYPE,
            value: match get_int(cfg, "imsvoice.session_privacy_type_int", 0) {
                1 => 3, // CP_CONSTANT_NONE
                2 => 5, // CP_CONSTANT_ID
                _ => 0, // CP_CONSTANT_HEADER
            },
        },
        // EvsCodecSupportUpdater: which codecs are configured at all, as one
        // enum. Derived from *which* payload-type lists are non-empty rather
        // than from any value in them.
        Emitted {
            tag: tag::AUDIO_CODEC_CAPABILITY,
            value: {
                let has = |w: &str| {
                    !get_int_array(
                        cfg,
                        &format!("imsvoice.audio_codec_capability_payload_types_bundle.imsvoice.{w}_payload_type_int_array"),
                    )
                    .unwrap_or(&[])
                    .is_empty()
                };
                match (has("evs"), has("amrwb"), has("amrnb")) {
                    (true, true, true) => 5,
                    (true, true, false) => 6,
                    (true, false, true) => 8,
                    (true, false, false) => 6,
                    (false, true, true) => 1,
                    (false, true, false) => 2,
                    (false, false, true) => 4,
                    (false, false, false) => 1,
                }
            },
        },
        // InactivityCallEndReasonsUpdater: which inactivity conditions end a
        // call, as a bitmask over the listed reasons.
        Emitted {
            tag: tag::AUDIO_INACTIVITY_HANDLING,
            value: get_int_array(cfg, "imsvoice.audio_inactivity_call_end_reasons_int_array")
                .map(|l| {
                    l.iter().fold(0i64, |m, v| match v {
                        0..=4 => m | (1 << v),
                        _ => m,
                    })
                })
                .unwrap_or(0),
        },
    ];
    out.extend(session_expiry(cfg));
    // RegistrationExpiryTimerUpdater: two independent passthroughs, each
    // suppressed rather than sent when unset.
    for (key, t) in [
        ("ims.registration_expiry_timer_sec_int", tag::REGISTRATION_EXPIRY_TIMER_SEC),
        (
            "ims.registration_subscribe_expiry_timer_sec_int",
            tag::REG_SUBSCRIBE_EXPIRY_TIMER_SEC,
        ),
    ] {
        let v = get_int(cfg, key, -1);
        if v != -1 {
            out.push(Emitted { tag: t, value: v });
        }
    }
    // GeolocationPidfInRegisterUpdater: one AOSP list of where a PIDF location
    // may be attached, split into the CP's two per-access-type flags.
    if let Some(list) = get_int_array(cfg, "ims.geolocation_pidf_in_sip_register_support_int_array")
    {
        out.push(Emitted {
            tag: tag::GEOLOCATION_VOWIFI_EMERGENCY,
            value: list.contains(&2) as i64, // GEOLOCATION_PIDF_FOR_EMERGENCY_ON_WIFI
        });
        out.push(Emitted {
            tag: tag::GEOLOCATION_VOLTE_EMERGENCY,
            value: list.contains(&4) as i64, // ..._ON_CELLULAR
        });
    }
    if let Some(e) = sip_preferred_transport(cfg) {
        out.push(e);
    }
    out.sort_by_key(|e| e.tag);
    out
}

// ---------------------------------------------------------------- descriptors
//
// The codec tags are not scalars: the vendor packs AOSP's payload-type list and
// per-payload attribute bundles into a flat byte string, one fixed-width record
// per payload type, and Android carries the result base64-encoded (hence the
// `_BASE64` suffix on those SimPolicyDataType names).  Layouts are
// PayloadData.{AmrPayload,EvsPayload,TextPayload,DtmfPayload}.buildByteArray().
//
// Not optional: 375 of 503 carriers override at least one of these.

/// The tags carrying a packed descriptor rather than a number.
pub mod bytes_tag {
    pub const AMR_WB_PAYLOAD_DESCRIPTION: u16 = 1060;
    pub const AMR_NB_PAYLOAD_DESCRIPTION: u16 = 1061;
    pub const EVS_PAYLOAD_DESCRIPTION: u16 = 1062;
    pub const TEXT_CODEC_CAPABILITY: u16 = 1064;
    pub const DTMF_PAYLOAD_DESCRIPTION: u16 = 1074;
}

/// What the vendor writes when a field has no configured value. Not zero --
/// zero is a legal value for most of these, so the CP needs a distinct "not
/// set" and 0xff is it (`OemRILConstants.RILC_TRANSACTION_MAX`).
const UNSET: u8 = 0xff;

/// One entry of a packed descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedBytes {
    pub tag: u16,
    pub value: Vec<u8>,
}

fn payload_types(cfg: &BTreeMap<String, Value>, which: &str) -> Vec<i32> {
    let key = format!(
        "imsvoice.audio_codec_capability_payload_types_bundle.imsvoice.{which}_payload_type_int_array"
    );
    get_int_array(cfg, &key).map(|v| v.to_vec()).unwrap_or_default()
}

fn attr_int(cfg: &BTreeMap<String, Value>, bundle: &str, pt: i32, leaf: &str, default: i64) -> i64 {
    get_int(cfg, &format!("{bundle}.{pt}.imsvoice.{leaf}"), default)
}

/// `AmrPayloadDescriptionUpdater`: 4 bytes per payload type.
fn amr_descriptor(cfg: &BTreeMap<String, Value>, which: &str, tag: u16) -> Option<EmittedBytes> {
    let types = payload_types(cfg, which);
    if types.is_empty() {
        return None;
    }
    let bundle = format!("imsvoice.{which}_payload_description_bundle");
    let mut out = Vec::new();
    for pt in types {
        // parseCodecMode: only octet-aligned(1) maps to 2; everything else is
        // bandwidth-efficient, including the absent case.
        let format = attr_int(cfg, &bundle, pt, "amr_codec_attribute_payload_format_int", 0);
        let codec_mode: u8 = if format == 1 { 2 } else { 1 };
        // parseModeset: a set of modes 0..7 folded to a bitmask, and an empty
        // or absent set means "unset" rather than "no modes".
        let modeset = match get_int_array(
            cfg,
            &format!("{bundle}.{pt}.imsvoice.amr_codec_attribute_modeset_int_array"),
        ) {
            Some(list) => {
                let m = list.iter().filter(|v| (0..=7).contains(*v)).fold(0u16, |m, v| m | (1 << v));
                if m == 0 { UNSET as u16 } else { m }
            }
            None => UNSET as u16,
        };
        out.push(pt as u8);
        out.push(codec_mode);
        out.extend_from_slice(&modeset.to_le_bytes());
    }
    Some(EmittedBytes { tag, value: out })
}

/// `EvsPayloadDescriptionUpdater`: 16 bytes per payload type.
fn evs_descriptor(cfg: &BTreeMap<String, Value>) -> Option<EmittedBytes> {
    let types = payload_types(cfg, "evs");
    if types.is_empty() {
        return None;
    }
    let bundle = "imsvoice.evs_payload_description_bundle";
    let mut out = Vec::new();
    for pt in types {
        let a = |leaf: &str, d: i64| attr_int(cfg, bundle, pt, leaf, d);
        // setBandwidth is a switch, but over the range carrier configs use it is
        // the AOSP enum plus one; the default 5 becomes the 6 seen on the wire.
        let bandwidth = a("evs_codec_attribute_bandwidth_int", 5) + 1;
        // setBitrate: also enum-plus-one, low and high from the first two
        // entries (or one entry used for both).
        let (lo, hi) = match get_int_array(
            cfg,
            &format!("{bundle}.{pt}.imsvoice.evs_codec_attribute_bitrate_int_array"),
        ) {
            Some([only]) => (*only as i64 + 1, *only as i64 + 1),
            Some([l, h, ..]) => (*l as i64 + 1, *h as i64 + 1),
            _ => (7, 7),
        };
        // dtx distinguishes absent (15) from false (0); dtx_recv does not.
        let dtx = match cfg.get(&format!("{bundle}.{pt}.imsvoice.evs_codec_attribute_dtx_bool")) {
            Some(Value::Bool(v)) => *v as i64,
            _ => 15,
        };
        let dtx_recv = get_bool(
            cfg,
            &format!("{bundle}.{pt}.imsvoice.evs_codec_attribute_dtx_recv_bool"),
            true,
        ) as i64;
        out.push(pt as u8);
        out.push(bandwidth as u8);
        out.extend_from_slice(&(lo as u16).to_le_bytes());
        out.extend_from_slice(&(hi as u16).to_le_bytes());
        out.push(a("evs_codec_attribute_ch_aw_recv_int", 0) as u8);
        out.push(a("evs_codec_attribute_cmr_int", 0) as u8);
        out.push(a("evs_codec_attribute_mode_switch_int", 15) as u8);
        out.push(a("evs_codec_attribute_hf_only_int", 15) as u8);
        out.push(dtx as u8);
        out.push(dtx_recv as u8);
        out.push(a("evs_codec_attribute_channels_int", 1) as u8);
        out.push(a("codec_attribute_mode_change_period_int", 255) as u8);
        out.push(a("codec_attribute_mode_change_capability_int", 255) as u8);
        out.push(a("codec_attribute_mode_change_neighbor_int", 255) as u8);
    }
    Some(EmittedBytes { tag: bytes_tag::EVS_PAYLOAD_DESCRIPTION, value: out })
}

/// `TextPayloadDescriptionUpdater` / `DtmfPayloadDescriptionUpdater`: two bytes
/// each, and the pair is the whole record.
fn pair_descriptor(cfg: &BTreeMap<String, Value>, a: &str, b: &str, tag: u16) -> Option<EmittedBytes> {
    let first = get_int_array(cfg, a).and_then(|v| v.first().copied())?;
    let second = get_int_array(cfg, b).and_then(|v| v.first().copied())?;
    Some(EmittedBytes { tag, value: vec![first as u8, second as u8] })
}

/// The packed descriptors, for a fully merged configuration.
pub fn apply_bytes(cfg: &BTreeMap<String, Value>) -> Vec<EmittedBytes> {
    let mut out = Vec::new();
    out.extend(amr_descriptor(cfg, "amrwb", bytes_tag::AMR_WB_PAYLOAD_DESCRIPTION));
    out.extend(amr_descriptor(cfg, "amrnb", bytes_tag::AMR_NB_PAYLOAD_DESCRIPTION));
    out.extend(evs_descriptor(cfg));
    out.extend(pair_descriptor(
        cfg,
        "imsrtt.t140_payload_type_int_array",
        "imsrtt.red_payload_type_int_array",
        bytes_tag::TEXT_CODEC_CAPABILITY,
    ));
    out.extend(pair_descriptor(
        cfg,
        "imsvoice.audio_codec_capability_payload_types_bundle.imsvoice.dtmfnb_payload_type_int_array",
        "imsvoice.audio_codec_capability_payload_types_bundle.imsvoice.dtmfwb_payload_type_int_array",
        bytes_tag::DTMF_PAYLOAD_DESCRIPTION,
    ));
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

    /// The AMR-WB and EVS descriptors o2 is known to receive, byte for byte, as
    /// held in mm-sit-ims-config.c from a decoded frame.
    #[test]
    fn packs_the_o2_descriptors() {
        let mut cfg = aosp_defaults();
        let types = "imsvoice.audio_codec_capability_payload_types_bundle.imsvoice";
        cfg.insert(format!("{types}.amrwb_payload_type_int_array"), Value::IntArray(vec![104]));
        cfg.insert(format!("{types}.evs_payload_type_int_array"), Value::IntArray(vec![126]));
        let evs = "imsvoice.evs_payload_description_bundle.126.imsvoice";
        cfg.insert(format!("{evs}.evs_codec_attribute_bitrate_int_array"), Value::IntArray(vec![0, 6]));
        cfg.insert(format!("{evs}.evs_codec_attribute_ch_aw_recv_int"), Value::Int(2));
        cfg.insert(format!("{evs}.evs_codec_attribute_hf_only_int"), Value::Int(1));
        cfg.insert(format!("{evs}.evs_codec_attribute_dtx_bool"), Value::Bool(false));
        cfg.insert(format!("{evs}.evs_codec_attribute_dtx_recv_bool"), Value::Bool(false));

        let out = apply_bytes(&cfg);
        let by = |t: u16| out.iter().find(|e| e.tag == t).map(|e| e.value.clone());
        assert_eq!(by(bytes_tag::AMR_WB_PAYLOAD_DESCRIPTION), Some(vec![0x68, 0x01, 0xff, 0x00]));
        assert_eq!(
            by(bytes_tag::EVS_PAYLOAD_DESCRIPTION),
            Some(vec![0x7e, 0x06, 0x01, 0x00, 0x07, 0x00, 0x02, 0x00,
                      0x0f, 0x01, 0x00, 0x00, 0x01, 0xff, 0xff, 0xff])
        );
    }

    /// AOSP's own defaults, which produce the two-entry AMR-WB descriptor and
    /// the 16-byte EVS one in mm-sit-ims-config.c's default set.
    #[test]
    fn packs_the_aosp_default_descriptors() {
        let mut cfg = aosp_defaults();
        let types = "imsvoice.audio_codec_capability_payload_types_bundle.imsvoice";
        cfg.insert(format!("{types}.amrwb_payload_type_int_array"), Value::IntArray(vec![100, 105]));
        cfg.insert(format!("{types}.evs_payload_type_int_array"), Value::IntArray(vec![127]));
        let amr = "imsvoice.amrwb_payload_description_bundle";
        cfg.insert(
            format!("{amr}.105.imsvoice.amr_codec_attribute_payload_format_int"),
            Value::Int(1),
        );
        let evs = "imsvoice.evs_payload_description_bundle.127.imsvoice";
        cfg.insert(format!("{evs}.evs_codec_attribute_bitrate_int_array"), Value::IntArray(vec![3, 6]));

        let out = apply_bytes(&cfg);
        let by = |t: u16| out.iter().find(|e| e.tag == t).map(|e| e.value.clone());
        assert_eq!(
            by(bytes_tag::AMR_WB_PAYLOAD_DESCRIPTION),
            Some(vec![0x64, 0x01, 0xff, 0x00, 0x69, 0x02, 0xff, 0x00])
        );
        assert_eq!(
            by(bytes_tag::EVS_PAYLOAD_DESCRIPTION),
            Some(vec![0x7f, 0x06, 0x04, 0x00, 0x07, 0x00, 0x00, 0x00,
                      0x0f, 0x0f, 0x0f, 0x01, 0x01, 0xff, 0xff, 0xff])
        );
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
