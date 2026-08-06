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
    pub const XCAP_AS_TRANSPORT_TYPE: u16 = 1040;
    pub const XCAP_BSF_TRANSPORT_TYPE: u16 = 1043;
    pub const EPSFB_SILENT_RETRY_ERROR: u16 = 1080;
    pub const VOLTE_VOWIFI_SILENT_RETRY: u16 = 1081;
    pub const VOLTE_VOWIFI_RETRY_ERROR_CODE: u16 = 1082;
}

/// The CP's "not set", and the reason a transform may return it rather than
/// suppressing a tag itself: `HiddenMenuBuilder.setHiddenMenu(int, int)` drops
/// any value of -1 on the floor, so -1 and "tag absent" are the same thing on
/// the wire. [`apply`] applies that rule once at the end.
pub const UNSET_INT: i64 = -1;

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

/// The vendor's dispatch rule, as one expression: a `CustomCarrierConfigUpdater`
/// runs only when at least one of its keys is in the merged config
/// (`CustomCarrierConfigUpdater.update`). An absent key therefore means "leave
/// the tag alone", *not* "use the default argument" -- the defaults below apply
/// to a key that is present but empty. Getting this backwards is how the
/// converter came to send two tags the vendor never sets.
fn fires<'a>(cfg: &BTreeMap<String, Value>, key: &'a str) -> Option<&'a str> {
    cfg.contains_key(key).then_some(key)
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
fn session_refresher_type(cfg: &BTreeMap<String, Value>) -> Option<Emitted> {
    let value = match get_int(cfg, fires(cfg, "imsvoice.session_refresher_type_int")?, 0) {
        0 => 255, // CP_UNKNOWN
        2 => 0,   // CP_UAS
        _ => 1,   // CP_UAC
    };
    Some(Emitted { tag: tag::SESSION_REFRESHER_TYPE, value })
}

/// `SessionRefreshMethodUpdater`: only INVITE and UPDATE are reachable; the CP's
/// third value (INVITE_UPDATE = 3) has no carrier-config spelling.
///
/// Its key is on the vendor's ignore list, so in practice this never fires --
/// which is exactly why the presence check matters. Kept as a faithful port so
/// that a carrier which does re-enable the key gets the right answer.
fn session_refresh_method(cfg: &BTreeMap<String, Value>) -> Option<Emitted> {
    let value = if get_int(cfg, fires(cfg, "imsvoice.session_refresh_method_int")?, 1) == 0 {
        1
    } else {
        2
    };
    Some(Emitted { tag: tag::SESSION_REFRESH_METHOD, value })
}

/// `SessionExpireTimerUpdater`: there is no "session timer off" value, so the
/// supported bool folds into the timer as [`UNSET_INT`] -- the tag is then not
/// sent at all and the CP keeps its own default.
fn session_expiry(cfg: &BTreeMap<String, Value>) -> Vec<Emitted> {
    let supported = get_bool(cfg, "imsvoice.session_timer_supported_bool", true);
    let expires = if supported {
        get_int(cfg, "imsvoice.session_expires_timer_sec_int", UNSET_INT)
    } else {
        UNSET_INT
    };
    vec![
        Emitted { tag: tag::SESSION_EXPIRES_TIMER_SEC, value: expires },
        Emitted {
            tag: tag::MINIMUM_SESSION_EXPIRES_TIMER_SEC,
            value: get_int(cfg, "imsvoice.minimum_session_expires_timer_sec_int", UNSET_INT),
        },
    ]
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

/// `TransportTypeUpdater`: AOSP names four transports, the CP knows two. Only
/// TLS survives as itself; UDP, TCP and dynamic all arrive as TCP.
fn transport_type(cfg: &BTreeMap<String, Value>, key: &str, tag: u16) -> Option<Emitted> {
    if !cfg.contains_key(key) {
        return None;
    }
    let tls = get_int(cfg, key, 1) == 3; // Ims.PREFERRED_TRANSPORT_TLS
    Some(Emitted { tag, value: tls as i64 })
}

/// The SIP response codes a silent retry may be triggered by, and the bit each
/// one occupies. Not a shift of the code: the vendor assigns the bits in
/// ascending code order, so the table has to be carried verbatim.
const SILENT_RETRY_CODES: &[(u16, i64)] = &[
    (0, 0),
    (400, 1),
    (403, 2),
    (408, 4),
    (412, 8),
    (436, 16),
    (480, 32),
    (481, 64),
    (482, 128),
    (483, 256),
    (485, 512),
    (487, 1024),
    (488, 2048),
    (489, 4096),
    (491, 8192),
    (499, 16384),
    (500, 32768),
    (501, 65536),
    (502, 131072),
    (503, 262144),
    (504, 524288),
    (505, 1048576),
    (513, 2097152),
    (580, 4194304),
    (606, 8388608),
    (607, 16777216),
    // 600 is in the EPSFB updater's map only, not in the shared enum.
    (600, 33554432),
];

/// `EpsfbSilentRetryUpdater`, via `StringUtil.parseErrorCodeString`: a list of
/// three-character patterns, where `x` stands for any digit and a leading `!`
/// removes matches instead of adding them. Order matters -- `4xx` then `!403`
/// is every 4xx except 403 -- so this is a fold over the list, not a filter.
fn epsfb_silent_retry(cfg: &BTreeMap<String, Value>) -> Emitted {
    let patterns: &[String] = match cfg.get("epsfb_silent_retry_error_code_string_array") {
        Some(Value::TextArray(v)) => v,
        _ => &[],
    };
    let mut set: Vec<u16> = Vec::new();
    for pattern in patterns {
        let (remove, pattern) = match pattern.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, pattern.as_str()),
        };
        if pattern.len() != 3 {
            continue;
        }
        let matched: Vec<u16> = SILENT_RETRY_CODES
            .iter()
            .map(|(code, _)| *code)
            .filter(|code| {
                // Only three-digit codes can match a three-character pattern,
                // which is what keeps the map's 0 entry out of every wildcard.
                *code >= 100
                    && format!("{code}")
                        .chars()
                        .zip(pattern.chars())
                        .all(|(c, p)| p == 'x' || p == c)
            })
            .collect();
        for code in matched {
            set.retain(|c| *c != code);
            if !remove {
                set.push(code);
            }
        }
    }
    let value = set
        .iter()
        .filter_map(|code| SILENT_RETRY_CODES.iter().find(|(c, _)| c == code))
        .fold(0i64, |mask, (_, bit)| mask | bit);
    Emitted { tag: tag::EPSFB_SILENT_RETRY_ERROR, value }
}

/// `VoLTEVoWifiRetryErrorCodeUpdater`: the same bit table, but only three codes
/// are flagged as usable here and the match is exact -- no wildcards, no
/// negation, and an unlisted code is warned about and skipped.
fn volte_vowifi_retry_error_code(cfg: &BTreeMap<String, Value>) -> Emitted {
    const ALLOWED: &[u16] = &[481, 500, 503];
    let codes: &[String] = match cfg.get("volte_vowifi_silent_retry_error_code_string_array") {
        Some(Value::TextArray(v)) => v,
        _ => &[],
    };
    let value = codes
        .iter()
        .filter_map(|s| s.parse::<u16>().ok())
        .filter(|c| ALLOWED.contains(c))
        .filter_map(|c| SILENT_RETRY_CODES.iter().find(|(code, _)| *code == c))
        .fold(0i64, |mask, (_, bit)| mask | bit);
    Emitted { tag: tag::VOLTE_VOWIFI_RETRY_ERROR_CODE, value }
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
    out.extend(session_refresher_type(cfg));
    out.extend(session_refresh_method(cfg));
    out.extend(session_expiry(cfg));
    // RegistrationExpiryTimerUpdater: two independent passthroughs. An unset
    // one reads back as -1 and is dropped by the rule at the foot of this
    // function, which is exactly what the vendor's builder does with it.
    for (key, t) in [
        ("ims.registration_expiry_timer_sec_int", tag::REGISTRATION_EXPIRY_TIMER_SEC),
        (
            "ims.registration_subscribe_expiry_timer_sec_int",
            tag::REG_SUBSCRIBE_EXPIRY_TIMER_SEC,
        ),
    ] {
        out.push(Emitted { tag: t, value: get_int(cfg, key, UNSET_INT) });
    }
    // The silent-retry trio reads vendor keys that no AOSP layer defines, so
    // most carriers configure none of it -- but RegistrationAdaptor sends all
    // three unconditionally, defaulting to 0, and the capture confirms the CP
    // is handed them. An out-of-range retry policy falls back to that 0 rather
    // than being clamped.
    let retry = get_int(cfg, "volte_vowifi_silent_retry_int", 0);
    out.push(Emitted {
        tag: tag::VOLTE_VOWIFI_SILENT_RETRY,
        value: if (0..4).contains(&retry) { retry } else { 0 },
    });
    out.push(epsfb_silent_retry(cfg));
    out.push(volte_vowifi_retry_error_code(cfg));
    out.extend(transport_type(
        cfg,
        "imsss.ut_transport_type_int",
        tag::XCAP_AS_TRANSPORT_TYPE,
    ));
    out.extend(transport_type(
        cfg,
        "bsf.bsf_transport_type_int",
        tag::XCAP_BSF_TRANSPORT_TYPE,
    ));
    // GeolocationPidfInRegisterUpdater: one AOSP list of where a PIDF location
    // may be attached, split into the CP's two per-access-type flags.
    //
    // Its key is on the vendor's ignore list too, so the tags it would feed are
    // instead sent from ShannonIms' own defaults -- 1044 = 1 and 1045 = 0, the
    // same on both of the device's SIMs. Like the five hardcoded SIP timers
    // they are the plugin's to send, not the database's to carry.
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
    // The vendor's builder never puts a -1 on the wire, so a transform is free
    // to compute one and mean "leave this tag alone" -- see [`UNSET_INT`].
    out.retain(|e| e.value != UNSET_INT);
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

/// `TextPayloadDescriptionUpdater`: T.140 then redundancy, and unlike every
/// other payload type these two are plain ints inside the capability bundle
/// rather than one-element arrays.
fn text_descriptor(cfg: &BTreeMap<String, Value>) -> EmittedBytes {
    let bundle = "imsrtt.text_codec_capability_payload_types_bundle.imsrtt";
    let pt = |leaf: &str| get_int(cfg, &format!("{bundle}.{leaf}"), UNSET as i64) as u8;
    EmittedBytes {
        tag: bytes_tag::TEXT_CODEC_CAPABILITY,
        value: vec![pt("t140_payload_type_int"), pt("red_payload_type_int")],
    }
}

/// `DtmfPayloadDescriptionUpdater`: wideband first, then narrowband -- the
/// opposite of the order AOSP lists them in, and the two are indistinguishable
/// on the wire, so getting it backwards is silent.
fn dtmf_descriptor(cfg: &BTreeMap<String, Value>) -> EmittedBytes {
    let pt = |which: &str| {
        payload_types(cfg, which).first().map(|v| *v as u8).unwrap_or(UNSET)
    };
    EmittedBytes {
        tag: bytes_tag::DTMF_PAYLOAD_DESCRIPTION,
        value: vec![pt("dtmfwb"), pt("dtmfnb")],
    }
}

/// The packed descriptors, for a fully merged configuration.
pub fn apply_bytes(cfg: &BTreeMap<String, Value>) -> Vec<EmittedBytes> {
    let mut out = Vec::new();
    out.extend(amr_descriptor(cfg, "amrwb", bytes_tag::AMR_WB_PAYLOAD_DESCRIPTION));
    out.extend(amr_descriptor(cfg, "amrnb", bytes_tag::AMR_NB_PAYLOAD_DESCRIPTION));
    out.extend(evs_descriptor(cfg));
    // Both of these are a fixed two bytes that the vendor always sends, filling
    // an unconfigured payload type with UNSET rather than dropping the tag.
    out.push(text_descriptor(cfg));
    out.push(dtmf_descriptor(cfg));
    out.sort_by_key(|e| e.tag);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The AOSP defaults these transforms read, from
    /// CarrierConfigManager.getDefaults(). Values verified against a live
    /// `dumpsys carrier_config` (docs/subsystems/modem/voice.md).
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
        m.insert("imsvoice.session_refresher_type_int".into(), Value::Int(1));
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
        // AOSP's own default is 1, which is CP_UAC and not the 255 that
        // mm-sit-ims-config.c's "default" set carries -- that frame was
        // captured with o2's config live, and o2 pins the key to 0. The
        // device's policy store settles it: o2 reads 255, the other SIM 1.
        assert_eq!(value_of(&out, tag::SESSION_REFRESHER_TYPE), Some(1));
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

    /// -1 is the CP's "not set", and the vendor's builder refuses to put one on
    /// the wire -- so an absent list has to leave the tag out entirely rather
    /// than send 0xffffffff, which the CP would take as a real bitmask.
    #[test]
    fn an_absent_algorithm_list_is_left_alone() {
        let mut cfg = aosp_defaults();
        cfg.remove("ims.ipsec_authentication_algorithms_int_array");
        assert_eq!(value_of(&apply(&cfg), tag::IPSEC_AUTHENTICATION_ALGORITHM), None);
    }

    #[test]
    fn a_disabled_session_timer_is_omitted_not_zeroed() {
        let mut cfg = aosp_defaults();
        cfg.insert("imsvoice.session_timer_supported_bool".into(), Value::Bool(false));
        assert_eq!(value_of(&apply(&cfg), tag::SESSION_EXPIRES_TIMER_SEC), None);
    }

    /// Only TLS is a transport of its own to the CP; the rest are TCP.
    #[test]
    fn transport_types_collapse_to_two() {
        let mut cfg = aosp_defaults();
        cfg.insert("imsss.ut_transport_type_int".into(), Value::Int(1));
        cfg.insert("bsf.bsf_transport_type_int".into(), Value::Int(3));
        let out = apply(&cfg);
        assert_eq!(value_of(&out, tag::XCAP_AS_TRANSPORT_TYPE), Some(0));
        assert_eq!(value_of(&out, tag::XCAP_BSF_TRANSPORT_TYPE), Some(1));
    }

    /// A wildcard adds a whole class and a later `!` takes one back out, so the
    /// list has to be folded in order rather than filtered.
    #[test]
    fn silent_retry_patterns_are_applied_in_order() {
        let mut cfg = aosp_defaults();
        cfg.insert(
            "epsfb_silent_retry_error_code_string_array".into(),
            Value::TextArray(vec!["48x".into(), "!483".into(), "503".into()]),
        );
        // 48x covers the seven the table knows besides 483 -- 484 and 486 are
        // not in it and so cannot be matched by a wildcard either.
        assert_eq!(
            value_of(&apply(&cfg), tag::EPSFB_SILENT_RETRY_ERROR),
            Some(32 + 64 + 128 + 512 + 1024 + 2048 + 4096 + 262144)
        );
    }

    /// The VoLTE/VoWiFi list shares the bit table but accepts only three codes,
    /// and silently drops anything else rather than failing the whole key.
    #[test]
    fn the_volte_retry_list_takes_only_its_three_codes() {
        let mut cfg = aosp_defaults();
        cfg.insert(
            "volte_vowifi_silent_retry_error_code_string_array".into(),
            Value::TextArray(vec!["481".into(), "503".into(), "403".into()]),
        );
        assert_eq!(
            value_of(&apply(&cfg), tag::VOLTE_VOWIFI_RETRY_ERROR_CODE),
            Some(64 + 262144)
        );
    }
}
