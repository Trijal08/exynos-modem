// SPDX-License-Identifier: GPL-2.0-or-later
//! Build `ims.db`: the per-carrier hidden-menu configuration ModemManager sends.
//!
//! Rows are **merged and already transformed** — the value stored is the value
//! the CP is handed. That is deliberate: the conversion is not a rename but ~21
//! value transforms (see [`crate::transform`]), and those belong at build time
//! where they can be diffed against a known-good capture, rather than in
//! ModemManager's C at runtime. Once the stored value is the CP value there is
//! nothing left for a runtime merge to gain, so the consumer does one flat
//! SELECT and no COALESCE.
//!
//! The `key` and `source` columns cost nothing and are what makes a wrong value
//! traceable back to the layer it came from.

use std::collections::BTreeMap;
use std::path::Path;

use crate::{flatten, mapping, transform, Carrier, CarrierIndex, Value};

/// AOSP `CarrierConfigManager` defaults, as `scripts/extract-aosp-carrier-defaults.py`
/// prints them. This layer is **not** in any protobuf — it is compiled into the
/// Android framework — and almost every transform input lives only here, so a
/// build without it silently takes every default argument.
pub fn parse_defaults(text: &str) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for line in text.lines() {
        if line.trim_start().starts_with('#') || line.trim().is_empty() {
            continue;
        }
        // Split before trimming: an empty string default prints as `key = `,
        // and trimming the line first turns the separator into ` =` so the
        // whole entry is dropped -- silently, and only for the empty ones.
        let Some((key, raw)) = line.split_once(" = ") else { continue };
        let (key, raw) = (key.trim(), raw.trim());
        let value = if raw == "true" || raw == "false" {
            Value::Bool(raw == "true")
        } else if let Some(inner) = raw.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let items: Vec<&str> = inner
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            match items.iter().map(|s| s.parse::<i32>()).collect::<Result<Vec<_>, _>>() {
                Ok(ints) => Value::IntArray(ints),
                Err(_) => Value::TextArray(items.into_iter().map(str::to_string).collect()),
            }
        } else if let Ok(i) = raw.parse::<i32>() {
            Value::Int(i)
        } else if let Ok(i) = raw.parse::<i64>() {
            Value::Long(i)
        } else {
            Value::Text(raw.to_string())
        };
        out.insert(key.to_string(), value);
    }
    out
}

/// AOSP keys ShannonIms throws away before it looks at anything else.
///
/// `CarrierConfigManagerReceiver.removeIgnoredCarrierConfigKeys` deletes these
/// from both bundles first, so no filter entry and no `*Updater` ever sees them
/// — the CP keeps its own value for the tags they would have fed. The list is a
/// built-in default (`ImsSimConfigDefaults`, `IGNORED_AOSP_IMS_CARRIERCONFIG_KEY_LIST`),
/// overridable per carrier in principle but overridden by none of the 506
/// shipped protobufs, so it is applied here as the constant it is in practice.
///
/// Without this the converter over-sends: it emitted REGISTRATION_EVENT_PACKAGE
/// _SUPPORTED and SESSION_REFRESH_METHOD, which the device's own policy store
/// has as "not set" for both of its SIMs.
const IGNORED_AOSP_KEYS: &[&str] = &[
    "ims.registration_event_package_supported_bool",
    "ims.geolocation_pidf_in_sip_register_support_int_array",
    "ims.geolocation_pidf_in_sip_invite_support_int_array",
    "imsemergency.emergency_callback_mode_supported_bool",
    "imsvt.video_codec_capability_payload_types_bundle",
    "imsvt.h264_payload_description_bundle",
    "imsvoice.session_refresh_method_int",
];

/// The three layers, innermost last, minus what the vendor discards.
pub fn merge(
    aosp: &BTreeMap<String, Value>,
    defaults: &Carrier,
    carrier: &Carrier,
) -> BTreeMap<String, Value> {
    let mut out = aosp.clone();
    for layer in [&defaults.settings, &carrier.settings] {
        for (k, v) in flatten(layer) {
            out.insert(k, v);
        }
    }
    // After the merge, not before: a carrier may well set a key the vendor then
    // discards, and the removal has to win over that too.
    for key in IGNORED_AOSP_KEYS {
        out.remove(*key);
        // Bundle keys are removed by prefix -- flatten() has already turned
        // `imsvt.h264_payload_description_bundle` into one entry per leaf.
        out.retain(|k, _| !k.starts_with(&format!("{key}.")));
    }
    out
}

/// One row of the settings table.
#[derive(Debug, Clone)]
pub struct Row {
    pub tag: u16,
    /// `int`, `str` or `bytes` — what the CP reads this tag back as. Nothing on
    /// the SIT wire declares it, so it cannot be re-derived downstream.
    pub kind: &'static str,
    pub int_value: Option<i64>,
    pub text_value: Option<String>,
    pub blob_value: Option<Vec<u8>>,
    /// The AOSP key this came from, or "" for a tag a transform synthesised.
    pub key: String,
}

/// The `USER_AGENT` tag. Stored as the carrier's **template** — the vendor's
/// string has `#MANUFACTURE#`/`#MODEL#`/`#AV#`/`#BUILD#` placeholders and a
/// per-carrier certification suffix — because the substitutions are per device
/// and belong to ModemManager, which already sends them in SET_DEVICE_INFO.
/// Baking an assembled string in here would make the database device-specific.
const TAG_USER_AGENT: u16 = 519;

/// Every tag a carrier's configuration produces.
pub fn rows_for(cfg: &BTreeMap<String, Value>) -> Vec<Row> {
    let mut rows: Vec<Row> = Vec::new();

    for (key, tag) in mapping::DIRECT {
        let Some(v) = cfg.get(*key) else { continue };
        let row = match v {
            Value::Int(i) => Some((*i as i64, None)),
            Value::Long(i) => Some((*i, None)),
            Value::Bool(b) => Some((*b as i64, None)),
            Value::Text(s) => Some((0, Some(s.clone()))),
            _ => None, // arrays never feed a straight-through tag
        };
        if let Some((i, text)) = row {
            rows.push(Row {
                tag: *tag,
                kind: if text.is_some() { "str" } else { "int" },
                int_value: text.is_none().then_some(i),
                text_value: text,
                blob_value: None,
                key: key.to_string(),
            });
        }
    }

    for e in transform::apply(cfg) {
        rows.push(Row {
            tag: e.tag,
            kind: "int",
            int_value: Some(e.value),
            text_value: None,
            blob_value: None,
            key: String::new(),
        });
    }

    for e in transform::apply_bytes(cfg) {
        rows.push(Row {
            tag: e.tag,
            kind: "bytes",
            int_value: None,
            text_value: None,
            blob_value: Some(e.value),
            key: String::new(),
        });
    }

    if let Some(Value::Text(ua)) = cfg.get("ims.ims_user_agent_string") {
        rows.push(Row {
            tag: TAG_USER_AGENT,
            kind: "str",
            int_value: None,
            text_value: Some(ua.clone()),
            blob_value: None,
            key: "ims.ims_user_agent_string".into(),
        });
    }

    rows.sort_by_key(|r| r.tag);
    rows.dedup_by_key(|r| r.tag);
    rows
}

const SCHEMA: &str = "
CREATE TABLE carrier (
    id             INTEGER PRIMARY KEY,
    canonical_name TEXT NOT NULL UNIQUE,
    version        INTEGER
);
-- The SIM identities that select a carrier, from carrier_list.pb. Deliberately
-- the same set ModemManager's samsung-sit resolver already extracts for cfg.db,
-- so ims.db reuses a lookup rather than adding one.
CREATE TABLE carrier_id (
    carrier   INTEGER NOT NULL REFERENCES carrier(id),
    mccmnc    TEXT,
    spn       TEXT,
    imsi      TEXT,
    gid1      TEXT,
    gid2      TEXT,
    iccid     TEXT
);
CREATE INDEX carrier_id_mccmnc ON carrier_id(mccmnc);
-- The carrier's APN list, exactly as CarrierSettings ships it, with the
-- vendor's enums already converted to what the CP is handed -- the same
-- division of labour as `setting` below.
--
-- The whole list matters, not just the one APN a context wants: the CP will not
-- match a URSP rule for any APN it has not been given a data profile for, and
-- answers MATCH_ALL_RULE_NOT_ALLOWED (2253) instead. Registering the list and
-- then attaching on the entry marked IA is what Android does, confirmed on the
-- wire -- see docs/subsystems/modem/voice.md.
CREATE TABLE apn (
    carrier   INTEGER NOT NULL REFERENCES carrier(id),
    seq       INTEGER NOT NULL,   -- the vendor's own order, which is significant
    name      TEXT,
    apn       TEXT NOT NULL,
    types     INTEGER NOT NULL,   -- ApnSetting bitmask: IMS = 0x40, IA = 0x100
    bearers   INTEGER NOT NULL,   -- 1 << (radio tech - 1); 0 means any
    protocol  INTEGER NOT NULL,   -- SIT PdpType: 1 = IPv4, 2 = IPv6, 3 = IPv4v6
    roaming   INTEGER NOT NULL,
    PRIMARY KEY (carrier, seq)
) WITHOUT ROWID;
-- Merged and already transformed: `value` is what the CP is handed.
CREATE TABLE setting (
    carrier INTEGER NOT NULL REFERENCES carrier(id),
    tag     INTEGER NOT NULL,
    kind    TEXT NOT NULL,      -- int | str | bytes
    int_value  INTEGER,
    text_value TEXT,
    blob_value BLOB,
    key     TEXT,               -- the AOSP key it came from, for tracing
    PRIMARY KEY (carrier, tag)
) WITHOUT ROWID;
";

/// One APN of a carrier's list, with the vendor's enums already mapped to the
/// values the CP expects.
pub struct ApnRow {
    pub name: String,
    pub apn: String,
    pub types: u32,
    pub bearers: u32,
    pub protocol: u8,
    pub roaming: u8,
}

/// `ApnItem.type` and `bearer_bitmask` are 1-based enum lists; AOSP turns each
/// into `1 << (n - 1)`.
fn bitmask<I: IntoIterator<Item = i32>>(values: I) -> u32 {
    values
        .into_iter()
        .filter(|&v| (1..=32).contains(&v))
        .fold(0u32, |m, v| m | 1 << (v - 1))
}

/// `ApnItem.Protocol` is IP = 0, IPV6 = 1, IPV4V6 = 2; SIT numbers the same
/// three from one. Absent means IPv4, which is the vendor's own default.
fn sit_pdp(protocol: Option<i32>) -> u8 {
    (protocol.unwrap_or(0) + 1) as u8
}

/// Convert a carrier's APN list for the database.
pub fn apn_rows(apns: &[crate::ApnItem]) -> Vec<ApnRow> {
    apns.iter()
        .filter_map(|a| {
            // An entry with no APN names no DNN, so there is nothing to
            // register and nothing to attach with.
            let apn = a.apn.clone().filter(|s| !s.is_empty())?;
            let bearers = a
                .bearer_bitmask
                .as_deref()
                .map(|b| bitmask(b.split('|').filter_map(|t| t.trim().parse().ok())))
                .unwrap_or(0);
            Some(ApnRow {
                name: a.name.clone().unwrap_or_default(),
                apn,
                types: bitmask(a.r#type.iter().copied()),
                bearers,
                protocol: sit_pdp(a.protocol),
                roaming: sit_pdp(a.roaming_protocol.or(a.protocol)),
            })
        })
        .collect()
}

/// Write the database. Overwrites any existing file.
pub fn write(
    path: &Path,
    carriers: &[(String, i64, Vec<Row>, Vec<ApnRow>)],
    index: &CarrierIndex,
) -> Result<(), rusqlite::Error> {
    let _ = std::fs::remove_file(path);
    let mut conn = rusqlite::Connection::open(path)?;
    conn.execute_batch(SCHEMA)?;
    let tx = conn.transaction()?;
    {
        let mut ids: BTreeMap<&str, i64> = BTreeMap::new();
        let mut ins_carrier =
            tx.prepare("INSERT INTO carrier (canonical_name, version) VALUES (?1, ?2)")?;
        let mut ins_setting = tx.prepare(
            "INSERT OR REPLACE INTO setting
             (carrier, tag, kind, int_value, text_value, blob_value, key)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        let mut ins_apn = tx.prepare(
            "INSERT INTO apn
             (carrier, seq, name, apn, types, bearers, protocol, roaming)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )?;
        for (name, version, rows, apns) in carriers {
            ins_carrier.execute(rusqlite::params![name, version])?;
            let id = tx.last_insert_rowid();
            ids.insert(name.as_str(), id);
            for (seq, a) in apns.iter().enumerate() {
                ins_apn.execute(rusqlite::params![
                    id,
                    seq as i64,
                    if a.name.is_empty() { None } else { Some(&a.name) },
                    a.apn,
                    a.types,
                    a.bearers,
                    a.protocol,
                    a.roaming,
                ])?;
            }
            for r in rows {
                ins_setting.execute(rusqlite::params![
                    id,
                    r.tag,
                    r.kind,
                    r.int_value,
                    r.text_value,
                    r.blob_value,
                    if r.key.is_empty() { None } else { Some(&r.key) },
                ])?;
            }
        }
        let mut ins_id = tx.prepare(
            "INSERT INTO carrier_id (carrier, mccmnc, spn, imsi, gid1, gid2, iccid)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        )?;
        for (name, cid) in &index.entries {
            // An identity for a carrier we have no configuration for cannot be
            // resolved to anything, so it is not worth a row.
            let Some(id) = ids.get(name.as_str()) else { continue };
            ins_id.execute(rusqlite::params![
                id,
                cid.mccmnc,
                cid.spn,
                cid.imsi_prefix,
                cid.gid1,
                cid.gid2,
                cid.iccid_prefix
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}
