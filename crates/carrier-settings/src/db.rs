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

/// Write the database. Overwrites any existing file.
pub fn write(
    path: &Path,
    carriers: &[(String, i64, Vec<Row>)],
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
        for (name, version, rows) in carriers {
            ins_carrier.execute(rusqlite::params![name, version])?;
            let id = tx.last_insert_rowid();
            ids.insert(name.as_str(), id);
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
