// SPDX-License-Identifier: GPL-2.0-or-later
//! Reader for Google's CarrierSettings data.
//!
//! A Pixel product partition ships `/product/etc/CarrierSettings/` — one
//! protobuf per carrier, plus `default.pb`, `others.pb` and `carrier_list.pb`.
//! Between them they hold the per-carrier IMS configuration the CP needs, which
//! exists nowhere else: AOSP's own `CarrierConfig.apk` asset for a carrier is a
//! few UI keys and no `ims*` at all, and `dumpsys` only ever covers a SIM that
//! is physically present.
//!
//! Extract the files with `lpunpack` plus `scripts/ext4-extract.py`; see
//! `docs/subsystems/modem/voice.md`.
//!
//! **The effective configuration is layered.** A carrier's own file carries only
//! its deltas — `o2_de.pb` is 3 KB against 141 keys in the merged result — so
//! reading one alone gives a config that is wrong by omission. [`Merged`] puts
//! `default.pb` underneath, which is the same shape `mm-sit-ims-config.c`
//! already has by hand (`default_ints` + `o2_ints`).

use std::collections::BTreeMap;

pub mod db;
pub mod mapping;
pub mod transform;

include!(concat!(env!("OUT_DIR"), "/carrier_settings.rs"));

/// A configuration value, in the AOSP `PersistableBundle` type it was stored as.
///
/// The type matters downstream: the CP reads each hidden-menu tag back as a
/// specific type, and nothing on the SIT wire declares which — so the type has
/// to survive the conversion rather than be re-derived from the key name.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Text(String),
    Int(i32),
    Long(i64),
    Bool(bool),
    TextArray(Vec<String>),
    IntArray(Vec<i32>),
    /// A nested bundle, flattened into `parent.child` keys by [`flatten`].
    Bundle(BTreeMap<String, Value>),
}

impl Value {
    fn from_config(c: &Config) -> Option<Value> {
        // Exactly one of these is set per entry. Checked in field order so a
        // hypothetical entry with two set resolves deterministically rather
        // than by whichever branch happens to come first.
        if let Some(v) = &c.text_value {
            Some(Value::Text(v.clone()))
        } else if let Some(v) = c.int_value {
            Some(Value::Int(v))
        } else if let Some(v) = c.long_value {
            Some(Value::Long(v))
        } else if let Some(v) = c.bool_value {
            Some(Value::Bool(v))
        } else if let Some(a) = &c.text_array {
            Some(Value::TextArray(a.item.clone()))
        } else if let Some(a) = &c.int_array {
            Some(Value::IntArray(a.item.clone()))
        } else {
            c.bundle
                .as_ref()
                .map(|b| Value::Bundle(config_map(b)))
        }
    }

    /// Render the way AOSP's `<bundle>` XML does, so a converted carrier can be
    /// diffed against a `dumpsys`-derived capture.
    pub fn to_display(&self) -> String {
        match self {
            Value::Text(v) => v.clone(),
            Value::Int(v) => v.to_string(),
            Value::Long(v) => v.to_string(),
            Value::Bool(v) => v.to_string(),
            Value::TextArray(v) => v.join(","),
            Value::IntArray(v) => v
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
                .join(","),
            Value::Bundle(m) => format!("<bundle of {}>", m.len()),
        }
    }
}

fn config_map(cfg: &CarrierConfig) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for c in &cfg.config {
        let Some(key) = &c.key else { continue };
        if let Some(v) = Value::from_config(c) {
            out.insert(key.clone(), v);
        }
    }
    out
}

/// One carrier's own file, unmerged.
#[derive(Debug, Clone)]
pub struct Carrier {
    pub canonical_name: String,
    pub version: i64,
    pub settings: BTreeMap<String, Value>,
    pub apns: Vec<ApnItem>,
}

impl Carrier {
    pub fn parse(bytes: &[u8]) -> Result<Carrier, prost::DecodeError> {
        let s = <CarrierSettings as prost::Message>::decode(bytes)?;
        Ok(Carrier {
            canonical_name: s.canonical_name.unwrap_or_default(),
            version: s.version.unwrap_or_default(),
            settings: s.configs.as_ref().map(config_map).unwrap_or_default(),
            apns: s.apns.map(|a| a.apn).unwrap_or_default(),
        })
    }
}

/// A carrier's configuration with `default.pb` underneath it.
#[derive(Debug, Clone)]
pub struct Merged {
    pub canonical_name: String,
    pub version: i64,
    pub settings: BTreeMap<String, Value>,
}

impl Merged {
    pub fn new(defaults: &Carrier, carrier: &Carrier) -> Merged {
        let mut settings = defaults.settings.clone();
        for (k, v) in &carrier.settings {
            settings.insert(k.clone(), v.clone());
        }
        Merged {
            canonical_name: carrier.canonical_name.clone(),
            version: carrier.version,
            settings,
        }
    }

    /// Keys the carrier actually overrode, i.e. where it differs from the
    /// defaults. This is the set a per-carrier record in `ims.db` needs to
    /// carry, and the set `mm-sit-ims-config.c` holds by hand for o2.
    pub fn overrides(defaults: &Carrier, carrier: &Carrier) -> BTreeMap<String, Value> {
        carrier
            .settings
            .iter()
            .filter(|(k, v)| defaults.settings.get(*k) != Some(v))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

/// Flatten nested bundles into dotted keys, the way `dumpsys` prints them.
pub fn flatten(settings: &BTreeMap<String, Value>) -> BTreeMap<String, Value> {
    let mut out = BTreeMap::new();
    for (k, v) in settings {
        match v {
            Value::Bundle(inner) => {
                for (ik, iv) in flatten(inner) {
                    out.insert(format!("{k}.{ik}"), iv);
                }
            }
            _ => {
                out.insert(k.clone(), v.clone());
            }
        }
    }
    out
}

/// `carrier_list.pb`: the SIM identities that select each carrier.
#[derive(Debug, Clone)]
pub struct CarrierIndex {
    pub entries: Vec<(String, CarrierId)>,
}

impl CarrierIndex {
    pub fn parse(bytes: &[u8]) -> Result<CarrierIndex, prost::DecodeError> {
        let list = <CarrierList as prost::Message>::decode(bytes)?;
        let mut entries = Vec::new();
        for e in list.entry {
            let name = e.canonical_name.unwrap_or_default();
            for id in e.carrier_id {
                entries.push((name.clone(), id));
            }
        }
        Ok(CarrierIndex { entries })
    }
}
