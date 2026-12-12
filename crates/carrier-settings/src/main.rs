// SPDX-License-Identifier: GPL-2.0-or-later
//! Offline tool over a CarrierSettings directory.
//!
//! Today it reads and merges; emitting `ims.db` is the next step and wants the
//! AOSP-key -> hidden-menu-tag table, which is the vendor's own
//! (`CpImsCarrierConfigConstant.java` in the ShannonIms decompile) rather than
//! anything to be inferred here.
//!
//!     carrier-settings-tool dump      DIR CARRIER   merged effective config
//!     carrier-settings-tool overrides DIR CARRIER   only what the carrier changes
//!     carrier-settings-tool index     DIR           SIM identity -> carrier
//!     carrier-settings-tool apns      DIR CARRIER   the vendor's APN list

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use carrier_settings::{db, flatten, Carrier, CarrierIndex, Merged, Value};

const USAGE: &str = "\
usage: carrier-settings-tool COMMAND DIR [CARRIER]

  dump      DIR CARRIER   merged effective config (default.pb underneath)
  overrides DIR CARRIER   only the keys the carrier changes
  index     DIR           SIM identity -> canonical carrier name
  apns      DIR CARRIER   the vendor's APN list, including the attach type
  build-db  DIR AOSP_DEFAULTS OUT.db   convert every carrier

DIR is an extracted /product/etc/CarrierSettings. AOSP_DEFAULTS is the output of
scripts/extract-aosp-carrier-defaults.py -- the framework layer that no protobuf
carries and most transforms read.
";

fn read(dir: &Path, name: &str) -> Result<Carrier, String> {
    let path: PathBuf = dir.join(format!("{name}.pb"));
    let bytes = std::fs::read(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    Carrier::parse(&bytes).map_err(|e| format!("{}: {e}", path.display()))
}

fn print_settings(settings: &BTreeMap<String, Value>, only_ims: bool) {
    for (k, v) in flatten(settings) {
        if only_ims && !k.starts_with("ims") {
            continue;
        }
        println!("{k} = {}", v.to_display());
    }
}

fn run() -> Result<(), String> {
    let mut args = std::env::args().skip(1);
    let cmd = args.next().ok_or_else(|| USAGE.to_string())?;
    let dir = PathBuf::from(args.next().ok_or_else(|| USAGE.to_string())?);
    let carrier = args.next();

    match cmd.as_str() {
        "dump" | "overrides" | "apns" => {
            let name = carrier.ok_or_else(|| USAGE.to_string())?;
            let defaults = read(&dir, "default")?;
            let c = read(&dir, &name)?;
            match cmd.as_str() {
                "dump" => {
                    let m = Merged::new(&defaults, &c);
                    eprintln!(
                        "# {} version {} -- {} keys merged ({} from the carrier)",
                        m.canonical_name,
                        m.version,
                        m.settings.len(),
                        c.settings.len()
                    );
                    print_settings(&m.settings, false);
                }
                "overrides" => {
                    let o = Merged::overrides(&defaults, &c);
                    eprintln!("# {} -- {} overrides", c.canonical_name, o.len());
                    print_settings(&o, false);
                }
                _ => {
                    for a in &c.apns {
                        println!(
                            "{:<28} apn={:<24} type={:?} bearer={}",
                            a.name.clone().unwrap_or_default(),
                            a.apn.clone().unwrap_or_default(),
                            a.r#type,
                            a.bearer_bitmask.clone().unwrap_or_default()
                        );
                    }
                }
            }
        }
        "index" => {
            let bytes = std::fs::read(dir.join("carrier_list.pb"))
                .map_err(|e| format!("carrier_list.pb: {e}"))?;
            let index = CarrierIndex::parse(&bytes).map_err(|e| e.to_string())?;
            eprintln!("# {} identities", index.entries.len());
            for (name, id) in &index.entries {
                let mut parts = vec![format!("mccmnc={}", id.mccmnc.clone().unwrap_or_default())];
                for (label, v) in [
                    ("spn", &id.spn),
                    ("imsi", &id.imsi_prefix),
                    ("gid1", &id.gid1),
                    ("gid2", &id.gid2),
                    ("iccid", &id.iccid_prefix),
                ] {
                    if let Some(v) = v {
                        parts.push(format!("{label}={v}"));
                    }
                }
                println!("{name}\t{}", parts.join(" "));
            }
        }
        "build-db" => {
            let aosp_path = carrier.ok_or_else(|| USAGE.to_string())?;
            let out = std::env::args().nth(4).ok_or_else(|| USAGE.to_string())?;
            let aosp = db::parse_defaults(
                &std::fs::read_to_string(&aosp_path).map_err(|e| format!("{aosp_path}: {e}"))?,
            );
            let defaults = read(&dir, "default")?;
            let index = {
                let bytes = std::fs::read(dir.join("carrier_list.pb"))
                    .map_err(|e| format!("carrier_list.pb: {e}"))?;
                CarrierIndex::parse(&bytes).map_err(|e| e.to_string())?
            };
            // A carrier of its own, so an unrecognised SIM still resolves to a
            // usable set rather than to nothing. Every per-carrier row already
            // has this layer merged underneath it; this is the same layer with
            // no carrier on top, and it is what the consumer falls back to.
            let mut carriers = vec![(
                "default".to_string(),
                defaults.version,
                db::rows_for(&db::merge(&aosp, &defaults, &Carrier {
                    canonical_name: "default".into(),
                    version: defaults.version,
                    settings: Default::default(),
                    apns: Vec::new(),
                })),
                // The fallback layer has no APNs of its own: an unrecognised
                // SIM has no carrier APN list to register either.
                Vec::new(),
            )];
            let mut entries = std::fs::read_dir(&dir)
                .map_err(|e| format!("{}: {e}", dir.display()))?
                .filter_map(|e| e.ok())
                .filter_map(|e| {
                    let n = e.file_name().to_string_lossy().to_string();
                    n.strip_suffix(".pb").map(str::to_string)
                })
                .filter(|n| !matches!(n.as_str(), "carrier_list" | "default" | "others"))
                .collect::<Vec<_>>();
            entries.sort();
            for name in entries {
                let c = read(&dir, &name)?;
                let merged = db::merge(&aosp, &defaults, &c);
                carriers.push((
                    c.canonical_name.clone(),
                    c.version,
                    db::rows_for(&merged),
                    db::apn_rows(&c.apns),
                ));
            }
            let total: usize = carriers.iter().map(|(_, _, r, _)| r.len()).sum();
            let apns: usize = carriers.iter().map(|(_, _, _, a)| a.len()).sum();
            eprintln!(
                "# {} carriers, {} settings, {} APNs, {} identities -> {out}",
                carriers.len(),
                total,
                apns,
                index.entries.len()
            );
            db::write(std::path::Path::new(&out), &carriers, &index)
                .map_err(|e| format!("{out}: {e}"))?;
        }
        _ => return Err(USAGE.to_string()),
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
