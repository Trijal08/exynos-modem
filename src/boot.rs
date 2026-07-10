//! CP boot dispatch.
//!
//! Each modem generation has its own boot protocol (image layout, std_dl
//! handshake, handover block); this module selects one by `Model` and delegates
//! to its implementation.  Only the Exynos s5300 is implemented today
//! (boot/s5300.rs); the enum + --model flag exist so another generation slots in
//! beside it without touching the rfs/oem channels (which are model-agnostic).

mod common;
mod s5300;

use std::path::Path;

/// The CP model whose boot protocol to speak.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Model {
    S5300,
}

impl Model {
    /// Parse the --model value; None for an unsupported model.
    pub fn parse(s: &str) -> Option<Model> {
        match s.to_ascii_lowercase().as_str() {
            "5300" | "s5300" => Some(Model::S5300),
            _ => None,
        }
    }

    /// Models accepted by --model, for help/error text.
    pub const SUPPORTED: &'static str = "5300";
}

/// Boot the CP once for the selected model, then hold the boot fd open (closing
/// it can reset the CP).  A boot failure is logged; the other channels keep
/// running.
pub fn run(model: Model, dev: &Path) {
    match model {
        Model::S5300 => s5300::run(dev),
    }
}
