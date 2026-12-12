//! exynos-modem: userspace daemon for the Exynos s5300 modem's vendor channels.
//!
//! One daemon owns the three userspace-serviced channels of the discrete
//! Exynos-5300 modem, each on its own /dev node:
//!
//!   * boot -- brings the cold CP to ONLINE (the std_dl image download +
//!     handover), on /dev/umts_boot0.
//!   * rfs  -- the Remote File System server (carrier config + NV), on the RFS
//!     port (/dev/wwan0rfs0 today, /dev/umts_rfs0 once the kernel migrates it).
//!   * oem  -- the "GEMS" channel (/dev/umts_oem1): the UE-capability-config
//!     files the CP streams once ONLINE.  Left unanswered its internal LTE-RRC
//!     queue overflows and the modem asserts (PAL_QUEUE_FULL) mid-traffic --
//!     the random crash the mainline bring-up chased.
//!
//! Each channel is an independent device with no shared state, so each runs on
//! its own thread (a blocking read/poll loop; boot is a one-shot sequence that
//! then idles).  The oem+rfs readers are spawned before boot so they are already
//! draining when the CP reaches ONLINE (a request lost to a late-opened node
//! stalls the CP).
//!
//! Usage: exynos-modem [-v] [--model MODEL] [--boot-dev PATH|none]
//!                     [--rfs-dev PATH|none] [--oem-gems-dev PATH|none]
//!                     [--uecap-dir PATH]
//!   With no arguments it runs all three on their default nodes.  `none`
//!   disables that channel (e.g. --boot-dev none if the kernel driver boots the
//!   CP itself, keeping only the rfs+oem handlers).

mod boot;
mod chan;
mod detail;
mod gipc;
mod oem;
mod pb;
mod android_replay;
mod oem_ml;
mod radioext;
mod rfs;
mod store;

use std::ffi::OsString;
use std::path::PathBuf;
use std::thread;

const DEFAULT_BOOT_DEV: &str = "/dev/umts_boot0";
const DEFAULT_RFS_DEV: &str = "/dev/umts_rfs0";
const DEFAULT_OEM_DEV: &str = "/dev/umts_oem1";
const DEFAULT_RADIOEXT_DEV: &str = "/dev/umts_oem0";
const DEFAULT_OEM_ML_DEV: &str = "/dev/umts_oem2";
const DEFAULT_GIPC_DEV: &str = "/dev/umts_oem3";
const DEFAULT_UECAP_DIR: &str = "/vendor/firmware/uecapconfig";
/// Where the CP's property reads are answered from; see `oem::Oem::property`.
const DEFAULT_PROPERTY_DIR: &str = "/run/exynos-modem/properties";

/// A per-channel device selection: the built-in default, an explicit path, or
/// disabled (`none`).
enum Dev {
    Default,
    Path(PathBuf),
    Off,
}

impl Dev {
    /// Resolve to the device path to serve, or None when disabled.
    fn resolve(self, default: &str) -> Option<PathBuf> {
        match self {
            Dev::Default => Some(PathBuf::from(default)),
            Dev::Path(p) => Some(p),
            Dev::Off => None,
        }
    }
}

/// `none` (any case) disables the channel; anything else is a device path.
fn parse_dev(v: OsString) -> Dev {
    if v.to_str().is_some_and(|s| s.eq_ignore_ascii_case("none")) {
        Dev::Off
    } else {
        Dev::Path(PathBuf::from(v))
    }
}

struct Config {
    model: boot::Model,
    state_dir: PathBuf,
    boot: Dev,
    rfs: Dev,
    oem: Dev,
    radioext: Dev,
    oem_ml: Dev,
    gipc: Dev,
    uecap_dir: PathBuf,
    prop_dir: PathBuf,
    verbose: bool,
}

const HELP: &str = "\
usage: exynos-modem [OPTIONS]

Runs the Exynos s5300 modem's userspace channels; with no options it boots the
CP and serves rfs + oem on their default nodes.

  -v, --verbose          log decoded requests/replies on every channel
      --model MODEL       CP model to boot          (default 5300; supported: 5300)
      --boot-dev PATH     boot device node          (default /dev/umts_boot0)
      --rfs-dev PATH      RFS file channel node     (default /dev/umts_rfs0)
      --oem-gems-dev PATH oem/GEMS node             (default /dev/umts_oem1)
      --oem-radioext-dev PATH  radioext/coex node   (default /dev/umts_oem0)
      --oem-ml-dev PATH        modem-ML node        (default /dev/umts_oem2)
      --oem-gipc-dev PATH      GEMS GIPC node       (default /dev/umts_oem3)
      --uecap-dir PATH    UE-cap config directory   (default /vendor/firmware/uecapconfig)
      --property-dir PATH  directory of files answering the CP's property
                          reads, one per property name
                          (default /run/exynos-modem/properties)
      --state-dir PATH    where the modem's own files are kept, preferred over
                          the read-only vendor partitions (default /var/lib/exynos-modem)
  -h, --help              show this help

Pass `none` to a --*-dev option to disable that channel, e.g. `--boot-dev none`
to let the kernel driver boot the CP itself and keep only rfs + oem.";

fn parse_args() -> Config {
    use lexopt::prelude::*;

    let mut cfg = Config {
        model: boot::Model::S5300,
        state_dir: PathBuf::from(store::DEFAULT_ROOT),
        boot: Dev::Default,
        rfs: Dev::Default,
        oem: Dev::Default,
        radioext: Dev::Default,
        oem_ml: Dev::Default,
        gipc: Dev::Default,
        uecap_dir: PathBuf::from(DEFAULT_UECAP_DIR),
        prop_dir: PathBuf::from(DEFAULT_PROPERTY_DIR),
        verbose: false,
    };
    let mut parser = lexopt::Parser::from_env();
    loop {
        let arg = match parser.next() {
            Ok(Some(a)) => a,
            Ok(None) => break,
            Err(e) => {
                eprintln!("exynos-modem: {}", e);
                std::process::exit(2);
            }
        };
        let r = match arg {
            Short('v') | Long("verbose") => {
                cfg.verbose = true;
                Ok(())
            }
            Short('h') | Long("help") => {
                println!("{}", HELP);
                std::process::exit(0);
            }
            Long("model") => match parser.value() {
                Ok(v) => match boot::Model::parse(&v.to_string_lossy()) {
                    Some(m) => {
                        cfg.model = m;
                        Ok(())
                    }
                    None => {
                        eprintln!(
                            "exynos-modem: unsupported --model {:?} (supported: {})",
                            v,
                            boot::Model::SUPPORTED
                        );
                        std::process::exit(2);
                    }
                },
                Err(e) => Err(e),
            },
            Long("boot-dev") => parser.value().map(|v| cfg.boot = parse_dev(v)),
            Long("rfs-dev") => parser.value().map(|v| cfg.rfs = parse_dev(v)),
            Long("oem-gems-dev") => parser.value().map(|v| cfg.oem = parse_dev(v)),
            Long("oem-radioext-dev") => parser.value().map(|v| cfg.radioext = parse_dev(v)),
            Long("oem-ml-dev") => parser.value().map(|v| cfg.oem_ml = parse_dev(v)),
            Long("oem-gipc-dev") => parser.value().map(|v| cfg.gipc = parse_dev(v)),
            Long("uecap-dir") => parser.value().map(|v| cfg.uecap_dir = PathBuf::from(v)),
            Long("property-dir") => parser.value().map(|v| cfg.prop_dir = PathBuf::from(v)),
            Long("state-dir") => parser.value().map(|v| cfg.state_dir = PathBuf::from(v)),
            _ => Err(arg.unexpected()),
        };
        if let Err(e) = r {
            eprintln!("exynos-modem: {}", e);
            std::process::exit(2);
        }
    }
    cfg
}

fn main() {
    let cfg = parse_args();
    let verbose = cfg.verbose;
    let uecap_dir = cfg.uecap_dir;
    let state_dir = cfg.state_dir;
    let model = cfg.model;

    let mut handles = Vec::new();

    // Readers first: they open + block on read before boot drives the CP online,
    // so no early request is lost.
    if let Some(dev) = cfg.oem.resolve(DEFAULT_OEM_DEV) {
        let sd = state_dir.clone();
        let ud = uecap_dir.clone();
        let pd = cfg.prop_dir.clone();
        handles.push(thread::spawn(move || {
            oem::run(&dev, ud, pd, sd, verbose)
        }));
    }
    if let Some(dev) = cfg.gipc.resolve(DEFAULT_GIPC_DEV) {
        let ud = uecap_dir.clone();
        handles.push(thread::spawn(move || gipc::run(&dev, ud, verbose)));
    }
    if let Some(dev) = cfg.oem_ml.resolve(DEFAULT_OEM_ML_DEV) {
        handles.push(thread::spawn(move || oem_ml::run(&dev, verbose)));
    }
    if let Some(dev) = cfg.radioext.resolve(DEFAULT_RADIOEXT_DEV) {
        handles.push(thread::spawn(move || radioext::run(&dev, verbose)));
    }
    if let Some(dev) = cfg.rfs.resolve(DEFAULT_RFS_DEV) {
        let sd = state_dir.clone();
        handles.push(thread::spawn(move || rfs::run(&dev, sd, verbose)));
    }
    if let Some(dev) = cfg.boot.resolve(DEFAULT_BOOT_DEV) {
        handles.push(thread::spawn(move || boot::run(model, &dev)));
    }

    if handles.is_empty() {
        eprintln!("exynos-modem: all channels disabled, nothing to do");
        return;
    }
    for h in handles {
        let _ = h.join();
    }
}
