// SPDX-License-Identifier: GPL-2.0-or-later
//
//! sit-proxy: lets ModemManager and debug tools share the Exynos SIT control
//! ports.
//!
//! The kernel allows several processes to open `/dev/wwan0sitN`, but they all
//! dequeue from one shared rxq, so concurrent readers steal each other's
//! frames. In practice that means exactly one useful owner -- ModemManager --
//! and every debugging session has to stop it first. This daemon becomes that
//! owner and hands out AF_UNIX sockets instead, the same shape `qmi-proxy` and
//! `mbim-proxy` have long used for QMI and MBIM.
//!
//! ```text
//! /dev/wwan0sit0 ─┐                      ┌─ /run/sit-proxy/0 ─┬─ ModemManager
//!                 ├── sit-proxy (1 proc) ┤                    └─ mm-sit-tool
//! /dev/wwan0sit1 ─┘                      └─ /run/sit-proxy/1 ─── (ims-helper)
//! ```
//!
//! One socket per device node, because the port *is* the stack selector under
//! DSDS -- the two SIT channels (0xF5/0xF6) are already independent streams
//! demultiplexed in the kernel, so this is two unrelated muxes that happen to
//! share a process. They share one because the CP is one device: a crash takes
//! both down together, and one process means one unit and one log.
//!
//! What crosses the socket is exactly what would have crossed the device node:
//! whole SIT frames, nothing wrapped around them, no handshake. The proxy reads
//! the 8-byte header to route and is otherwise blind to the protocol -- with a
//! single forced exception, the CP-global indication filter, documented in
//! `mux.rs`.
//!
//! Usage: sit-proxy [-v] [--dev PATH]... [--socket-dir DIR] [--trace PATH]

mod auth;
mod log;
mod mux;
#[cfg(feature = "polkit")]
mod polkit;
mod port;

use std::path::{Path, PathBuf};
use std::process::exit;
use std::thread;

const DEFAULT_DEVS: [&str; 2] = ["/dev/wwan0sit0", "/dev/wwan0sit1"];
const DEFAULT_SOCKET_DIR: &str = "/run/sit-proxy";

const USAGE: &str = "\
sit-proxy -- share the Exynos SIT control ports between ModemManager and tools

Usage: sit-proxy [OPTIONS]

Options:
  -v, --verbose        Log every connect, drop and resync
      --dev PATH       SIT device node; repeat for more than one.
                       Default: /dev/wwan0sit0 /dev/wwan0sit1
      --socket-dir DIR Directory for the per-port sockets, named by index.
                       Default: /run/sit-proxy  (so /run/sit-proxy/0, .../1)
      --auth MODE      none (default) or polkit (requires the Cargo feature).
                       SIT_PROXY_AUTH sets the default. No bus auto-detection.
                       polkit keeps raw sockets root-only and adds N.auth
                       sockets with an explicit authorization handshake.
      --trace PATH     Append every frame to a JSONL trace, one file per port:
                       the port index is inserted before the extension, so
                       --trace /tmp/sit-trace.jsonl writes /tmp/sit-trace.0.jsonl.
                       The format matches the downstream captures, so
                       `cargo run -p samsung-sit --example corpus-smoke` reads it.
                       NOTE: a trace contains subscriber data (IMSI, ICCID,
                       numbers, message bodies). Treat it accordingly.
  -h, --help           Show this help
";

struct Args {
    devs: Vec<PathBuf>,
    socket_dir: PathBuf,
    trace: Option<PathBuf>,
    verbose: bool,
    auth: auth::Mode,
}

fn parse_args() -> Result<Args, lexopt::Error> {
    use lexopt::prelude::*;

    let mut devs: Vec<PathBuf> = Vec::new();
    let mut socket_dir = PathBuf::from(DEFAULT_SOCKET_DIR);
    let mut trace = None;
    let mut verbose = false;
    let mut auth_mode = match std::env::var("SIT_PROXY_AUTH") {
        Ok(value) => value,
        Err(std::env::VarError::NotPresent) => "none".into(),
        Err(_) => return Err("SIT_PROXY_AUTH must be valid UTF-8".into()),
    };

    let mut parser = lexopt::Parser::from_env();
    while let Some(arg) = parser.next()? {
        match arg {
            Short('v') | Long("verbose") => verbose = true,
            Long("dev") => devs.push(PathBuf::from(parser.value()?)),
            Long("socket-dir") => socket_dir = PathBuf::from(parser.value()?),
            Long("trace") => trace = Some(PathBuf::from(parser.value()?)),
            Long("auth") => auth_mode = parser.value()?.string()?,
            Short('h') | Long("help") => {
                print!("{USAGE}");
                exit(0);
            }
            _ => return Err(arg.unexpected()),
        }
    }

    if devs.is_empty() {
        devs = DEFAULT_DEVS.iter().map(PathBuf::from).collect();
    }
    Ok(Args {
        devs,
        socket_dir,
        trace,
        verbose,
        auth: auth::Mode::parse(&auth_mode).map_err(lexopt::Error::from)?,
    })
}

/// Give each port its own trace file by inserting the index before the
/// extension: `/tmp/sit-trace.jsonl` -> `/tmp/sit-trace.0.jsonl`.
fn trace_path(base: &Path, index: usize) -> PathBuf {
    let stem = base
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let name = match base.extension() {
        Some(ext) => format!("{stem}.{index}.{}", ext.to_string_lossy()),
        None => format!("{stem}.{index}"),
    };
    base.with_file_name(name)
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("sit-proxy: {e}\n\n{USAGE}");
            exit(2);
        }
    };

    let mut handles = Vec::new();
    for (index, dev) in args.devs.iter().enumerate() {
        let cfg = port::Config {
            index,
            dev: dev.clone(),
            sock: args.socket_dir.join(index.to_string()),
            trace: args.trace.as_deref().map(|b| trace_path(b, index)),
            verbose: args.verbose,
            auth: args.auth,
        };
        // One thread per port: the two streams share no state, so this is the
        // same shape exynos-modem uses for its three channels.
        handles.push(
            thread::Builder::new()
                .name(format!("sit-proxy{index}"))
                .spawn(move || port::run(cfg))
                .expect("spawn port thread"),
        );
    }

    for h in handles {
        let _ = h.join();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trace_paths_are_per_port() {
        assert_eq!(
            trace_path(Path::new("/tmp/sit-trace.jsonl"), 0),
            PathBuf::from("/tmp/sit-trace.0.jsonl")
        );
        assert_eq!(
            trace_path(Path::new("/tmp/sit-trace.jsonl"), 1),
            PathBuf::from("/tmp/sit-trace.1.jsonl")
        );
        assert_eq!(
            trace_path(Path::new("/tmp/sit-trace"), 1),
            PathBuf::from("/tmp/sit-trace.1")
        );
    }
}
