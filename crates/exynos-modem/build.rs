//! Generate Rust types from the modem protobuf schemas using protox (a pure-Rust
//! protoc), so no system protoc is required.
//!
//! Every schema recovered from the stock binaries is compiled, not just the ones
//! the daemon acts on: an unhandled message is only useful in the log if its
//! fields can be named. proto/ is one directory per channel, mirroring
//! research/exynos-modem/ in the parent repo, which is where these came from.

use std::path::PathBuf;

/// One include directory per schema set; the files import each other by bare
/// name, so each set must be an include root of its own.  Order matters: a file
/// is named after the FIRST root it sits under, so the subdirectories come
/// before "proto" itself. With "proto" first, modem_svc/file_directory.proto
/// and file_directory.proto are two names for one file and protoc rejects the
/// duplicate definitions.
const SETS: &[&str] = &["proto/modem_svc", "proto/sit_ipc", "proto"];

fn main() {
    let mut protos: Vec<PathBuf> = Vec::new();
    for dir in SETS {
        let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
            .unwrap_or_else(|e| panic!("read {}: {}", dir, e))
            .filter_map(|e| {
                let p = e.ok()?.path();
                (p.extension()? == "proto").then_some(p)
            })
            .collect();
        found.sort();
        protos.extend(found);
        println!("cargo:rerun-if-changed={}", dir);
    }
    let fds = protox::compile(&protos, SETS).expect("compile the modem protos");
    prost_build::Config::new()
        .compile_fds(fds)
        .expect("generate prost types");
}
