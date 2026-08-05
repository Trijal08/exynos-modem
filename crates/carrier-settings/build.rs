//! Generate Rust types from the reconstructed CarrierSettings schema using
//! protox (a pure-Rust protoc), matching how the daemon crate builds its own.

fn main() {
    let fds = protox::compile(["proto/carrier_settings.proto"], ["proto"])
        .expect("compile proto/carrier_settings.proto");
    prost_build::Config::new()
        .compile_fds(fds)
        .expect("generate prost types");
    println!("cargo:rerun-if-changed=proto/carrier_settings.proto");
}
