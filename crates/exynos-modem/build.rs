//! Generate Rust types from the modem-service protobuf schema using protox (a
//! pure-Rust protoc), so no system protoc is required.

fn main() {
    let fds = protox::compile(
        [
            "proto/modem_svc.proto",
            "proto/gipc.proto",
            "proto/sit_ipc.proto",
        ],
        ["proto"],
    )
    .expect("compile the modem protos");
    prost_build::Config::new()
        .compile_fds(fds)
        .expect("generate prost types");
    println!("cargo:rerun-if-changed=proto/modem_svc.proto");
    println!("cargo:rerun-if-changed=proto/gipc.proto");
    println!("cargo:rerun-if-changed=proto/sit_ipc.proto");
}
