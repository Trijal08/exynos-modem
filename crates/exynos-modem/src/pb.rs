//! Types generated from proto/*.proto (see build.rs).
#![allow(clippy::all)]
#![allow(dead_code)]

include!(concat!(env!("OUT_DIR"), "/modem_svc_message.rs"));

/// The oem_ipc3 envelope and its service payloads (proto/gipc.proto).
pub mod gipc {
    #![allow(clippy::all)]
    #![allow(dead_code)]

    include!(concat!(env!("OUT_DIR"), "/gipc.rs"));
}

/// The oem_ipc0 (RadioExt) envelope and its payloads (proto/sit_ipc.proto).
pub mod sit_ipc {
    #![allow(clippy::all)]
    #![allow(dead_code)]

    include!(concat!(env!("OUT_DIR"), "/sit_ipc_message.rs"));
}
