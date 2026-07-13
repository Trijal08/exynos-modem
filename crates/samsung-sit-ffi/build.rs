//! Generate the C header (`include/samsung_sit_ffi.h`) from the crate's
//! `#[repr(C)]` types with cbindgen, so it can never drift from the Rust ABI.
//! The generated header is committed and installed; a C consumer builds against
//! it without a Rust toolchain.

fn main() {
    let crate_dir = std::env::var("CARGO_MANIFEST_DIR").unwrap();
    let header = format!("{crate_dir}/include/samsung_sit_ffi.h");

    println!("cargo:rerun-if-changed=src");
    println!("cargo:rerun-if-changed=cbindgen.toml");
    println!("cargo:rerun-if-changed=build.rs");

    let config = cbindgen::Config::from_root_or_default(&crate_dir);
    cbindgen::Builder::new()
        .with_crate(&crate_dir)
        .with_config(config)
        .generate()
        .expect("cbindgen failed to generate the C header")
        .write_to_file(&header);
}
