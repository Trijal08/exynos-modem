# exynos-modem workspace

Userspace pieces for the Exynos s5300 ("Shannon") modem on the mainline-Linux
bring-up of the Google Tensor G4 (Pixel 9a). A Cargo workspace of peer crates:

- **`crates/exynos-modem`** — the daemon that answers the CP's vendor channels
  (GEMS/OEM on `oem_ipc1`, RFS, boot supervision + crash recovery). The analog
  of Qualcomm's `rmtfs`. See its own README for details.
- **`crates/samsung-sit`** — a pure, I/O-free codec for the SIT (Exynos RIL)
  wire protocol: bytes ⟷ typed structs, no transport, no GLib. Consumed today
  via a C FFI shim from ModemManager's `samsung-sit` plugin (so the plugin keeps
  owning the `wwan0sit*` ports and the async/mainloop) and natively by any
  future Rust modem daemon. Written with [`binrw`] for declarative binary
  layouts.
- **`crates/samsung-sit-ffi`** — a `#[repr(C)]` static library
  (`libsamsung_sit_ffi.a`) exposing `samsung-sit` to the ModemManager C plugin.
  The ABI is GLib-free (byte-buffer out-params, status codes); a thin C adapter
  re-wraps it into the `GByteArray`/`GError` shapes of the plugin's existing
  `mm-sit-protocol.h`, so the transport/orchestration C is left untouched.
- **[`crates/sit-lpa`](crates/sit-lpa/README.md)** — lpac's stdio APDU backend
  connected to `sit-proxy`, for eUICC chip information and profile management.
  Exposes lpac's JSON CLI and a persistent session for patched lpa-gtk,
  sharing one polkit approval across operations without a shared-library ABI.
- **[`crates/sit-proxy`](crates/sit-proxy/README.md)** — modem-port multiplexer
  with optional polkit authorization (`--features polkit`, `--auth polkit`).

## Build

```sh
rustup target add aarch64-unknown-linux-musl   # once
cargo build --release                          # all crates -> static musl
cargo test                                     # wire-format tests
```

[`binrw`]: https://crates.io/crates/binrw
