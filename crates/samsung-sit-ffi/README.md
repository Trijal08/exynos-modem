# samsung-sit-ffi

A plain-C ABI over [`samsung-sit`](../samsung-sit). It compiles to
`libsamsung_sit_ffi.a`; the C header is
[`include/samsung_sit_ffi.h`](include/samsung_sit_ffi.h).

## Why a shim and not GLib-in-Rust

A GLib-based C consumer would want `GByteArray *` / `GError **` signatures, but
this crate deliberately does **not** link GLib, so it stays dependency-free and
cross-compiles cleanly with the rest of the static-musl workspace. Instead the
ABI is plain C:

- **builders** (`samsung_sit_build_*`) write a heap byte buffer to `out`/`out_len`
  (freed with `samsung_sit_buf_free`) and return a `SamsungSitStatus`;
- **parsers** (`samsung_sit_parse_*`) take the raw frame bytes and fill a
  caller-provided `#[repr(C)]` struct, one per parsed message;
- **errors** are the status code plus a thread-local
  `samsung_sit_last_error_message()`.

Any GLib coupling lives in the caller's own thin C adapter, which re-wraps these
into `GByteArray`/`GError`. The crate itself never sees the host runtime.

`SamsungSitDataCall` carries both IPv4 **and** IPv6 (address, DNS, gateway) as
binary octets — the full reverse-engineered layout — so a caller can surface
whichever family it needs.

## Header maintenance

`include/samsung_sit_ffi.h` is generated from the `#[repr(C)]` types by `build.rs`
(cbindgen, a build-dependency), so it cannot drift from the Rust ABI. The
committed copy is what a C consumer installs and includes; editing it by hand is
pointless — the next build overwrites it. cbindgen is build-time only: nothing in
the shipped library links it, and a consumer building against the installed
header + pkg-config file never pulls it in. The crate's tests additionally
exercise the ABI (build → free, parse → struct, null/error paths).
