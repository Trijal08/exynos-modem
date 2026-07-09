# exynos-modem

Userspace daemon for the Exynos s5300 ("Shannon") modem's vendor channels, as
used by the mainline-Linux bring-up of the Google Tensor G4 (Pixel 9a). The
kernel side is the `s5300_modem` WWAN driver, which exposes the modem's
transport channels; this daemon speaks the vendor protocols on top of them.

## What it does today

Answers the CP's **oem_ipc1** ("GEMS") channel on `/dev/umts_oem1`. Once the
modem is ONLINE it streams UE-capability-config file requests on that channel;
if nothing answers, the CP's internal LTE-RRC message queue overflows and the
modem asserts (`PAL_QUEUE_FULL`) mid-traffic. The daemon:

- **0x0c15** — serves the requested `*.binarypb` file from
  `/vendor/firmware/uecapconfig`, chunked exactly as the CP asked (EOF is the
  first short chunk).
- **0x0715** — replies OK/empty to property queries.
- **0x0815** — drains log indications (no reply).

The wire format (12-byte app header + nested protobuf) is documented inline in
`src/proto.rs` / `src/oem.rs` and pinned by the tests.

## Scope / roadmap

Boot (`cbd-lite`) and RFS still run as separate binaries. The plan is to fold
both into this daemon (single event loop over the modem's `/dev` nodes,
dynamically built handover block), so it becomes the one Exynos-modem daemon —
the analog of Qualcomm's `rmtfs`.

## Build

```sh
rustup target add aarch64-unknown-linux-musl   # once
cargo build --release                          # -> target/aarch64-unknown-linux-musl/release/exynos-modem
cargo test                                     # wire-format tests
```

The result is a static musl binary suitable for a minimal initramfs.

## Run

```sh
exynos-modem [oem-device [uecap-dir]]
# defaults: /dev/umts_oem1  /vendor/firmware/uecapconfig
```
