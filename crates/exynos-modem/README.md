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

- **uecap file fetch** (message_id 12) — serves the requested `*.binarypb` from
  `/vendor/firmware/uecapconfig`, chunked as the CP asked, with `last_block`
  marking EOF.
- **property** (message_id 7) — acks a property write / returns empty on read.
- **log** (message_id 8) — drains log indications (no reply).

Each message is a `ModemSvcMessage` protobuf. The types are generated at build
time by `prost`/`protox` (a pure-Rust `protoc`, so no system `protoc` is needed)
from `proto/modem_svc.proto` — a trimmed subset of the descriptor-derived
schema in `research/exynos-modem/modem_svc/`. Using the real schema means proto2
`required` fields (e.g. the file response's `last_block`) are enforced by the
type system. The tests pin the encoding byte-for-byte against frames captured
from the stock `shared_modem_platform`.

Pass `-v` for a verbose mode that logs each decoded request and reply.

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
