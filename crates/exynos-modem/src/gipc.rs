//! The oem_ipc3 channel (`/dev/umts_oem3`), the GEMS "GIPC" services.
//!
//! The same `shared_modem_platform` that owns oem_ipc1 owns this one, but the
//! envelope is different (proto/gipc.proto) and so is the traffic: the CP's own
//! temperature sensors and its modem statistics. Unlike the coex indications on
//! oem_ipc0, **these want an answer** -- downstream acks every one, and on
//! mainline the CP sent a single temperature report and then stopped, which is
//! what an unacked service looks like from the outside.
//!
//! The ack needs no knowledge of the service: it is the request's envelope with
//! the type flipped to 1 and the payload dropped. So this handler answers
//! everything and decodes only what it can usefully log.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use prost::Message;

use crate::chan::{self, Handler};
use crate::pb::gipc::{GipcMessage, ModemTemperatureSetRequest};
use crate::pb::UecapFileReadRequest;

/// `service` of gems.gtemperature, whose payload we decode for the log line.
const SVC_GTEMPERATURE: u32 = 0x4b10_e343;
/// The CP's UE-capability/carrier file fetch, moved here from the GEMS
/// `ModemSvcMessage` path (oem.rs, message_id 12): same `UecapFileReadRequest`
/// payload, wrapped in the GIPC envelope. Unanswered, the CP retries forever
/// (seq climbing) and the PDN setup is refused (cause 133/2253), so the modem
/// registers but no data call gets an address.
const SVC_UECAP_FILE: u32 = 0xe62d_33e2;
/// The CP's plain-text log stream, sent as type-2 frames: payload is
/// `{1: level, 2: string}`. Decoded 2026-08-31 -- it carries the CP's own
/// firmware log lines (the `[PowerThermal] [RFSD] ... DmMain.c` line the
/// handoff first saw on ch 0x84), which is the only live view into what the
/// CP thinks is wrong during a failed data call. Nothing to answer.
const SVC_CP_LOG: u32 = 0x4e39_c4ae;
/// Every service the stock daemon dispatches, recovered by walking its GIPC
/// tables in /vendor/bin/shared_modem_platform (see
/// docs/subsystems/modem/reference/cpif-channels.md). The names are compiled
/// away -- the tables map hash to handler function, nothing else -- so only the
/// two we identified from captured traffic can be named. The rest still earn
/// their place: a hash in this list is a service the stock daemon also knows,
/// while a hash absent from it is behaviour no stock build had.
const STOCK_SERVICES: &[(u32, u32, &str)] = &[
    (0x1d2d_a839, 2, ""),
    (0x7f07_7c92, 4, ""),
    (0x4b10_e343, 1, "gtemperature"),
    (0x51dd_d8d6, 4, "modem_stat"),
    (0x0730_0417, 2, ""),
    (0x4e39_c4ae, 5, ""),
];

/// How to describe a service hash in the log.
fn service_name(hash: u32) -> String {
    match STOCK_SERVICES.iter().find(|(h, _, _)| *h == hash) {
        Some((_, _, name)) if !name.is_empty() => (*name).to_string(),
        Some((_, n, _)) => format!("unnamed stock service ({} methods)", n),
        None => "NOT IN THE STOCK TABLE".to_string(),
    }
}

/// A CP -> AP request or indication; the AP answers with type 1.
const TYPE_REQUEST: u32 = 0;
const TYPE_RESPONSE: u32 = 1;

/// A response block that is **not** the whole response: more follows, and the
/// request stays open until a `TYPE_RESPONSE` envelope closes it.
///
/// Captured from stock: all 39 payload-carrying frames of its boot are type 7,
/// and every one of the envelopes that closes a read is type 1. Both numbers
/// are exact -- there is not one type-1 data block or one type-7 close in the
/// whole capture.
const TYPE_RESPONSE_PARTIAL: u32 = 7;

/// The payload of a uecap file-read response: the block's bytes in field 1,
/// and nothing else.
///
/// Recovered from stock on 2026-11-01, which settles a shape that had been
/// inferred. For a 4000-byte block stock's envelope field 5 is **4003** bytes
/// long and begins `0a a0 1f`, i.e. field 1, length-delimited, 4000 bytes --
/// 3 bytes of header plus the data exactly, leaving room for nothing more. The
/// small `ap_plmn_mapping.binarypb` is the same shape: field 5 is 2973 and
/// begins `0a 9a 17`, one field-1 block of 2970.
///
/// So there is no offset, no result and no last_block on the wire, and no
/// UecapFileMessage wrapper: the CP reassembles the blocks in the order they
/// arrive, which the GIPC sequence already carries. Sending the modelled
/// `UecapFileMessage{UecapFileReadResponse{offset, data, result, last_block}}`
/// instead -- which is what this did -- made the CP re-read the same files
/// without end: 78 requests for `ap_plmn_mapping.binarypb` in 81 seconds and
/// 5.7 MB on a channel stock uses 128 KB of.
fn uecap_read_payload(block: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(block.len() + 8);
    out.push(0x0a); // field 1, wire type 2
    let mut n = block.len();
    while n >= 0x80 {
        out.push((n as u8 & 0x7f) | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out.extend_from_slice(block);
    out
}

/// Serve the GIPC channel forever (see [`chan::run`]).
pub fn run(dev: &Path, uecap_dir: PathBuf, verbose: bool) {
    let g = Gipc::new(uecap_dir, verbose);
    eprintln!(
        "gipc: serving {}{}",
        dev.display(),
        if verbose { " (verbose)" } else { "" }
    );
    chan::run(dev, &g);
}

pub struct Gipc {
    uecap_dir: PathBuf,
    verbose: bool,
    /// (service, method) pairs already reported, so a service we do not decode
    /// is named once rather than every time it arrives.
    seen: Mutex<HashSet<(u32, u32)>>,
}

impl Handler for Gipc {
    fn name(&self) -> &str {
        "gipc"
    }

    fn handle(&self, frame: &[u8]) -> Vec<Vec<u8>> {
        Gipc::handle(self, frame)
    }
}

impl Gipc {
    pub fn new(uecap_dir: PathBuf, verbose: bool) -> Gipc {
        Gipc {
            uecap_dir,
            verbose,
            seen: Mutex::new(HashSet::new()),
        }
    }

    /// Map a requested filename to a path under the uecap dir. Only a bare
    /// `<name>.binarypb` is allowed -- no separators, no traversal. (Same rule
    /// as the GEMS path in oem.rs.)
    fn resolve(&self, filename: &str) -> Option<PathBuf> {
        if filename.contains('/') || filename.contains('\\') || filename.contains("..") {
            return None;
        }
        if !filename.ends_with(".binarypb") {
            return None;
        }
        Some(self.uecap_dir.join(filename))
    }

    /// Serve one `UecapFileReadRequest` as one GIPC response per block, mirroring
    /// the GEMS `handle_uecap`. The request's `file_dir` is ignored here (it
    /// arrives as 1, not UECAP_PATH=3, over this channel); the filename is
    /// whitelisted to uecap `.binarypb` regardless.
    ///
    /// Every block of one reply carries the **request's** sequence, unchanged,
    /// and is tagged `TYPE_RESPONSE_PARTIAL`; only the closing envelope is a
    /// `TYPE_RESPONSE`.
    ///
    /// The type is what ended the re-read storm. Tagging every block type 1
    /// told the CP each 4000-byte block was the complete answer to its read,
    /// so it took the block, still had the rest of the file to fetch, and
    /// issued a fresh read -- 84 reads across 5 triggers (16.8 per trigger)
    /// against stock's 4 across 3 (1.3). Stock's blocks say "more follows" and
    /// its close says "that was all": 39 type-7 data frames and 0 type-1 ones.
    ///
    /// Captured from stock answering a multi-block read: all 31 blocks of
    /// lte_2160127815.binarypb go out with sequence 6, the sequence of the
    /// request they answer. Incrementing per block -- which this did -- walks
    /// into the sequence numbers the CP's *next* requests will use, so a reply
    /// cannot be matched to the request that asked for it, and the CP asks
    /// again. That is the whole re-read storm: 68 reads of
    /// ap_plmn_mapping.binarypb in 413s against stock's one, with the frame
    /// size, the payload shape, the block size, the closing envelope and the
    /// file's own bytes all already byte-identical to stock.
    fn serve_uecap_file(&self, req: &GipcMessage) -> Vec<Vec<u8>> {
        let payload = req.payload.as_deref().unwrap_or(&[]);
        let rr = match UecapFileReadRequest::decode(payload) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("gipc: uecap request decode failed: {}", e);
                return Vec::new();
            }
        };
        let Some(path) = self.resolve(&rr.file_name) else {
            eprintln!("gipc: rejected uecap file request {:?}", rr.file_name);
            return Vec::new();
        };
        let data = match fs::read(&path) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("gipc: read {}: {}", path.display(), e);
                return Vec::new();
            }
        };
        // Serve exactly the block size the CP asked for. Capping at 2048 split
        // files the CP expected in one block, and it re-requested them in a
        // loop (219x ap_plmn_mapping in one boot) until its data plane died.
        // The 2048 cap was a workaround for the FMT-ring flood; if that
        // returns, pace the serve instead of resizing the block.
        let block = (rr.block_size as usize).max(1);
        let n = data.len();
        let mut frames = Vec::new();
        let mut offset = 0usize;
        loop {
            let remaining = n - offset;
            let len = remaining.min(block);
            let last = len == remaining;
            frames.push(
                GipcMessage {
                    r#type: Some(TYPE_RESPONSE_PARTIAL),
                    endpoint: req.endpoint,
                    service: req.service,
                    method: req.method,
                    payload: Some(uecap_read_payload(&data[offset..offset + len])),
                    sequence: req.sequence,
                }
                .encode_to_vec(),
            );
            offset += len;
            if last {
                break;
            }
        }
        /*
         * Close the read with a bare envelope -- no payload, the request's own
         * sequence -- which is the shape every other service here already
         * answers with. Stock sends one per read: four of them on this service
         * in its boot capture (sequences 6, 7, 7, 9) against three file reads,
         * and we sent none.
         *
         * Without it the CP never treats a read as finished and asks again,
         * about twice a second, for as long as it is up. Matching the frame
         * size, the payload shape, the block size and even the file's bytes to
         * stock changed nothing; this was the one thing left that stock does
         * and we did not.
         */
        frames.push(
            GipcMessage {
                r#type: Some(TYPE_RESPONSE),
                endpoint: req.endpoint,
                service: req.service,
                method: req.method,
                payload: None,
                sequence: req.sequence,
            }
            .encode_to_vec(),
        );
        eprintln!(
            "gipc: served {} ({} bytes) in {} block(s) of {}",
            rr.file_name,
            n,
            frames.len() - 1,
            block
        );
        frames
    }

    /// Decode one frame and return the encoded replies (0 or 1).
    pub fn handle(&self, frame: &[u8]) -> Vec<Vec<u8>> {
        let req = match GipcMessage::decode(frame) {
            Ok(m) => m,
            Err(e) => {
                // Undecodable frames are the detection path for a new CP
                // protocol on this channel: dump the raw bytes once so a
                // changed wire format cannot be invisible (the 2026-08-31
                // cause-133-after-reconnect case).
                eprintln!(
                    "gipc: decode failed ({} bytes): {} [{}]",
                    frame.len(),
                    e,
                    chan::hex(frame)
                );
                return Vec::new();
            }
        };

        // The uecap/carrier file fetch needs a real answer (the file bytes),
        // not the empty ack the other services get. The CP also sends these as
        // type 2 (response) frames -- seq 97/98/99 on the 2026-08-31 boot, one
        // per file, after the fetch loop -- so the type check below would
        // drop them before the handler. Match on service only: the handler
        // reads the request fields either way, and a type-2 request is
        // still a request for the file.
        if req.service == Some(SVC_UECAP_FILE) {
            self.log(&req);
            return self.serve_uecap_file(&req);
        }

        // Anything not a request is an answer to something we sent; we send
        // nothing, so it is unexpected. Never ack an ack. Dump the raw bytes
        // once: if the CP ever starts sending us requests we cannot decode,
        // the raw frame is the only way to see the new protocol.
        if req.service == Some(SVC_CP_LOG) {
            let p = req.payload.as_deref().unwrap_or(&[]);
            match cp_log_text(p) {
                Some(t) => eprintln!("cp log: {}", t.trim_end()),
                None => eprintln!("cp log: undecodable [{}]", chan::hex(p)),
            }
            return Vec::new();
        }

        if req.r#type != Some(TYPE_REQUEST) {
            eprintln!(
                "gipc: unexpected type {:?} from service {:#010x} seq {:?} [{}]",
                req.r#type,
                req.service.unwrap_or(0),
                req.sequence,
                chan::hex_all(frame)
            );
            return Vec::new();
        }

        self.log(&req);

        vec![GipcMessage {
            r#type: Some(TYPE_RESPONSE),
            endpoint: req.endpoint,
            service: req.service,
            method: req.method,
            payload: None,
            sequence: req.sequence,
        }
        .encode_to_vec()]
    }

    /// One line per request. Temperature is decoded because it is the reason
    /// this channel is interesting: it is the only path by which the CP's own
    /// sensors reach the AP.
    fn log(&self, req: &GipcMessage) {
        let svc = req.service.unwrap_or(0);
        let payload = req.payload.as_deref().unwrap_or(&[]);
        if svc == SVC_GTEMPERATURE {
            match ModemTemperatureSetRequest::decode(payload) {
                Ok(t) => {
                    let temps: Vec<String> = t
                        .sensors
                        .iter()
                        .map(|s| {
                            format!(
                                "{}:{:.1}C",
                                s.index.unwrap_or(-1),
                                s.temperature.unwrap_or(0) as f64 / 1000.0
                            )
                        })
                        .collect();
                    eprintln!("gipc: cp temperature {}", temps.join(" "));
                }
                Err(e) => eprintln!(
                    "gipc: temperature decode failed: {} [{}]",
                    e,
                    chan::hex(payload)
                ),
            }
            return;
        }
        // Everything else is acked without being understood, so say so -- once
        // per service, unconditionally. This is the detection path for the CP
        // moving a service onto GIPC (see the legacy/GIPC split in
        // docs/subsystems/modem/reference/cpif-channels.md): a new service
        // appearing here is exactly what that would look like, and it must not
        // need -v to be visible.
        let method = req.method.unwrap_or(0);
        let first = self
            .seen
            .lock()
            .map(|mut s| s.insert((svc, method)))
            .unwrap_or(true);
        if first || self.verbose {
            eprintln!(
                "gipc <= {} service {:#010x} method {:#010x} seq {:?}: {}{}",
                service_name(svc),
                svc,
                method,
                req.sequence,
                crate::detail::describe_raw(payload),
                if first && !self.verbose {
                    " (further ones need -v)"
                } else {
                    ""
                }
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A temperature report the stock daemon read on /dev/oem_ipc3, verbatim
    /// (research/re/smp_boot.strace, fd 11).  Byte-for-byte what mainline was
    /// dropping as `fmt rxq drop unhandled ch 0x84 payload 79 first 0x2a`.
    const TEMP_REPORT: &[u8] = &[
        0x2a, 0x3c, 0x0a, 0x08, 0x08, 0x00, 0x10, 0xc0, 0xb8, 0x02, 0x18, 0x01, 0x0a, 0x08, 0x08,
        0x01, 0x10, 0xa8, 0xc0, 0x02, 0x18, 0x01, 0x0a, 0x08, 0x08, 0x02, 0x10, 0xc0, 0xb8, 0x02,
        0x18, 0x01, 0x0a, 0x08, 0x08, 0x03, 0x10, 0xd8, 0xb0, 0x02, 0x18, 0x01, 0x0a, 0x08, 0x08,
        0x04, 0x10, 0xd0, 0x89, 0x02, 0x18, 0x01, 0x0a, 0x08, 0x08, 0x05, 0x10, 0xe8, 0x81, 0x02,
        0x18, 0x01, 0x08, 0x00, 0x10, 0x84, 0x01, 0x1d, 0x43, 0xe3, 0x10, 0x4b, 0x25, 0x57, 0x02,
        0x4d, 0x59, 0x38, 0x02,
    ];

    /// The ack the stock daemon wrote back to it, verbatim (same capture).
    const TEMP_ACK: &[u8] = &[
        0x08, 0x01, 0x10, 0x84, 0x01, 0x1d, 0x43, 0xe3, 0x10, 0x4b, 0x25, 0x57, 0x02, 0x4d, 0x59,
        0x38, 0x02,
    ];

    #[test]
    fn decodes_the_stock_temperature_report() {
        let m = GipcMessage::decode(TEMP_REPORT).expect("decode");
        assert_eq!(m.r#type, Some(TYPE_REQUEST));
        assert_eq!(m.endpoint, Some(132)); // == channel 0x84
        assert_eq!(m.service, Some(SVC_GTEMPERATURE));
        assert_eq!(m.sequence, Some(2));

        let t = ModemTemperatureSetRequest::decode(m.payload.expect("payload").as_slice())
            .expect("decode sensors");
        let temps: Vec<i64> = t.sensors.iter().map(|s| s.temperature.unwrap()).collect();
        assert_eq!(temps, vec![40000, 41000, 40000, 39000, 34000, 33000]);
        assert!(t.sensors.iter().all(|s| s.window_changed == Some(true)));
    }

    /// The point of the handler: our ack must be the stock daemon's ack.
    #[test]
    fn acks_byte_for_byte_like_stock() {
        let replies = Gipc::new(PathBuf::from("/nonexistent"), false).handle(TEMP_REPORT);
        assert_eq!(replies.len(), 1);
        assert_eq!(replies[0], TEMP_ACK);
    }

    #[test]
    fn responses_are_not_acked() {
        assert!(Gipc::new(PathBuf::from("/nonexistent"), false)
            .handle(TEMP_ACK)
            .is_empty());
    }

    /// The two block sizes stock was captured serving, byte for byte: a
    /// 4000-byte block's payload is 4003 bytes beginning `0a a0 1f`, and
    /// ap_plmn_mapping's 2970-byte one is 2973 beginning `0a 9a 17`. Nothing
    /// follows the data -- no offset, no result, no last_block -- which is the
    /// whole point: the modelled wrapper made the CP re-read for ever.
    #[test]
    fn uecap_payload_is_one_field_of_bytes_like_stock() {
        let p = uecap_read_payload(&[0u8; 4000]);
        assert_eq!(p.len(), 4003);
        assert_eq!(&p[..3], &[0x0a, 0xa0, 0x1f]);

        let p = uecap_read_payload(&[0u8; 2970]);
        assert_eq!(p.len(), 2973);
        assert_eq!(&p[..3], &[0x0a, 0x9a, 0x17]);

        /* A short block still has a single-byte length. */
        let p = uecap_read_payload(&[1, 2, 3]);
        assert_eq!(p, vec![0x0a, 0x03, 1, 2, 3]);
    }

    /// Every block of one reply carries the request's sequence, and the reply
    /// ends with a bare envelope on the same sequence. Stock sends all 31
    /// blocks of its multi-block read with sequence 6; incrementing per block
    /// walks into the sequences the CP's next requests use, and the CP then
    /// re-asks for ever.
    #[test]
    fn every_block_carries_the_requests_sequence() {
        let dir = std::env::temp_dir().join(format!("gipc-seq-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let name = "seqtest.binarypb";
        std::fs::write(dir.join(name), vec![7u8; 9000]).unwrap();

        let req = GipcMessage {
            r#type: Some(TYPE_REQUEST),
            endpoint: Some(132),
            service: Some(SVC_UECAP_FILE),
            method: Some(0x5b78_66da),
            payload: Some(
                UecapFileReadRequest {
                    size: 20000,
                    block_size: 4000,
                    file_dir: 1,
                    file_name: name.to_string(),
                }
                .encode_to_vec(),
            ),
            sequence: Some(6),
        };
        let out = Gipc::new(dir.clone(), false).serve_uecap_file(&req);
        std::fs::remove_dir_all(&dir).ok();

        /* 9000 bytes at 4000 per block is 3 blocks, plus the closing envelope. */
        assert_eq!(out.len(), 4);
        for (n, frame) in out.iter().enumerate() {
            let m = GipcMessage::decode(frame.as_slice()).unwrap();
            assert_eq!(m.sequence, Some(6), "frame {} changed the sequence", n);
            assert_eq!(m.service, Some(SVC_UECAP_FILE));
        }
        /* The first three carry data; the last closes with no payload. */
        for frame in &out[..3] {
            assert!(GipcMessage::decode(frame.as_slice()).unwrap().payload.is_some());
        }
        assert!(GipcMessage::decode(out[3].as_slice()).unwrap().payload.is_none());
    }

    /// Data blocks say "more follows"; only the close says "that was all".
    ///
    /// Stock's boot capture has 39 payload-carrying frames, every one type 7,
    /// and every read-closing envelope type 1. Tagging the blocks type 1 makes
    /// the CP read block one as the whole answer and re-issue the read, which
    /// is the entire boot-time re-read storm.
    #[test]
    fn data_blocks_are_partial_and_only_the_close_is_the_response() {
        let dir = std::env::temp_dir().join(format!("gipc-type-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let name = "typetest.binarypb";
        std::fs::write(dir.join(name), vec![3u8; 9000]).unwrap();

        let req = GipcMessage {
            r#type: Some(TYPE_REQUEST),
            endpoint: Some(132),
            service: Some(SVC_UECAP_FILE),
            method: Some(0x5b78_66da),
            payload: Some(
                UecapFileReadRequest {
                    size: 20000,
                    block_size: 4000,
                    file_dir: 1,
                    file_name: name.to_string(),
                }
                .encode_to_vec(),
            ),
            sequence: Some(6),
        };
        let out = Gipc::new(dir.clone(), false).serve_uecap_file(&req);
        std::fs::remove_dir_all(&dir).ok();

        /* 9000 bytes at 4000 per block is 3 blocks, plus the closing envelope. */
        assert_eq!(out.len(), 4);
        for (n, frame) in out[..3].iter().enumerate() {
            let m = GipcMessage::decode(frame.as_slice()).unwrap();
            assert_eq!(
                m.r#type,
                Some(TYPE_RESPONSE_PARTIAL),
                "data block {} is not marked partial",
                n
            );
            assert!(m.payload.is_some(), "data block {} lost its payload", n);
        }
        let close = GipcMessage::decode(out[3].as_slice()).unwrap();
        assert_eq!(close.r#type, Some(TYPE_RESPONSE));
        assert!(close.payload.is_none());
    }

    #[test]
    fn garbage_is_dropped_not_answered() {
        assert!(Gipc::new(PathBuf::from("/nonexistent"), false)
            .handle(&[0xff, 0xff, 0xff])
            .is_empty());
    }
}

/// Field 2 of the CP log payload, a bare protobuf string. Hand-decoded rather
/// than given a schema: the message has no other field we use, and an
/// unparseable frame must still be dumpable as hex.
fn cp_log_text(payload: &[u8]) -> Option<String> {
    let mut i = 0;
    while i < payload.len() {
        let (key, n) = varint(payload, i)?;
        i = n;
        match (key >> 3, key & 7) {
            (2, 2) => {
                let (len, n) = varint(payload, i)?;
                let end = n.checked_add(len as usize)?;
                return String::from_utf8(payload.get(n..end)?.to_vec()).ok();
            }
            (_, 0) => i = varint(payload, i)?.1,
            (_, 2) => {
                let (len, n) = varint(payload, i)?;
                i = n.checked_add(len as usize)?;
            }
            (_, 5) => i += 4,
            (_, 1) => i += 8,
            _ => return None,
        }
    }
    None
}

fn varint(b: &[u8], mut i: usize) -> Option<(u64, usize)> {
    let (mut v, mut shift) = (0u64, 0);
    loop {
        let c = *b.get(i)?;
        i += 1;
        v |= ((c & 0x7f) as u64) << shift;
        if c & 0x80 == 0 {
            return Some((v, i));
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}
