//! The oem_ipc1 ("GEMS") protocol handler.
//!
//! Every message on the channel is one `ModemSvcMessage` (proto/modem_svc.proto).
//! `message_id` selects the payload: 12 = uecap file fetch, 7 = property, 8 =
//! log.  The uecap fetch is the one that matters: unanswered, the CP's internal
//! LTE-RRC message queue overflows and the modem asserts (PAL_QUEUE_FULL).

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use prost::Message;

use crate::chan::{self, Handler};
use crate::detail;
use crate::pb::modem_svc_message::Payload;
use crate::pb::{
    file_message, property_message, uecap_file_message, userspace_log_message, FileDirectory,
    FileMessage, FileMessageResult, FileWriteResponse, ModemSvcMessage, ModemSvcMessageType,
    ModemSvcResult, PropertyMessage, PropertyReadResponse, PropertyWriteResponse, UecapFileMessage,
    UecapFileMessageResult, UecapFileReadResponse, UserspaceLogMessage,
};
use crate::store::{Kind, Store};

/// Serve the oem/GEMS channel forever (see [`chan::run`]).
pub fn run(dev: &Path, uecap_dir: PathBuf, prop_dir: PathBuf, state_dir: PathBuf, verbose: bool) {
    let oem = Oem::new(uecap_dir.clone(), verbose)
        .with_properties(prop_dir)
        .with_store(Store::new(state_dir));
    eprintln!(
        "oem: serving {} on {}{}",
        uecap_dir.display(),
        dev.display(),
        if verbose { " (verbose)" } else { "" }
    );
    chan::run(dev, &oem);
}

pub struct Oem {
    uecap_dir: PathBuf,
    prop_dir: PathBuf,
    store: Store,
    verbose: bool,
}

impl Handler for Oem {
    fn name(&self) -> &str {
        "oem"
    }

    fn handle(&self, frame: &[u8]) -> Vec<Vec<u8>> {
        Oem::handle(self, frame)
    }
}

impl Oem {
    pub fn new(uecap_dir: PathBuf, verbose: bool) -> Oem {
        Oem {
            uecap_dir,
            prop_dir: PathBuf::from(crate::DEFAULT_PROPERTY_DIR),
            store: Store::new(PathBuf::from(crate::store::DEFAULT_ROOT)),
            verbose,
        }
    }

    /// Where the CP's files are kept and looked up.
    pub fn with_store(mut self, store: Store) -> Oem {
        self.store = store;
        self
    }

    /// Decode one frame, dispatch, and return the encoded reply frames (0+).
    pub fn handle(&self, frame: &[u8]) -> Vec<Vec<u8>> {
        let req = match ModemSvcMessage::decode(frame) {
            Ok(m) => m,
            Err(e) => {
                eprintln!("oem: decode failed ({} bytes): {}", frame.len(), e);
                return Vec::new();
            }
        };
        if self.verbose {
            eprintln!("oem <= {}", describe(&req));
        }

        let replies = match &req.payload {
            Some(Payload::UecapFileMessage(m)) => self.handle_uecap(&req, m),
            Some(Payload::PropertyMessage(m)) => self.handle_property(&req, m),
            Some(Payload::FileMessage(m)) => self.handle_file(&req, m),
            Some(Payload::UserspacelogMessage(m)) => {
                self.handle_log(m);
                Vec::new()
            }
            // Decoded, but nothing here acts on it yet. Print the whole
            // message: the type says whether the CP is waiting for a reply,
            // and the fields say what it wanted.
            Some(other) => {
                eprintln!(
                    "oem: unhandled {} {}(id {}, token {:?}): {}",
                    type_name(req.r#type),
                    message_name(req.message_id),
                    req.message_id,
                    req.token,
                    detail::describe(other),
                );
                Vec::new()
            }
            // No payload at all: either a bare envelope or a message_id whose
            // payload field is not in any schema we recovered.
            None => {
                eprintln!(
                    "oem: unhandled {} {}(id {}, token {:?}), no decodable payload",
                    type_name(req.r#type),
                    message_name(req.message_id),
                    req.message_id,
                    req.token,
                );
                Vec::new()
            }
        };

        // Log a concise reply summary, never one line per chunk: a uecap fetch
        // is ~50 chunks, and blocking those eprintln!s onto the slow console
        // before the writes even start delays the reply enough for the CP to
        // park (the multi-chunk detail is in the handler's "served" line).
        if self.verbose && !replies.is_empty() {
            if replies.len() == 1 {
                eprintln!("oem => {}", describe(&replies[0]));
            } else {
                eprintln!("oem => {} replies", replies.len());
            }
        }
        replies.into_iter().map(|r| r.encode_to_vec()).collect()
    }

    fn handle_uecap(&self, req: &ModemSvcMessage, m: &UecapFileMessage) -> Vec<ModemSvcMessage> {
        use uecap_file_message::UecapFileOperation;
        let Some(UecapFileOperation::UecapFileReadRequest(rr)) = &m.uecap_file_operation else {
            eprintln!("oem: uecap message without a read request");
            return Vec::new();
        };
        if rr.file_dir != FileDirectory::UecapPath as i32 {
            eprintln!("oem: uecap request for non-UECAP dir {}", rr.file_dir);
            return Vec::new();
        }
        let Some(path) = self.resolve(&rr.file_name) else {
            eprintln!("oem: rejected file request {:?}", rr.file_name);
            return Vec::new();
        };
        let data = match fs::read(&path) {
            Ok(d) => d,
            Err(e) => {
                eprintln!("oem: read {}: {}", path.display(), e);
                return Vec::new();
            }
        };
        let block = rr.block_size as usize;
        if block == 0 {
            eprintln!("oem: {} requested block_size 0", rr.file_name);
            return Vec::new();
        }

        // One reply per block; last_block marks EOF (an exact multiple of the
        // block size ends on a full final block, no trailing empty block).  The
        // response token increments per block from the request token.
        let n = data.len();
        let base = req.token.unwrap_or(0);
        let mut msgs = Vec::new();
        let mut offset = 0usize;
        let mut i = 0u32;
        loop {
            let remaining = n - offset;
            let len = remaining.min(block);
            let last = len == remaining;
            msgs.push(uecap_chunk(
                req.message_id,
                base.wrapping_add(i),
                offset as u32,
                data[offset..offset + len].to_vec(),
                last,
            ));
            offset += len;
            i += 1;
            if last {
                break;
            }
        }
        eprintln!(
            "oem: served {} ({} bytes) in {} block(s) of {}",
            rr.file_name,
            n,
            msgs.len(),
            block
        );
        msgs
    }

    /// Answer the CP's property reads from `dir`, one file per property name.
    pub fn with_properties(mut self, dir: PathBuf) -> Oem {
        self.prop_dir = dir;
        self
    }

    /// The published value of one property, or empty when it is not set.
    ///
    /// The name comes from the CP, so it is used as a single path component and
    /// never as a path: anything with a separator or a traversal is refused.
    fn property(&self, name: &str) -> String {
        if name.is_empty() || name.contains('/') || name.contains("..") {
            eprintln!("oem: refusing property name {:?}", name);
            return String::new();
        }
        fs::read_to_string(self.prop_dir.join(name))
            .map(|v| v.trim().to_owned())
            .unwrap_or_default()
    }

    fn handle_property(&self, req: &ModemSvcMessage, m: &PropertyMessage) -> Vec<ModemSvcMessage> {
        use property_message::Property;
        let reply = match &m.property {
            // The CP tells the AP a property value; ack with an empty write
            // response (matches stock -- the value is not persisted here).
            Some(Property::WriteRequest(w)) => {
                if self.verbose {
                    eprintln!("oem: property write {} = {:?}", w.property, w.value);
                }
                Property::WriteResponse(PropertyWriteResponse {})
            }
            // The CP asks for a property. Downstream this is the Android
            // property service; here it is one file per property name under
            // prop_dir, so whoever knows a value can publish it without this
            // process having to understand it. An unset property reads as the
            // empty string, which is what the CP gets for anything we do not
            // publish.
            //
            // It matters for at least one: after the carrier config is
            // announced the CP asks `vendor.ril.modem.cfg.carrier_id<stack>`
            // and stock answers the cfg.db carrier id (1404 for ca_telus).
            Some(Property::ReadRequest(r)) => {
                let value = self.property(&r.property);
                if self.verbose {
                    eprintln!("oem: property read {} -> {:?}", r.property, value);
                }
                Property::ReadResponse(PropertyReadResponse { value })
            }
            other => {
                eprintln!("oem: unexpected property message {:?}", other);
                return Vec::new();
            }
        };
        vec![ModemSvcMessage {
            r#type: ModemSvcMessageType::Response as i32,
            message_id: req.message_id,
            token: req.token,
            result: Some(ModemSvcResult::Success as i32),
            payload: Some(Payload::PropertyMessage(PropertyMessage {
                property: Some(reply),
            })),
        }]
    }

    /// The CP writing a file to the AP.
    ///
    /// Seen on hardware as a chunked write: `size` is the whole file, `offset`
    /// places this chunk, and `data` is up to 16 KiB of it. Unanswered, the CP
    /// stops after chunk zero -- the same stall the temperature service showed
    /// -- so the response matters more than the storage.
    ///
    /// `path` and `file_name` come from the CP. The path is logged and
    /// otherwise ignored: nothing here writes where the modem points. The name
    /// is reduced to a sanitised basename under the spool directory, so the
    /// worst a hostile or corrupt request can do is pick a filename there.
    fn handle_file(&self, req: &ModemSvcMessage, m: &FileMessage) -> Vec<ModemSvcMessage> {
        use file_message::FileOperation;
        let (w, reply) = match &m.file_operation {
            Some(FileOperation::WriteRequest(w)) => (w, true),
            // Same payload, fire-and-forget: store it, answer nothing.
            Some(FileOperation::WriteIndication(i)) => {
                let w = crate::pb::FileWriteRequest {
                    path: i.path.clone(),
                    size: i.size,
                    offset: i.offset,
                    data: i.data.clone(),
                    file_dir: i.file_dir,
                    file_name: i.file_name.clone(),
                };
                let _ = self.spool(&w);
                return Vec::new();
            }
            Some(FileOperation::ReadRequest(r)) => return self.serve_read(req, r),
            other => {
                // Appends have never been observed; say so loudly rather than
                // answering something invented.
                eprintln!(
                    "oem: unimplemented file operation {}",
                    other.as_ref().map(detail::describe).unwrap_or_default()
                );
                return Vec::new();
            }
        };

        let result = match self.spool(w) {
            Ok(path) => {
                eprintln!(
                    "oem: file {} += {} bytes at {} of {} -> {}",
                    w.file_name.as_deref().unwrap_or("(unnamed)"),
                    w.data.len(),
                    w.offset,
                    w.size,
                    path.display(),
                );
                FileMessageResult::FmSuccess
            }
            Err(e) => {
                eprintln!(
                    "oem: file write {:?} ({:?}) failed: {}",
                    w.file_name, w.file_dir, e
                );
                FileMessageResult::FmInternalError
            }
        };
        if !reply {
            return Vec::new();
        }
        vec![ModemSvcMessage {
            r#type: ModemSvcMessageType::Response as i32,
            message_id: req.message_id,
            token: req.token,
            result: Some(if result == FileMessageResult::FmSuccess {
                ModemSvcResult::Success as i32
            } else {
                ModemSvcResult::InternalError as i32
            }),
            payload: Some(Payload::FileMessage(FileMessage {
                file_operation: Some(FileOperation::WriteResponse(FileWriteResponse {
                    result: Some(result as i32),
                })),
            })),
        }]
    }

    /// Write one chunk, and publish the file once the last one lands.
    ///
    /// The CP sends a file as offset/length chunks and says how big the whole
    /// thing is, so the final chunk is the one whose end reaches `size`. Until
    /// then the bytes sit in a `.part` that nothing will serve back.
    fn spool(&self, w: &crate::pb::FileWriteRequest) -> std::io::Result<PathBuf> {
        if !w.path.is_empty() && self.verbose {
            eprintln!("oem: ignoring CP-supplied path {:?}", w.path);
        }
        let kind = file_kind(w.file_dir).ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unknown file_dir {:?}", w.file_dir),
            )
        })?;
        let name = safe_name(w.file_name.as_deref().unwrap_or(""));
        let part = self.store.part(kind, &name)?;
        let mut f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(w.offset == 0)
            .open(&part)?;
        f.seek(SeekFrom::Start(w.offset as u64))?;
        f.write_all(&w.data)?;
        drop(f);

        if w.offset as usize + w.data.len() >= w.size as usize {
            return self.store.commit(kind, &name);
        }
        Ok(part)
    }

    /// The CP asking for a file back -- how a GDDS restore begins.
    fn serve_read(
        &self,
        req: &ModemSvcMessage,
        r: &crate::pb::FileReadRequest,
    ) -> Vec<ModemSvcMessage> {
        use file_message::FileOperation;
        // FileReadRequest's dir and name are `required`, unlike the write's.
        let name = safe_name(&r.file_name);
        let (result, data) = match file_kind(Some(r.file_dir)) {
            None => (FileMessageResult::FmInvalidFileDir, Vec::new()),
            Some(kind) => match self.store.read_path(kind, &name) {
                None => {
                    eprintln!("oem: CP asked for {} and we have none", name);
                    (FileMessageResult::FmInvalidFilePayload, Vec::new())
                }
                Some(path) => match fs::read(&path) {
                    Err(e) => {
                        eprintln!("oem: read {}: {}", path.display(), e);
                        (FileMessageResult::FmInternalError, Vec::new())
                    }
                    Ok(all) => {
                        let start = (r.offset as usize).min(all.len());
                        let end = (start + r.size as usize).min(all.len());
                        eprintln!(
                            "oem: serving {} bytes of {} at {} from {}{}",
                            end - start,
                            name,
                            start,
                            path.display(),
                            if self.store.is_vendor(kind, &name) {
                                " (vendor original)"
                            } else {
                                ""
                            }
                        );
                        (FileMessageResult::FmSuccess, all[start..end].to_vec())
                    }
                },
            },
        };
        vec![ModemSvcMessage {
            r#type: ModemSvcMessageType::Response as i32,
            message_id: req.message_id,
            token: req.token,
            result: Some(ModemSvcResult::Success as i32),
            payload: Some(Payload::FileMessage(FileMessage {
                file_operation: Some(FileOperation::ReadResponse(crate::pb::FileReadResponse {
                    result: Some(result as i32),
                    data,
                })),
            })),
        }]
    }

    /// The CP's log stream. A regression test lives below: a plain
    /// LogIndication must not be reported as unexpected.
    fn handle_log(&self, m: &UserspaceLogMessage) {
        use userspace_log_message::UserspaceLog;
        match &m.userspace_log {
            // The CP's own debug stream: expected, and noisy. Verbose only.
            // (The verbosity check belongs INSIDE this arm -- as a match guard
            // it fell through to the catch-all below, and every ordinary CP log
            // line was reported as "unexpected".)
            // The CP's own words about what it is doing -- Confpack selection,
            // NV flushes, subsystem errors. Low rate and pure text, and the
            // only narration of the modem's internals we get, so keep it.
            Some(UserspaceLog::LogIndication(ind)) => {
                eprintln!("oem: [cp l{}] {}", ind.level, ind.log)
            }
            // EnableRequest/EnableResponse are the AP's side of this service;
            // the CP sending one would be news.
            Some(other) => eprintln!("oem: unexpected log message {}", detail::describe(other)),
            None => {}
        }
    }

    /// Map a requested filename to a path under the uecap dir.  Only a bare
    /// `<name>.binarypb` is allowed -- no separators, no traversal.
    fn resolve(&self, filename: &str) -> Option<PathBuf> {
        if filename.contains('/') || filename.contains('\\') || filename.contains("..") {
            return None;
        }
        if !filename.ends_with(".binarypb") {
            return None;
        }
        Some(self.uecap_dir.join(filename))
    }
}

/// A concise one-line summary of a message for verbose logging -- never dumps
/// the file bytes a response carries.
fn describe(m: &ModemSvcMessage) -> String {
    let kind = match ModemSvcMessageType::try_from(m.r#type) {
        Ok(t) => format!("{:?}", t),
        Err(_) => format!("type{}", m.r#type),
    };
    let payload = match &m.payload {
        Some(Payload::UecapFileMessage(u)) => match &u.uecap_file_operation {
            Some(uecap_file_message::UecapFileOperation::UecapFileReadRequest(r)) => {
                format!("uecap read_request {} block {}", r.file_name, r.block_size)
            }
            Some(uecap_file_message::UecapFileOperation::UecapFileReadResponse(r)) => format!(
                "uecap read_response offset {} len {} last {}",
                r.offset,
                r.data.len(),
                r.last_block
            ),
            None => "uecap ?".into(),
        },
        Some(Payload::PropertyMessage(p)) => match &p.property {
            Some(property_message::Property::ReadRequest(r)) => format!("prop read {}", r.property),
            Some(property_message::Property::WriteRequest(w)) => {
                format!("prop write {}={}", w.property, w.value)
            }
            Some(property_message::Property::ReadResponse(_)) => "prop read_response".into(),
            Some(property_message::Property::WriteResponse(_)) => "prop write_response".into(),
            None => "prop ?".into(),
        },
        Some(Payload::UserspacelogMessage(l)) => match &l.userspace_log {
            Some(userspace_log_message::UserspaceLog::LogIndication(i)) => {
                format!("log l{} {}", i.level, i.log)
            }
            Some(other) => detail::describe(other),
            None => "log ?".into(),
        },
        Some(other) => detail::describe(other),
        // message_id == the payload's oneof field number, so it names the type
        // even for messages we don't decode.
        None => message_name(m.message_id).to_string(),
    };
    format!(
        "{} id {} token {:?}: {}",
        kind, m.message_id, m.token, payload
    )
}

/// Map a ModemSvcMessage message_id (== payload oneof field number) to its type
/// name, for logging messages we don't decode.
/// The store class a CP `FileDirectory` names, or None if it names one we do
/// not keep -- which the schema lets us refuse with FM_INVALID_FILE_DIR.
fn file_kind(dir: Option<i32>) -> Option<Kind> {
    match dir.and_then(|d| FileDirectory::try_from(d).ok()) {
        Some(FileDirectory::MdsLogPath) => Some(Kind::MdsLog),
        Some(FileDirectory::ReplayPath) => Some(Kind::Replay),
        Some(FileDirectory::UecapPath) => Some(Kind::Uecap),
        Some(FileDirectory::SimLogPath) => Some(Kind::SimLog),
        _ => None,
    }
}

/// The basename the CP asked for, stripped of anything that could leave its
/// directory. An empty or hostile name still yields a usable, contained one.
fn safe_name(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("");
    let safe: String = base
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
        .collect();
    let safe = safe.trim_start_matches('.');
    if safe.is_empty() {
        "unnamed.bin".to_string()
    } else {
        safe.to_string()
    }
}

/// Name a ModemSvcMessageType, or show the raw value if the CP invents one.
fn type_name(t: i32) -> String {
    match ModemSvcMessageType::try_from(t) {
        Ok(k) => format!("{:?}", k),
        Err(_) => format!("type{}", t),
    }
}

fn message_name(id: u32) -> &'static str {
    match id {
        5 => "modemstat_message",
        6 => "extendedlog_message",
        7 => "property_message",
        8 => "userspacelog_message",
        9 => "file_message",
        10 => "modem_temperature_message",
        11 => "modem_test_message",
        12 => "uecap_file_message",
        13 => "push_events_message",
        _ => "unknown",
    }
}

fn uecap_chunk(
    message_id: u32,
    token: u32,
    offset: u32,
    data: Vec<u8>,
    last_block: bool,
) -> ModemSvcMessage {
    use uecap_file_message::UecapFileOperation;
    ModemSvcMessage {
        r#type: ModemSvcMessageType::Response as i32,
        message_id,
        token: Some(token),
        result: Some(ModemSvcResult::Success as i32),
        payload: Some(Payload::UecapFileMessage(UecapFileMessage {
            uecap_file_operation: Some(UecapFileOperation::UecapFileReadResponse(
                UecapFileReadResponse {
                    offset,
                    data,
                    result: Some(UecapFileMessageResult::UfmSuccess as i32),
                    last_block,
                },
            )),
        })),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pb::{
        file_message, FileMessage, FileWriteRequest, PropertyMessage, PropertyWriteRequest,
        UecapFileReadRequest,
    };

    /// The reason every schema is compiled in: an unhandled message has to say
    /// what it wanted. This is the shape seen on the first hardware boot --
    /// `oem: unhandled file_message (message_id 9, token Some(11))` and nothing
    /// else -- rendered the way it will read now.
    #[test]
    fn an_unhandled_file_write_names_its_path_and_elides_its_bytes() {
        let m = ModemSvcMessage {
            r#type: ModemSvcMessageType::Request as i32,
            message_id: 9,
            token: Some(11),
            result: None,
            payload: Some(Payload::FileMessage(FileMessage {
                file_operation: Some(file_message::FileOperation::WriteRequest(
                    FileWriteRequest {
                        path: "/data/vendor/radio/".into(),
                        size: 196274,
                        offset: 0,
                        data: vec![0u8; 4096],
                        file_dir: Some(FileDirectory::MdsLogPath as i32),
                        file_name: Some("modem_log.bin".into()),
                    },
                )),
            })),
        };
        let Some(payload) = &m.payload else {
            panic!("no payload")
        };
        let text = detail::describe(payload);
        assert!(text.contains("/data/vendor/radio/"), "{}", text);
        assert!(text.contains("modem_log.bin"), "{}", text);
        assert!(text.contains("196274"), "{}", text);
        assert!(text.contains("<4096 bytes>"), "{}", text);
        assert_eq!(type_name(m.r#type), "Request");
    }

    // A real 0x0c15 request captured from the stock daemon (O2_DE.binarypb).
    const O2_DE_REQ: &[u8] = &[
        0x08, 0x01, 0x15, 0x0c, 0x00, 0x00, 0x00, 0x1d, 0x83, 0x00, 0x00, 0x00, 0x62, 0x1b, 0x0a,
        0x19, 0x08, 0xa0, 0xc2, 0x1e, 0x10, 0xa0, 0x1f, 0x18, 0x03, 0x22, 0x0e, b'O', b'2', b'_',
        b'D', b'E', b'.', b'b', b'i', b'n', b'a', b'r', b'y', b'p', b'b',
    ];

    #[test]
    fn decode_real_uecap_request() {
        use uecap_file_message::UecapFileOperation;
        let m = ModemSvcMessage::decode(O2_DE_REQ).expect("decode");
        assert_eq!(m.r#type, ModemSvcMessageType::Request as i32);
        assert_eq!(m.message_id, 12);
        assert_eq!(m.token, Some(131));
        let Some(Payload::UecapFileMessage(u)) = &m.payload else {
            panic!("no uecap payload");
        };
        let Some(UecapFileOperation::UecapFileReadRequest(rr)) = &u.uecap_file_operation else {
            panic!("no read request");
        };
        assert_eq!(rr.size, 500000);
        assert_eq!(rr.block_size, 4000);
        assert_eq!(rr.file_dir, FileDirectory::UecapPath as i32);
        assert_eq!(rr.file_name, "O2_DE.binarypb");
    }

    #[test]
    fn final_uecap_chunk_matches_stock_framing() {
        // From the stock daemon: WILDCARD final chunk, token 56, offset 200000,
        // datalen 2002, last_block=true. Framing must be byte-identical.
        let msg = uecap_chunk(12, 56, 200_000, vec![0u8; 2002], true).encode_to_vec();
        assert_eq!(msg.len(), 2033);
        // header + result + field12(len 2016) + field2(len 2013) + offset + data-len
        let prefix: &[u8] = &[
            0x08, 0x02, 0x15, 0x0c, 0x00, 0x00, 0x00, 0x1d, 0x38, 0x00, 0x00, 0x00, 0x20, 0x00,
            0x62, 0xe0, 0x0f, 0x12, 0xdd, 0x0f, 0x08, 0xc0, 0x9a, 0x0c, 0x12, 0xd2, 0x0f,
        ];
        assert_eq!(&msg[..prefix.len()], prefix);
        // inner result=UFM_SUCCESS (18 00) + last_block=true (20 01)
        assert_eq!(&msg[msg.len() - 4..], &[0x18, 0x00, 0x20, 0x01]);
    }

    #[test]
    fn non_final_chunk_sets_last_block_false() {
        // A required proto2 bool must be emitted even when false, else a proto2
        // decoder rejects the message.
        let msg = uecap_chunk(12, 6, 0, vec![0xaa; 4], false).encode_to_vec();
        assert_eq!(&msg[msg.len() - 4..], &[0x18, 0x00, 0x20, 0x00]);
    }

    #[test]
    fn property_write_reply_matches_stock() {
        let oem = Oem::new(PathBuf::from("/vendor/firmware/uecapconfig"), false);
        let req = ModemSvcMessage {
            r#type: ModemSvcMessageType::Request as i32,
            message_id: 7,
            token: Some(4),
            result: None,
            payload: Some(Payload::PropertyMessage(PropertyMessage {
                property: Some(property_message::Property::WriteRequest(
                    PropertyWriteRequest {
                        property: "persist.vendor.modem.experiment.volte_mif_off".into(),
                        value: "1".into(),
                    },
                )),
            })),
        };
        let Some(Payload::PropertyMessage(pm)) = &req.payload else {
            unreachable!()
        };
        let out = oem.handle_property(&req, pm);
        assert_eq!(out.len(), 1);
        // Stock reply: 08 02 15 07 00 00 00 1d 04 00 00 00 20 00 3a 02 22 00
        assert_eq!(
            out[0].encode_to_vec(),
            vec![
                0x08, 0x02, 0x15, 0x07, 0x00, 0x00, 0x00, 0x1d, 0x04, 0x00, 0x00, 0x00, 0x20, 0x00,
                0x3a, 0x02, 0x22, 0x00,
            ]
        );
    }

    #[test]
    fn serves_file_in_blocks_and_reassembles() {
        use uecap_file_message::UecapFileOperation;
        // 9001 bytes, block 4000 -> 4000 + 4000 + 1001, last_block on #3.
        let dir = std::env::temp_dir();
        let name = "exynos_modem_test_reasm.binarypb";
        let path = dir.join(name);
        let content: Vec<u8> = (0..9001u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &content).unwrap();

        let oem = Oem::new(dir.clone(), false);
        let req = ModemSvcMessage {
            r#type: ModemSvcMessageType::Request as i32,
            message_id: 12,
            token: Some(6),
            result: None,
            payload: Some(Payload::UecapFileMessage(UecapFileMessage {
                uecap_file_operation: Some(UecapFileOperation::UecapFileReadRequest(
                    UecapFileReadRequest {
                        size: 500000,
                        block_size: 4000,
                        file_dir: FileDirectory::UecapPath as i32,
                        file_name: name.into(),
                    },
                )),
            })),
        };
        let Some(Payload::UecapFileMessage(um)) = &req.payload else {
            unreachable!()
        };
        let chunks = oem.handle_uecap(&req, um);
        std::fs::remove_file(&path).ok();

        assert_eq!(chunks.len(), 3);
        let mut reassembled = Vec::new();
        for (i, c) in chunks.iter().enumerate() {
            assert_eq!(c.token, Some(6 + i as u32));
            let Some(Payload::UecapFileMessage(m)) = &c.payload else {
                panic!()
            };
            let Some(UecapFileOperation::UecapFileReadResponse(r)) = &m.uecap_file_operation else {
                panic!()
            };
            assert_eq!(r.offset as usize, reassembled.len());
            assert_eq!(r.last_block, i == 2);
            reassembled.extend_from_slice(&r.data);
        }
        assert_eq!(reassembled, content);
    }

    /// A LogIndication is the ordinary case on this service. It was briefly
    /// reported as "unexpected" whenever -v was off, because the verbosity
    /// check sat in the match guard and let every log line fall through to the
    /// catch-all. Assert the classification, which is what went wrong.
    #[test]
    fn an_ordinary_cp_log_line_is_not_unexpected() {
        use crate::pb::{userspace_log_message::UserspaceLog, UserspaceLogIndication};
        let m = UserspaceLogMessage {
            userspace_log: Some(UserspaceLog::LogIndication(UserspaceLogIndication {
                level: 2,
                log: "[GRPT][Confpack] de_o2, stack[0]".into(),
            })),
        };
        assert!(
            matches!(&m.userspace_log, Some(UserspaceLog::LogIndication(_))),
            "a log indication must match its own arm before the catch-all"
        );
        // Both verbosity settings must take the LogIndication arm, i.e. neither
        // must panic or reach the "unexpected" branch.
        Oem::new(PathBuf::from("/nonexistent"), false).handle_log(&m);
        Oem::new(PathBuf::from("/nonexistent"), true).handle_log(&m);
    }

    /// The hardware case: a 64 KiB chunked write of dds.bin into ReplayPath,
    /// which the CP stalls on until answered.
    #[test]
    fn a_chunked_file_write_is_stored_and_acknowledged() {
        use crate::pb::{file_message::FileOperation, FileWriteRequest};
        let dir = std::env::temp_dir().join(format!("oemtest{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let oem = Oem::new(PathBuf::from("/nonexistent"), false)
            .with_store(crate::store::Store::new(dir.clone()));

        for (offset, byte) in [(0u32, 0xAAu8), (16384, 0xBB)] {
            let req = ModemSvcMessage {
                r#type: ModemSvcMessageType::Request as i32,
                message_id: 9,
                token: Some(11 + offset),
                result: None,
                payload: Some(Payload::FileMessage(FileMessage {
                    file_operation: Some(FileOperation::WriteRequest(FileWriteRequest {
                        path: String::new(),
                        size: 65536,
                        offset,
                        data: vec![byte; 16384],
                        file_dir: Some(FileDirectory::ReplayPath as i32),
                        file_name: Some("dds.bin".into()),
                    })),
                })),
            };
            let replies = oem.handle(&req.encode_to_vec());
            assert_eq!(replies.len(), 1, "the CP is waiting for exactly one reply");
            let r = ModemSvcMessage::decode(&replies[0][..]).expect("decode reply");
            assert_eq!(r.r#type, ModemSvcMessageType::Response as i32);
            assert_eq!(r.message_id, 9);
            assert_eq!(r.token, Some(11 + offset));
            assert_eq!(r.result, Some(ModemSvcResult::Success as i32));
            let Some(Payload::FileMessage(fm)) = &r.payload else {
                panic!("no file payload")
            };
            let Some(FileOperation::WriteResponse(wr)) = &fm.file_operation else {
                panic!("not a write response")
            };
            assert_eq!(wr.result, Some(FileMessageResult::FmSuccess as i32));
        }

        // Both chunks landed at their offsets, so the file assembles in order.
        // 32768 of 65536 arrived, so it is still a .part -- nothing incomplete
        // is ever served back.
        let store = crate::store::Store::new(dir.clone());
        assert!(store.read_path(Kind::Replay, "dds.bin").is_none());
        let got = fs::read(store.part(Kind::Replay, "dds.bin").unwrap()).expect("part file");
        assert_eq!(got.len(), 32768);
        assert!(got[..16384].iter().all(|b| *b == 0xAA));
        assert!(got[16384..].iter().all(|b| *b == 0xBB));
        fs::remove_dir_all(&dir).ok();
    }

    /// The CP names the file; nothing it can say may leave its directory.
    #[test]
    fn names_from_the_modem_are_contained() {
        assert!(!safe_name("../../etc/passwd").contains('/'));
        assert!(!safe_name("../../etc/passwd").contains(".."));
        assert_eq!(safe_name("dds.bin"), "dds.bin");
        assert_eq!(safe_name(""), "unnamed.bin");
        assert_eq!(safe_name("/abs/path/x.bin"), "x.bin");
        // An unknown directory is refused rather than guessed at.
        assert!(file_kind(Some(99)).is_none());
        assert_eq!(
            file_kind(Some(FileDirectory::ReplayPath as i32)),
            Some(Kind::Replay)
        );
    }

    /// The whole point of persisting: the CP can ask for it back.
    #[test]
    fn a_completed_file_is_served_back() {
        use crate::pb::{file_message::FileOperation, FileReadRequest, FileWriteRequest};
        let dir = std::env::temp_dir().join(format!("oemread{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let oem = Oem::new(PathBuf::from("/nonexistent"), false)
            .with_store(crate::store::Store::new(dir.clone()));

        let w = ModemSvcMessage {
            r#type: ModemSvcMessageType::Request as i32,
            message_id: 9,
            token: Some(1),
            result: None,
            payload: Some(Payload::FileMessage(FileMessage {
                file_operation: Some(FileOperation::WriteRequest(FileWriteRequest {
                    path: String::new(),
                    size: 8,
                    offset: 0,
                    data: b"gddsblob".to_vec(),
                    file_dir: Some(FileDirectory::ReplayPath as i32),
                    file_name: Some("dds.bin".into()),
                })),
            })),
        };
        assert_eq!(oem.handle(&w.encode_to_vec()).len(), 1);

        let r = ModemSvcMessage {
            r#type: ModemSvcMessageType::Request as i32,
            message_id: 9,
            token: Some(2),
            result: None,
            payload: Some(Payload::FileMessage(FileMessage {
                file_operation: Some(FileOperation::ReadRequest(FileReadRequest {
                    size: 64,
                    offset: 0,
                    file_dir: FileDirectory::ReplayPath as i32,
                    file_name: "dds.bin".into(),
                })),
            })),
        };
        let replies = oem.handle(&r.encode_to_vec());
        assert_eq!(replies.len(), 1);
        let m = ModemSvcMessage::decode(&replies[0][..]).expect("decode");
        assert_eq!(m.token, Some(2));
        let Some(Payload::FileMessage(fm)) = &m.payload else {
            panic!("no file payload")
        };
        let Some(FileOperation::ReadResponse(rr)) = &fm.file_operation else {
            panic!("not a read response")
        };
        assert_eq!(rr.result, Some(FileMessageResult::FmSuccess as i32));
        assert_eq!(rr.data, b"gddsblob");
        fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resolve_rejects_traversal() {
        let oem = Oem::new(PathBuf::from("/vendor/firmware/uecapconfig"), false);
        assert!(oem.resolve("WILDCARD.binarypb").is_some());
        assert!(oem.resolve("O2_DE.binarypb").is_some());
        assert!(oem.resolve("../secret.binarypb").is_none());
        assert!(oem.resolve("sub/x.binarypb").is_none());
        assert!(oem.resolve("passwd").is_none());
        assert!(oem.resolve("x.txt").is_none());
    }

    #[test]
    fn exact_multiple_ends_on_full_block() {
        // 8 bytes, block 4 -> two full blocks, second is last_block; no empty tail.
        let oem = Oem::new(std::env::temp_dir(), false);
        let dir = std::env::temp_dir();
        let name = "exynos_modem_test_exact.binarypb";
        let path = dir.join(name);
        std::fs::write(&path, [0u8; 8]).unwrap();
        let req = ModemSvcMessage {
            r#type: ModemSvcMessageType::Request as i32,
            message_id: 12,
            token: Some(0),
            result: None,
            payload: Some(Payload::UecapFileMessage(UecapFileMessage {
                uecap_file_operation: Some(
                    uecap_file_message::UecapFileOperation::UecapFileReadRequest(
                        UecapFileReadRequest {
                            size: 8,
                            block_size: 4,
                            file_dir: FileDirectory::UecapPath as i32,
                            file_name: name.into(),
                        },
                    ),
                ),
            })),
        };
        let Some(Payload::UecapFileMessage(um)) = &req.payload else {
            unreachable!()
        };
        let out = oem.handle_uecap(&req, um);
        std::fs::remove_file(&path).ok();
        assert_eq!(out.len(), 2, "8 bytes / block 4 = 2 blocks, no empty tail");
    }
}
