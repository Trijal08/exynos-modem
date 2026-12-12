//! CHPP/BETP codec for the Samsung KEPLER GNSS receiver, plus NMEA output.
//!
//! Pure and I/O-free, like `samsung-sit`: bytes in, typed values out. The
//! transport is three layers, each established from our own captures of the
//! stock `gnssd` on 2026-08-10 rather than from documentation:
//!
//! 1. **CHPP** -- Google's Context Hub Peripheral Protocol, `68 43` ("hC")
//!    preamble, 8-byte header, payload, CRC-32. Despite CHPP's association
//!    with CHRE, the AP speaks it to the receiver directly: our own write to
//!    /dev/gnss0 drew a CRC-valid reply with no context hub in the path.
//!    (CHRE is not absent from the device -- logcat shows it running its own
//!    "CHPP GNSS" client -- but it is not on this path.)
//!    18,500 frames across the captures CRC-check, with 2 false preambles.
//! 2. **BETP** -- the receiver's own name for its service, taken from the CHPP
//!    discovery descriptor (uuid `b434c14d-9c66-46c7-8ff9-f5d910a4d2bd`,
//!    name "BETP"). Records with a 16-byte self-describing header, several
//!    packed into one datagram.
//! 3. **SiRF** -- record ids are SiRF MID/SID pairs; `gnssd` is unstripped and
//!    its log strings say as much (`RX BETP proto %d midsid %04x`).
//!
//! What this deliberately does *not* do is decode the whole of the geodetic
//! record. The head is verified against a real fix; the tail is not, and
//! guessing it would put wrong speeds and accuracies into NMEA. See
//! [`Geodetic`].
//!
//! ## Attribution
//!
//! The SiRF field *order* in [`Geodetic`] was cross-checked against
//! `irox-sirf`'s `GeodeticNavigationData`
//! (<https://github.com/spmadden/irox>, `data-formats/sirf`), which is
//! **MIT licensed**, Copyright 2023 IROX Contributors. No code is copied from
//! it: the offsets here were derived from our own captures, and irox served to
//! confirm which SiRF message they belong to and what the neighbouring fields
//! are called. It is not usable directly in any case -- irox decodes
//! big-endian OSP-framed messages, whereas this receiver sends little-endian
//! bare structs whose layout Samsung has extended (a 12-byte prefix, and a
//! widened satellite field that pushes everything from latitude on by 26
//! bytes rather than 12).

#![forbid(unsafe_code)]

// --- CRC-32 (IEEE) ---------------------------------------------------------

/// Bitwise IEEE CRC-32, as used by CHPP.  Confirmed rather than assumed: the
/// captured frames validate against this exact polynomial and init/final xor.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

// --- CHPP ------------------------------------------------------------------

pub const CHPP_PREAMBLE: [u8; 2] = [0x68, 0x43];
const CHPP_HDR: usize = 8;
const CHPP_CRC: usize = 4;
/// Largest payload accepted, to bound work on a corrupt length field.
const CHPP_MAX_PAYLOAD: usize = 4096;

/// One CHPP transport frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChppFrame<'a> {
    pub flags: u8,
    pub packet_code: u8,
    pub ack_seq: u8,
    pub seq: u8,
    pub payload: &'a [u8],
}

/// An owned CHPP frame returned by [`ChppDecoder`].
///
/// The borrowing [`ChppFrame`] is convenient for complete captures. A daemon
/// reads arbitrary chunks forever, so it needs to discard consumed input
/// without invalidating the frame currently being handled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChppOwnedFrame {
    pub flags: u8,
    pub packet_code: u8,
    pub ack_seq: u8,
    pub seq: u8,
    pub payload: Vec<u8>,
}

impl ChppOwnedFrame {
    pub fn as_frame(&self) -> ChppFrame<'_> {
        ChppFrame {
            flags: self.flags,
            packet_code: self.packet_code,
            ack_seq: self.ack_seq,
            seq: self.seq,
            payload: &self.payload,
        }
    }
}

/// Incrementally decode a byte stream into CRC-valid CHPP frames.
///
/// Character-device reads are not frame boundaries and include zero padding.
/// This decoder keeps only a possible incomplete frame, resynchronises after a
/// corrupt candidate, and consumes valid frames as they are returned. Unlike
/// repeatedly calling [`chpp_frames`] over all bytes seen so far, its memory
/// use therefore stays bounded in a long-running daemon.
#[derive(Debug, Default)]
pub struct ChppDecoder {
    buf: Vec<u8>,
}

impl ChppDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    pub fn next_frame(&mut self) -> Option<ChppOwnedFrame> {
        loop {
            let Some(at) = self
                .buf
                .windows(CHPP_PREAMBLE.len())
                .position(|w| w == CHPP_PREAMBLE)
            else {
                // Retain a trailing first preamble byte in case the second
                // arrives in the next read; everything else cannot begin a
                // future frame.
                if self.buf.last() == Some(&CHPP_PREAMBLE[0]) {
                    let last = self.buf.len() - 1;
                    self.buf.drain(..last);
                } else {
                    self.buf.clear();
                }
                return None;
            };
            if at != 0 {
                self.buf.drain(..at);
            }

            let body = 2 + CHPP_HDR;
            if self.buf.len() < body {
                return None;
            }
            let len = u16::from_le_bytes([self.buf[6], self.buf[7]]) as usize;
            if len > CHPP_MAX_PAYLOAD {
                self.buf.drain(..2);
                continue;
            }
            let end = body + len;
            let total = end + CHPP_CRC;
            if self.buf.len() < total {
                return None;
            }
            let want = u32::from_le_bytes(self.buf[end..total].try_into().unwrap());
            if crc32(&self.buf[2..end]) != want {
                self.buf.drain(..2);
                continue;
            }

            let frame = ChppOwnedFrame {
                flags: self.buf[2],
                packet_code: self.buf[3],
                ack_seq: self.buf[4],
                seq: self.buf[5],
                payload: self.buf[body..end].to_vec(),
            };
            self.buf.drain(..total);
            return Some(frame);
        }
    }
}

/// Iterate the CRC-valid CHPP frames in `buf`.
///
/// Resynchronising on the preamble rather than trusting the stream to be frame
/// aligned is deliberate: reads off the character device are 64-byte bursts
/// with zero padding between frames, so a parser that assumes back-to-back
/// framing desynchronises on the first short frame.
pub fn chpp_frames(buf: &[u8]) -> ChppIter<'_> {
    ChppIter { buf, pos: 0 }
}

pub struct ChppIter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for ChppIter<'a> {
    type Item = ChppFrame<'a>;

    fn next(&mut self) -> Option<ChppFrame<'a>> {
        loop {
            let rest = self.buf.get(self.pos..)?;
            let at = rest.windows(2).position(|w| w == CHPP_PREAMBLE)? + self.pos;
            let hdr = at + 2;
            let body = hdr + CHPP_HDR;
            if body > self.buf.len() {
                return None;
            }
            let len = u16::from_le_bytes([self.buf[hdr + 4], self.buf[hdr + 5]]) as usize;
            let end = body + len;
            if len > CHPP_MAX_PAYLOAD || end + CHPP_CRC > self.buf.len() {
                self.pos = at + 2;
                continue;
            }
            let want = u32::from_le_bytes([
                self.buf[end],
                self.buf[end + 1],
                self.buf[end + 2],
                self.buf[end + 3],
            ]);
            if crc32(&self.buf[hdr..end]) != want {
                self.pos = at + 2;
                continue;
            }
            self.pos = end + CHPP_CRC;
            return Some(ChppFrame {
                flags: self.buf[hdr],
                packet_code: self.buf[hdr + 1],
                ack_seq: self.buf[hdr + 2],
                seq: self.buf[hdr + 3],
                payload: &self.buf[body..end],
            });
        }
    }
}

/// `flags` bit 0: this packet is a fragment and the datagram continues in the
/// next one (`CHPP_TRANSPORT_FLAG_UNFINISHED_DATAGRAM` upstream).
pub const CHPP_FLAG_UNFINISHED: u8 = 0x01;

/// Reassemble the CHPP packet stream into application datagrams.
///
/// A datagram is not always one packet: about 14% of the device->host packets
/// in the 2026-08-10 capture set the unfinished-datagram flag. Parsing each
/// packet as a standalone datagram therefore both mis-reads the fragments and
/// silently loses whatever they carried -- on that capture it cost 45% of the
/// position fixes (60 recovered instead of 109), which as a runtime failure
/// mode would look like an occasionally stalling GPS rather than like a bug.
/// Transport retransmissions are discarded by sequence number, just as the
/// live [`link::Link`] state machine discards them before application delivery.
pub fn chpp_datagrams(buf: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut acc: Vec<u8> = Vec::new();
    let mut last_seq = None;
    for f in chpp_frames(buf) {
        if link::attr(f.packet_code) != link::ATTR_NONE {
            acc.clear();
            last_seq = None;
            continue;
        }
        if f.payload.is_empty() {
            continue;
        }
        if last_seq == Some(f.seq) {
            continue;
        }
        if last_seq.is_some_and(|seq| f.seq != seq.wrapping_add(1)) {
            // A gap invalidates an unfinished datagram; accept this packet as
            // a possible new start rather than joining bytes across the gap.
            acc.clear();
        }
        last_seq = Some(f.seq);
        acc.extend_from_slice(f.payload);
        if f.flags & CHPP_FLAG_UNFINISHED == 0 {
            out.push(std::mem::take(&mut acc));
        }
    }
    // A trailing fragment with no terminator is an incomplete datagram; drop it
    // rather than hand up a truncated one.
    out
}

/// Serialise a CHPP frame.
pub fn chpp_encode(f: &ChppFrame<'_>) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + CHPP_HDR + f.payload.len() + CHPP_CRC);
    out.extend_from_slice(&CHPP_PREAMBLE);
    out.push(f.flags);
    out.push(f.packet_code);
    out.push(f.ack_seq);
    out.push(f.seq);
    out.extend_from_slice(&(f.payload.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // reserved
    out.extend_from_slice(f.payload);
    let crc = crc32(&out[2..]);
    out.extend_from_slice(&crc.to_le_bytes());
    out
}

// --- Framed BETP on the SHMIPC dump/assistance channel --------------------

/// The dump channel uses BETP's stream framing, unlike CHPP where records are
/// bare inside an already-framed application datagram.
pub const BETP_STREAM_PREAMBLE: [u8; 2] = [0xa0, 0xa3];
pub const BETP_STREAM_TERMINATOR: [u8; 2] = [0xb0, 0xb3];
const BETP_STREAM_HDR: usize = 8;
const BETP_STREAM_TRAILER: usize = 4;
const BETP_STREAM_FLAG_SEQUENCE: u16 = 0x4000;
const BETP_STREAM_FLAG_CRC32: u16 = 0x8000;

/// One framed message from `/dev/gnss_dump0`.
///
/// Every frame in the no-drop Tegu capture had flags `0x4002`: OSP protocol 2
/// and a four-byte sequence trailer. CRC32 is an alternative trailer selected
/// by bit 15 in `BETP_Unwrapper_Ex`; it is validated before such a frame is
/// returned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DumpFrame {
    pub flags: u16,
    pub midsid: u16,
    pub data: Vec<u8>,
    pub trailer: Option<u32>,
}

impl DumpFrame {
    pub fn protocol(&self) -> u8 {
        (self.flags & 0x0f) as u8
    }

    pub fn sequence(&self) -> Option<u32> {
        (self.flags & BETP_STREAM_FLAG_SEQUENCE != 0)
            .then_some(self.trailer)
            .flatten()
    }

    /// Decode `SIRF_MSG_LOG_TEXT` (`0x00fd`).
    ///
    /// Its OSP body has a fixed ten-byte prefix in every captured record,
    /// followed by a NUL-terminated UTF-8 line. The first six bytes are kept
    /// uninterpreted; the receiver timestamp at +6 is independently visible
    /// in the printed lines and is useful for ordering them.
    pub fn log_text(&self) -> Option<DumpLogText<'_>> {
        if self.midsid != MIDSID_LOG_TEXT || self.data.len() < 10 {
            return None;
        }
        let receiver_ms = u32::from_le_bytes(self.data[6..10].try_into().unwrap());
        let bytes = self.data[10..]
            .split(|&b| b == 0)
            .next()
            .unwrap_or_default();
        Some(DumpLogText {
            prefix: self.data[..6].try_into().unwrap(),
            receiver_ms,
            text: std::str::from_utf8(bytes).ok()?,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DumpLogText<'a> {
    pub prefix: &'a [u8; 6],
    pub receiver_ms: u32,
    pub text: &'a str,
}

pub const MIDSID_LOG_TEXT: u16 = 0x00fd;

/// Names retained in the stock daemon's ELF for the dump records observed on
/// Tegu. Unknown ids deliberately return `None`; decoding can grow one message
/// at a time without discarding the rest of the framed stream.
pub fn dump_message_name(midsid: u16) -> Option<&'static str> {
    Some(match midsid {
        0x002a => "CORRELATOR_TAPS",
        0x00fd => "LOG_TEXT",
        0x0133 => "SIRFNAV_COMPLETE",
        0x014c => "CLOCK_STATUS_EXT_1HZ",
        0x0150 => "CLK_VALUE_UPDATE",
        0x0240 => "NL_AUX_MEAS_DATA",
        0x0243 => "RAW_MEAS_DATA",
        0x0343 => "RAW_DL_DATA",
        0x0540 => "COND_MEAS_DATA",
        0x062a => "CORRELATOR_TAPS_3SEC",
        0x0640 => "NL_AUX_DCXO_CLOCK_DATA",
        0x0840 => "NL_AUX_POWER_DATA",
        0x0a4c => "TSX_CLOCK_HI_RATE",
        0x0edd => "TCXO_SIMPLE",
        0x1043 => "GNSS_SAT_DATA",
        0xff02 => "MEASURED_NAVIGATION",
        0xff1e => "NL_SV_STATE_DATA",
        0xff1f => "NL_INIT_DATA",
        0xff29 => "GEODETIC_NAVIGATION",
        0xff32 => "SBAS_PARAM",
        _ => return None,
    })
}

/// Incremental decoder for BETP-framed dump-channel messages.
#[derive(Debug, Default)]
pub struct DumpDecoder {
    buf: Vec<u8>,
}

impl DumpDecoder {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn buffered_len(&self) -> usize {
        self.buf.len()
    }

    pub fn next_frame(&mut self) -> Option<DumpFrame> {
        loop {
            let Some(at) = self
                .buf
                .windows(BETP_STREAM_PREAMBLE.len())
                .position(|w| w == BETP_STREAM_PREAMBLE)
            else {
                if self.buf.last() == Some(&BETP_STREAM_PREAMBLE[0]) {
                    let last = self.buf.len() - 1;
                    self.buf.drain(..last);
                } else {
                    self.buf.clear();
                }
                return None;
            };
            if at != 0 {
                self.buf.drain(..at);
            }
            if self.buf.len() < BETP_STREAM_HDR {
                return None;
            }

            let len = u16::from_le_bytes([self.buf[2], self.buf[3]]) as usize;
            let flags = u16::from_le_bytes([self.buf[4], self.buf[5]]);
            let midsid = u16::from_le_bytes([self.buf[6], self.buf[7]]);
            let trailer_flags = flags & (BETP_STREAM_FLAG_SEQUENCE | BETP_STREAM_FLAG_CRC32);
            // The vendor decoder reserves one four-byte trailer and treats the
            // two selectors as alternatives. No capture has both set.
            if trailer_flags == (BETP_STREAM_FLAG_SEQUENCE | BETP_STREAM_FLAG_CRC32) {
                self.buf.drain(..2);
                continue;
            }
            let trailer_len = usize::from(trailer_flags != 0) * BETP_STREAM_TRAILER;
            let data_end = BETP_STREAM_HDR + len;
            let trailer_end = data_end + trailer_len;
            let total = trailer_end + BETP_STREAM_TERMINATOR.len();
            if self.buf.len() < total {
                return None;
            }
            if self.buf[trailer_end..total] != BETP_STREAM_TERMINATOR {
                self.buf.drain(..2);
                continue;
            }

            let trailer = (trailer_len != 0)
                .then(|| u32::from_le_bytes(self.buf[data_end..trailer_end].try_into().unwrap()));
            if flags & BETP_STREAM_FLAG_CRC32 != 0 && trailer != Some(crc32(&self.buf[2..data_end]))
            {
                self.buf.drain(..2);
                continue;
            }

            let frame = DumpFrame {
                flags,
                midsid,
                data: self.buf[BETP_STREAM_HDR..data_end].to_vec(),
                trailer,
            };
            self.buf.drain(..total);
            return Some(frame);
        }
    }
}

// --- CHPP application layer + BETP records ---------------------------------

/// CHPP discovery. Handle 16 is `CHPP_HANDLE_NEGOTIATED_RANGE_START`, i.e.
/// the *first negotiated service*, so it is not addressable until discovery
/// has run -- sending to it beforehand is silently ignored.
pub const CHPP_HANDLE_DISCOVERY: u8 = 0x0F;
pub const CHPP_DISCOVERY_DISCOVER_ALL: u16 = 0x0001;
/// Basic CHPP timesync service and its timestamp command.
pub const CHPP_HANDLE_TIMESYNC: u8 = 2;
pub const CHPP_TIMESYNC_GET_TIME: u16 = 1;
/// Negotiated-service open command, sent before the first BETP record.
pub const CHPP_SERVICE_OPEN: u16 = 0;

/// Build a bare application request: header only, no payload.
pub fn app_request(handle: u8, command: u16) -> Vec<u8> {
    let mut v = vec![handle, 0, 0, 0];
    v.extend_from_slice(&command.to_le_bytes());
    v
}

/// The receiver's vendor service, as negotiated in CHPP discovery.
pub const BETP_HANDLE: u8 = 16;
/// Application command: host->device and device->host respectively.
pub const BETP_CMD_TX: u16 = 2;
pub const BETP_CMD_RX: u16 = 3;
const APP_HDR: usize = 6;
const BETP_HDR: usize = 16;

/// The CHPP application header that fronts a service datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppHeader {
    pub handle: u8,
    pub msg_type: u8,
    pub transaction: u8,
    pub error: u8,
    pub command: u16,
}

pub fn app_header(payload: &[u8]) -> Option<(AppHeader, &[u8])> {
    if payload.len() < APP_HDR {
        return None;
    }
    Some((
        AppHeader {
            handle: payload[0],
            msg_type: payload[1],
            transaction: payload[2],
            error: payload[3],
            command: u16::from_le_bytes([payload[4], payload[5]]),
        },
        &payload[APP_HDR..],
    ))
}

/// One BETP record: a SiRF MID/SID pair, its protocol, and its body.
///
/// `gnssd` combines the two into one identifier as `midsid | (proto << 16)`
/// before handing it to `SIRF_CODEC_OSP_Decode`, and branches on `proto < 4`
/// to decide whether the body is an OSP-encoded SiRF message. Every record
/// carrying a position has `proto == 2`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BetpRecord<'a> {
    pub midsid: u16,
    pub proto: u16,
    pub data: &'a [u8],
}

impl BetpRecord<'_> {
    /// The combined identifier as `gnssd` forms it.
    pub fn osp_id(&self) -> u32 {
        self.midsid as u32 | ((self.proto as u32 & 0xff) << 16)
    }
}

/// Split a service datagram into its records.
///
/// Records are back-to-back and self-describing, so the header length is read
/// rather than assumed; anything that does not declare the 16-byte header we
/// have only ever seen ends the run rather than being skipped, because a wrong
/// length here would resynchronise onto garbage.
pub fn betp_records(inner: &[u8]) -> Vec<BetpRecord<'_>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + BETP_HDR <= inner.len() {
        let hdr = u16::from_le_bytes([inner[off + 12], inner[off + 13]]) as usize;
        let dlen = u16::from_le_bytes([inner[off + 14], inner[off + 15]]) as usize;
        if hdr != BETP_HDR || off + hdr + dlen > inner.len() {
            break;
        }
        out.push(BetpRecord {
            midsid: u16::from_le_bytes([inner[off], inner[off + 1]]),
            proto: u16::from_le_bytes([inner[off + 2], inner[off + 3]]),
            data: &inner[off + hdr..off + hdr + dlen],
        });
        off += hdr + dlen;
    }
    out
}

/// Uplink record header length, from `chppBetpClientSendGnssMessage`.
const BETP_TX_HDR: usize = 20;

/// Split a *host->device* datagram into its records.
///
/// The uplink is not the downlink with the arrow reversed, which is what makes
/// it worth its own function: the header is 20 bytes rather than 16, the
/// declared length lives at offset 16 rather than 12, and records are **chained
/// by an explicit offset-to-next at [12..14]** instead of following each other
/// contiguously. A parser that assumes the downlink shape gets zero records,
/// which is exactly what happened before the encoder was decompiled.
/// Terminated by a zero next-offset.
pub fn betp_records_tx(inner: &[u8]) -> Vec<BetpRecord<'_>> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + BETP_TX_HDR <= inner.len() {
        let hdr = u16::from_le_bytes([inner[off + 16], inner[off + 17]]) as usize;
        let dlen = u16::from_le_bytes([inner[off + 18], inner[off + 19]]) as usize;
        let next = u16::from_le_bytes([inner[off + 12], inner[off + 13]]) as usize;
        if hdr != BETP_TX_HDR || off + BETP_TX_HDR + dlen > inner.len() {
            break;
        }
        out.push(BetpRecord {
            midsid: u16::from_le_bytes([inner[off], inner[off + 1]]),
            proto: u16::from_le_bytes([inner[off + 2], inner[off + 3]]),
            data: &inner[off + BETP_TX_HDR..off + BETP_TX_HDR + dlen],
        });
        if next == 0 {
            break;
        }
        off += next;
    }
    out
}

/// Build a host->device service datagram carrying `records` as
/// `(midsid, proto, data)`.
///
/// Mirrors `chppBetpClientSendGnssMessage`: a 6-byte application header, then
/// 20-byte record headers chained by offset-to-next, the last one carrying 0.
/// The length appears twice -- once as a `u32` at +4 and again as a `u16` at
/// +18 -- which is what the daemon writes, so it is what we write.
///
/// The daemon **batches**: its own log line is "CHPP batching %u messages for
/// AP->GNSS TX", and it chains every message it has into one datagram rather
/// than sending one datagram each. Callers should pass the whole burst.
///
/// Two size fields ride in the chain, not one. At +12 is this record's total
/// size, and at +14 is the *next* record's -- `*(short *)(param_1 + 7) + 0x14`
/// in the decompile, reading past the current record into the following one.
/// Both are zero on the last record, which is why a single-record datagram
/// cannot show the difference and a batched one can.
pub fn betp_encode_tx(records: &[(u16, u16, &[u8])]) -> Vec<u8> {
    let mut out = vec![BETP_HANDLE, 2, 0, 0];
    out.extend_from_slice(&BETP_CMD_TX.to_le_bytes());
    for (i, (midsid, proto, data)) in records.iter().enumerate() {
        let last = i + 1 == records.len();
        let total = |d: &[u8]| (BETP_TX_HDR + d.len()) as u16;
        let this_size: u16 = if last { 0 } else { total(data) };
        let next_size: u16 = if last { 0 } else { total(records[i + 1].2) };
        out.extend_from_slice(&midsid.to_le_bytes());
        out.extend_from_slice(&proto.to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&this_size.to_le_bytes());
        out.extend_from_slice(&next_size.to_le_bytes());
        out.extend_from_slice(&(BETP_TX_HDR as u16).to_le_bytes());
        out.extend_from_slice(&(data.len() as u16).to_le_bytes());
        out.extend_from_slice(data);
    }
    // The daemon allocates `N * 20 + 26 + data` and sends the whole allocation,
    // where only `6 + N * 20 + data` is used -- 26 covers the 6-byte header and
    // leaves one record header spare. So its datagrams carry 20 trailing zero
    // bytes, on every send: the batch of five is 172 where 152 is used, and a
    // single message is 98 where 78 is. The chain already ends at the record
    // whose offset-to-next is zero, so this is slack rather than protocol --
    // but it is what the receiver is given, and matching it byte for byte
    // costs nothing while guessing has cost this bring-up repeatedly.
    let data: usize = records.iter().map(|(_, _, d)| d.len()).sum();
    out.resize(records.len() * BETP_TX_HDR + 26 + data, 0);
    out
}

/// `SIRF_MSG_SSB_PS_QOS_REQ`, exactly as the stock daemon sends it.
pub const MIDSID_PS_QOS_REQ: u16 = 0x0365;
pub const PS_QOS_REQ_BYTES: [u8; 11] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0];

/// `SIRF_MSG_POS_REQ`. The leading `u32` is `tbf`, the time between fixes in
/// milliseconds; 0 stops the stream, which is the same message the daemon
/// sends to close a session.
pub const MIDSID_POS_REQ: u16 = 0x0465;
pub fn pos_req_bytes(tbf_ms: u32) -> [u8; 13] {
    let mut b = [0u8; 13];
    b[0..4].copy_from_slice(&tbf_ms.to_le_bytes());
    b[4] = 0x01;
    b[5..7].copy_from_slice(&0x05e6u16.to_le_bytes());
    b[9] = 0x0a;
    b
}

/// The batch the stock daemon sends to open a session, captured whole.
///
/// `HW 2026-08-11`, from an `LD_PRELOAD` dump of `gnssd` writing
/// `/dev/gnss_ipc` on a boot that fixed in twenty seconds. Five records in
/// **one** datagram; `POS_REQ` is the third of them, and sending it alone --
/// or preceded by `PS_QOS_REQ`, which the daemon does not send here at all --
/// is acknowledged by the transport and acted on by nothing.
///
/// The four besides `POS_REQ` are unidentified: the console log names them
/// only as mid/sid pairs, so they are replayed verbatim rather than
/// constructed. Their payloads look like configuration -- one is empty, and
/// `0x06d7` carries what appear to be small counts and a `0x5f64` -- but
/// nothing here depends on knowing that.
pub const SESSION_OPEN: [(u16, &[u8]); 5] = [
    (0xff84, &[0x00]),
    (
        0x10de,
        &[0x00, 0x2f, 0x60, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
    ),
    // Placeholder: POS_REQ carries the caller's tbf, so session_open_batch()
    // substitutes pos_req_bytes() here rather than replaying a fixed rate.
    (MIDSID_POS_REQ, &[]),
    (
        0x06d7,
        &[
            0x01, 0x00, 0x01, 0x64, 0x5f, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x03,
        ],
    ),
    (0x12de, &[]),
];

/// The session-open records, with `POS_REQ` set to `tbf_ms`.
///
/// Returned as records rather than an encoded datagram so a caller can keep
/// the set it actually used -- see `kepler-gnssd`'s session cache, which
/// persists the batch that produced a fix and replays that instead of this
/// table on later runs.
pub fn session_open_records(tbf_ms: u32) -> Vec<(u16, u16, Vec<u8>)> {
    let pos = pos_req_bytes(tbf_ms);
    SESSION_OPEN
        .iter()
        .map(|&(midsid, data)| {
            let d = if midsid == MIDSID_POS_REQ {
                pos.to_vec()
            } else {
                data.to_vec()
            };
            (midsid, 2u16, d)
        })
        .collect()
}

/// The session-open datagram, with `POS_REQ` set to `tbf_ms`.
pub fn session_open_batch(tbf_ms: u32) -> Vec<u8> {
    let pos = pos_req_bytes(tbf_ms);
    let recs: Vec<(u16, u16, &[u8])> = SESSION_OPEN
        .iter()
        .map(|&(midsid, data)| {
            let d: &[u8] = if midsid == MIDSID_POS_REQ { &pos } else { data };
            (midsid, 2u16, d)
        })
        .collect();
    betp_encode_tx(&recs)
}

// --- The geodetic navigation record ----------------------------------------

/// `SIRF_MSG_SSB_GEODETIC_NAVIGATION`, as this receiver sends it.
pub const MIDSID_GEODETIC: u16 = 0x0143;

/// The verified part of the position report.
///
/// Field offsets were found by capturing a fix and matching against the same
/// fix reported by Android's own `dumpsys location` -- they agreed to about
/// 7 m -- and the names come from the message's identity in the `gnssd`
/// symbols. Only these fields are exposed: the record is 160 bytes and the
/// tail does not line up with stock SiRF at any constant shift, so speed,
/// course and the error estimates are *not* decoded rather than guessed.
/// `raw` is kept so a caller can experiment without re-plumbing.
#[derive(Debug, Clone, PartialEq)]
pub struct Geodetic {
    pub year: u16,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    /// Milliseconds into the minute; seconds are `ms_in_minute / 1000`.
    pub ms_in_minute: u16,
    /// GPS-UTC offset in seconds; 18 in every record seen, which is the
    /// current real value and a good sign this block is what it looks like.
    pub leap_seconds: u16,
    pub lat_deg: f64,
    pub lon_deg: f64,
    /// Altitude above the WGS84 ellipsoid.
    pub alt_ellipsoid_m: f64,
    /// Altitude above mean sea level. The difference from the ellipsoidal
    /// altitude is the geoid separation -- constant to a centimetre over a
    /// session, which is how the pair was identified.
    pub alt_msl_m: f64,
    /// Speed over ground. Confirmed against the same fix as `dumpsys
    /// location` reported it: 0.31 m/s, matching to the last digit.
    pub speed_mps: f64,
    /// Course over ground, degrees true. Same fix: 224.80 against 224.8.
    /// The receiver reports 0 when it is too slow for a course to mean
    /// anything, so callers should treat 0 at low speed as "unknown".
    pub course_deg: f64,
    /// Estimated horizontal position error (53.20 m against a reported 54.08).
    pub h_acc_m: f64,
    /// Estimated vertical position error (9.62 m against a reported 10.0).
    pub v_acc_m: f64,
    pub raw: Vec<u8>,
}

impl Geodetic {
    /// Minimum length before the fields below are all present.
    const MIN_LEN: usize = 88;

    pub fn parse(data: &[u8]) -> Option<Geodetic> {
        if data.len() < Self::MIN_LEN {
            return None;
        }
        let u16le = |o: usize| u16::from_le_bytes([data[o], data[o + 1]]);
        let i32le = |o: usize| i32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
        let u32le = |o: usize| u32::from_le_bytes([data[o], data[o + 1], data[o + 2], data[o + 3]]);
        let g = Geodetic {
            year: u16le(22),
            month: data[24],
            day: data[25],
            hour: data[26],
            minute: data[27],
            ms_in_minute: u16le(28),
            leap_seconds: u16le(30),
            lat_deg: i32le(48) as f64 / 1e7,
            lon_deg: i32le(52) as f64 / 1e7,
            alt_ellipsoid_m: i32le(56) as f64 / 100.0,
            alt_msl_m: i32le(60) as f64 / 100.0,
            speed_mps: u16le(64) as f64 / 100.0,
            course_deg: u16le(66) as f64 / 100.0,
            h_acc_m: u32le(80) as f64 / 100.0,
            v_acc_m: u32le(84) as f64 / 100.0,
            raw: data.to_vec(),
        };
        if !(-90.0..=90.0).contains(&g.lat_deg) || !(-180.0..=180.0).contains(&g.lon_deg) {
            return None;
        }
        Some(g)
    }

    /// Geoid separation, which is what `$GPGGA` wants alongside MSL altitude.
    pub fn geoid_separation_m(&self) -> f64 {
        self.alt_ellipsoid_m - self.alt_msl_m
    }

    fn seconds(&self) -> f64 {
        self.ms_in_minute as f64 / 1000.0
    }
}

/// Pull every position report out of a raw device->host byte stream.
pub fn positions(stream: &[u8]) -> Vec<Geodetic> {
    let mut out = Vec::new();
    for dgram in chpp_datagrams(stream) {
        let Some((app, inner)) = app_header(&dgram) else {
            continue;
        };
        if app.handle != BETP_HANDLE || app.command != BETP_CMD_RX {
            continue;
        }
        for rec in betp_records(inner) {
            if rec.midsid == MIDSID_GEODETIC {
                if let Some(g) = Geodetic::parse(rec.data) {
                    out.push(g);
                }
            }
        }
    }
    out
}

// --- NMEA 0183 out ---------------------------------------------------------

fn nmea_wrap(body: &str) -> String {
    let sum = body.bytes().fold(0u8, |a, b| a ^ b);
    format!("${body}*{sum:02X}\r\n")
}

/// `ddmm.mmmm` plus hemisphere, the format NMEA insists on.
fn dm(deg: f64, lat: bool) -> (String, char) {
    let hemi = if lat {
        if deg < 0.0 {
            'S'
        } else {
            'N'
        }
    } else if deg < 0.0 {
        'W'
    } else {
        'E'
    };
    let a = deg.abs();
    let d = a.trunc();
    let m = (a - d) * 60.0;
    let width = if lat { 2 } else { 3 };
    (
        format!("{:0width$}{:07.4}", d as u32, m, width = width),
        hemi,
    )
}

impl Geodetic {
    /// `$GPGGA` -- position, time, altitude.
    ///
    /// The satellite count stays empty: it lives in a record this codec does
    /// not decode yet, and a confident "0 satellites" is worse for a consumer
    /// than no answer. HDOP carries the horizontal accuracy scaled to a
    /// dimensionless figure the usual way (error / 5 m), which is what
    /// consumers expect to find there. Fix quality is 1 (GPS fix).
    pub fn to_gga(&self) -> String {
        let (lat, ns) = dm(self.lat_deg, true);
        let (lon, ew) = dm(self.lon_deg, false);
        nmea_wrap(&format!(
            "GPGGA,{:02}{:02}{:05.2},{lat},{ns},{lon},{ew},1,,{:.1},{:.1},M,{:.1},M,,",
            self.hour,
            self.minute,
            self.seconds(),
            self.h_acc_m / 5.0,
            self.alt_msl_m,
            self.geoid_separation_m(),
        ))
    }

    /// `$GPRMC` -- position, time, date, speed and course.
    ///
    /// NMEA wants speed in knots, not m/s. Course is omitted when the
    /// receiver reports 0 at a standstill, because NMEA's empty field means
    /// "not available" whereas 0 asserts "heading due north".
    pub fn to_rmc(&self) -> String {
        let (lat, ns) = dm(self.lat_deg, true);
        let (lon, ew) = dm(self.lon_deg, false);
        let knots = self.speed_mps * 1.943_844_492_440_605;
        let course = if self.course_deg == 0.0 {
            String::new()
        } else {
            format!("{:.1}", self.course_deg)
        };
        nmea_wrap(&format!(
            "GPRMC,{:02}{:02}{:05.2},A,{lat},{ns},{lon},{ew},{knots:.1},{course},{:02}{:02}{:02},,,A",
            self.hour,
            self.minute,
            self.seconds(),
            self.day,
            self.month,
            self.year % 100,
        ))
    }
}

pub mod link;

#[cfg(test)]
mod tests;
