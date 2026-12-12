// SPDX-License-Identifier: GPL-2.0-or-later
//
//! Stateful CHPP/BETP session setup, with no file descriptors or sockets.
//!
//! The transport mechanics remain in `gnss_betp::link::Link`; this layer owns
//! the application conversation above it: discovery twice, timesync, BETP
//! service open, the board-supplied configuration prologue, and navigation
//! start/stop. Time is passed in so every transition is unit-testable.

use gnss_betp::link::{self, Action, Link, State};
use gnss_betp::{
    app_header, app_request, betp_encode_tx, betp_records, chpp_frames, pos_req_bytes,
    session_open_records, ChppOwnedFrame, Geodetic, BETP_CMD_RX, BETP_HANDLE,
    CHPP_DISCOVERY_DISCOVER_ALL, CHPP_HANDLE_DISCOVERY, CHPP_HANDLE_TIMESYNC, CHPP_SERVICE_OPEN,
    CHPP_TIMESYNC_GET_TIME, MIDSID_GEODETIC, MIDSID_POS_REQ,
};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

/// The crystal calibration blob, in both directions: stock pushes it at
/// session start and the receiver hands a refined one back.
pub const MIDSID_DCXO_CORRECTIONS: u16 = 0x08ad;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrologueRecord {
    pub midsid: u16,
    pub proto: u16,
    pub data: Vec<u8>,
}

/// Serialise records back into the same framing `parse_prologue` reads, so a
/// session that worked can be written out and replayed later.
pub fn encode_prologue(records: &[PrologueRecord]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in records {
        out.extend_from_slice(&r.midsid.to_le_bytes());
        out.extend_from_slice(&r.proto.to_le_bytes());
        out.extend_from_slice(&(r.data.len() as u16).to_le_bytes());
        out.extend_from_slice(&r.data);
    }
    out
}

/// Parse the board profile's captured prologue:
/// `midsid u16le, proto u16le, length u16le, body`.
pub fn parse_prologue(raw: &[u8]) -> Result<Vec<PrologueRecord>, String> {
    let mut records = Vec::new();
    let mut off = 0usize;
    while off + 6 <= raw.len() {
        let midsid = u16::from_le_bytes([raw[off], raw[off + 1]]);
        let proto = u16::from_le_bytes([raw[off + 2], raw[off + 3]]);
        let len = u16::from_le_bytes([raw[off + 4], raw[off + 5]]) as usize;
        off += 6;
        let Some(data) = raw.get(off..off + len) else {
            return Err(format!("truncated prologue record at byte {off}"));
        };
        records.push(PrologueRecord {
            midsid,
            proto,
            data: data.to_vec(),
        });
        off += len;
    }
    if off != raw.len() {
        return Err(format!("{} trailing prologue bytes", raw.len() - off));
    }

    // The first extractor included a transport retransmission of 0x7304.
    // Accept that historical file only when the duplicate is the exact known
    // adjacent pair; repetitions elsewhere may be real application traffic.
    if records.get(4).is_some_and(|r| r.midsid == 0x7304)
        && records.get(5).is_some_and(|r| r == &records[4])
    {
        records.remove(5);
    }

    /*
     * Which records a prologue holds is board data, not a constant: a Tegu
     * sends 00e4 0edd 08ad 0d46 7304 09d3, while a komodo sends
     * 00e4 08ad 7304 0d46 17d3 -- no 0edd at all, and 09d3 only after the
     * session is open. So validate the shape and replay what the file says
     * rather than insisting on one board's sequence.
     */
    if records.is_empty() {
        return Err("no records".into());
    }
    for record in &records {
        if record.proto != 2 && record.proto != 3 {
            return Err(format!(
                "prologue {:#06x} has proto {}, expected 2 or 3",
                record.midsid, record.proto
            ));
        }
    }
    Ok(records)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    LinkReset,
    Discovery { sent: u8, responses: u8 },
    SendTimesync,
    WaitTimesync,
    SendServiceOpen,
    WaitServiceOpen,
    Prologue { step: usize },
    Ready,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Event {
    State(&'static str),
    Position(Geodetic),
}

#[derive(Debug, Default)]
pub struct Output {
    pub writes: Vec<Vec<u8>>,
    pub events: Vec<Event>,
}

impl Output {
    fn append(&mut self, mut other: Output) {
        self.writes.append(&mut other.writes);
        self.events.append(&mut other.events);
    }
}

/// One KEPLER application session above an open device node.
pub struct Protocol {
    link: Link,
    phase: Phase,
    prologue: Vec<PrologueRecord>,
    /// The session-open batch to use. Empty means the table compiled into
    /// gnss-betp; otherwise a set a previous session proved on this board.
    session_open: Vec<PrologueRecord>,
    /// What the live session actually sent, for the cache to persist.
    session_open_used: Vec<PrologueRecord>,
    /// Whether this session has produced a position. Only then is the batch
    /// above worth keeping.
    fixed_once: bool,
    seen_records: BTreeMap<u16, (u32, usize)>,
    /// Newest DCXO corrections blob the receiver has handed back, if any.
    dcxo: Option<Vec<u8>>,
    new_records: Vec<(u16, u16, usize)>,
    due: Option<Instant>,
    wanted: bool,
    streaming: bool,
    started_once: bool,
    interval_ms: u32,
    setup_generation: u64,
}

impl Protocol {
    pub fn with_session_open(
        prologue: Vec<PrologueRecord>,
        session_open: Vec<PrologueRecord>,
        interval_ms: u32,
    ) -> Self {
        Self {
            link: Link::new(),
            phase: Phase::LinkReset,
            prologue,
            session_open,
            session_open_used: Vec::new(),
            fixed_once: false,
            seen_records: BTreeMap::new(),
            dcxo: None,
            new_records: Vec::new(),
            due: None,
            wanted: false,
            streaming: false,
            started_once: false,
            interval_ms,
            setup_generation: 0,
        }
    }

    pub fn begin(&mut self) -> Output {
        self.reset_application();
        let Action::Send(bytes) = self.link.open() else {
            unreachable!()
        };
        Output {
            writes: vec![bytes],
            events: vec![Event::State("CHPP reset")],
        }
    }

    pub fn is_ready(&self) -> bool {
        self.phase == Phase::Ready
    }

    /// Changes whenever setup restarts, including a receiver-initiated RESET.
    pub fn setup_generation(&self) -> u64 {
        self.setup_generation
    }

    /// Whether navigation is running, which is when the receiver has any use
    /// for sensor samples.
    pub fn is_streaming(&self) -> bool {
        self.streaming
    }

    pub fn next_deadline(&self) -> Option<Instant> {
        self.due
    }

    /// Change whether at least one NMEA subscriber wants live navigation.
    pub fn set_wanted(&mut self, wanted: bool, now: Instant) -> Output {
        self.wanted = wanted;
        if self.phase != Phase::Ready {
            return Output::default();
        }
        self.navigation_transition(now)
    }

    /// Process one complete CHPP frame.
    pub fn on_frame(&mut self, frame: &ChppOwnedFrame, now: Instant) -> Output {
        if link::attr(frame.packet_code) == link::ATTR_RESET {
            self.reset_application();
        }

        let mut out = Output::default();
        let mut transport_writes = Vec::new();
        for action in self.link.on_frame(&frame.as_frame()) {
            match action {
                Action::Send(bytes) => transport_writes.push(bytes),
                Action::Deliver(datagram) => self.on_datagram(&datagram, now, &mut out),
            }
        }

        // The stock client lets an immediate application request carry the
        // acknowledgement for the response that enabled it. Avoid a second SPI
        // transaction containing only an ACK in that case.
        let follow_up = self.tick(now);
        let has_follow_up = !follow_up.writes.is_empty();
        if has_follow_up {
            transport_writes.retain(|bytes| !is_plain_ack(bytes));
        }
        out.writes.splice(0..0, transport_writes);
        out.append(follow_up);
        out
    }

    /// Run a scheduled prologue transition or a newly possible setup action.
    pub fn tick(&mut self, now: Instant) -> Output {
        let mut out = Output::default();
        if self.due.is_some_and(|due| now < due) {
            return out;
        }

        match self.phase {
            Phase::LinkReset if self.link.state() == State::Open => {
                self.phase = Phase::Discovery {
                    sent: 0,
                    responses: 0,
                };
                out.events.push(Event::State("CHPP open"));
                out.append(self.tick(now));
            }
            Phase::Discovery { sent: _, responses } if responses >= 2 => {
                self.phase = Phase::SendTimesync;
                out.append(self.tick(now));
            }
            Phase::Discovery { sent, responses } if sent < 2 && responses >= sent => {
                if let Some(bytes) = self.send_app(app_request(
                    CHPP_HANDLE_DISCOVERY,
                    CHPP_DISCOVERY_DISCOVER_ALL,
                )) {
                    self.phase = Phase::Discovery {
                        sent: sent + 1,
                        responses,
                    };
                    out.writes.push(bytes);
                }
            }
            Phase::SendTimesync => {
                if let Some(bytes) =
                    self.send_app(app_request(CHPP_HANDLE_TIMESYNC, CHPP_TIMESYNC_GET_TIME))
                {
                    self.phase = Phase::WaitTimesync;
                    out.writes.push(bytes);
                    out.events.push(Event::State("timesync requested"));
                }
            }
            Phase::SendServiceOpen => {
                if let Some(bytes) = self.send_app(app_request(BETP_HANDLE, CHPP_SERVICE_OPEN)) {
                    self.phase = Phase::WaitServiceOpen;
                    out.writes.push(bytes);
                }
            }
            Phase::Prologue { step } if step < self.prologue.len() => {
                let record = &self.prologue[step];
                let batch = [(record.midsid, record.proto, record.data.as_slice())];
                if let Some(bytes) = self.send_app(betp_encode_tx(&batch)) {
                    self.phase = Phase::Prologue { step: step + 1 };
                    self.due = Some(now + PROLOGUE_GAP);
                    out.writes.push(bytes);
                }
            }
            Phase::Prologue { step } if step >= self.prologue.len() => {
                self.phase = Phase::Ready;
                self.due = None;
                out.events.push(Event::State("BETP configured, idle"));
                out.append(self.navigation_transition(now));
            }
            Phase::Ready if self.prologue.is_empty() => {
                self.due = None;
                out.append(self.navigation_transition(now));
            }
            _ => {}
        }
        out
    }

    /// Every record id the receiver has sent, with its count and last size.
    /// The daemon only acts on the geodetic record, so without this there is
    /// no way to know what else is on offer.
    pub fn record_census(&self) -> &BTreeMap<u16, (u32, usize)> {
        &self.seen_records
    }

    /// The crystal calibration the receiver last handed back, taken once.
    ///
    /// The receiver refines its DCXO corrections while it runs and offers the
    /// result unprompted. Keeping it and giving it back at the next session
    /// start is what lets acquisition search a narrow frequency window
    /// instead of a cold one; stock does the same through
    /// `cm_dcxo_corrections.bin`. The payload is opaque to us -- it is
    /// carried, not interpreted.
    pub fn take_dcxo(&mut self) -> Option<Vec<u8>> {
        self.dcxo.take()
    }

    /// Record ids seen for the first time since the last call.
    pub fn take_new_records(&mut self) -> Vec<(u16, u16, usize)> {
        std::mem::take(&mut self.new_records)
    }

    /// Whether a position has been decoded in this session.
    pub fn has_fixed(&self) -> bool {
        self.fixed_once
    }

    /// The session-open batch this session sent, once navigation has started.
    /// Empty before that. The caller persists it after a fix.
    pub fn session_open_used(&self) -> &[PrologueRecord] {
        &self.session_open_used
    }

    /// Best-effort navigation stop used for the last subscriber and shutdown.
    pub fn stop(&mut self, now: Instant) -> Output {
        self.wanted = false;
        self.navigation_transition(now)
    }

    fn reset_application(&mut self) {
        self.phase = Phase::LinkReset;
        self.due = None;
        self.streaming = false;
        self.started_once = false;
        self.setup_generation = self.setup_generation.wrapping_add(1);
    }

    /// Send one application record on the open BETP service.
    ///
    /// Used for the sensor feed, which is not part of the session handshake:
    /// it only makes sense once navigation is running, and it must share the
    /// link's sequence numbering rather than write to the device behind it.
    pub fn send_record(&mut self, midsid: u16, proto: u16, data: &[u8]) -> Output {
        let mut out = Output::default();
        if !self.streaming {
            return out;
        }
        if let Some(bytes) = self.send_app(betp_encode_tx(&[(midsid, proto, data)])) {
            out.writes.push(bytes);
        }
        out
    }

    fn send_app(&mut self, datagram: Vec<u8>) -> Option<Vec<u8>> {
        match self.link.send(&datagram)? {
            Action::Send(bytes) => Some(bytes),
            Action::Deliver(_) => unreachable!("Link::send cannot deliver"),
        }
    }

    fn navigation_transition(&mut self, _now: Instant) -> Output {
        let mut out = Output::default();
        if self.wanted && !self.streaming {
            let datagram = if self.started_once {
                let pos = pos_req_bytes(self.interval_ms);
                betp_encode_tx(&[(MIDSID_POS_REQ, 2, &pos)])
            } else {
                /*
                 * Opening a session: send the batch a previous session proved
                 * on this board if one was handed to us, otherwise the table
                 * compiled in. POS_REQ carries the live period either way, so
                 * a cached batch does not pin the rate it was recorded at.
                 * Keep what went out, so a fix can persist it.
                 */
                let records: Vec<(u16, u16, Vec<u8>)> = if self.session_open.is_empty() {
                    session_open_records(self.interval_ms)
                } else {
                    let pos = pos_req_bytes(self.interval_ms);
                    self.session_open
                        .iter()
                        .map(|r| {
                            let data = if r.midsid == MIDSID_POS_REQ {
                                pos.to_vec()
                            } else {
                                r.data.clone()
                            };
                            (r.midsid, r.proto, data)
                        })
                        .collect()
                };
                self.session_open_used = records
                    .iter()
                    .map(|(midsid, proto, data)| PrologueRecord {
                        midsid: *midsid,
                        proto: *proto,
                        data: data.clone(),
                    })
                    .collect();
                let batch: Vec<(u16, u16, &[u8])> = records
                    .iter()
                    .map(|(m, p, d)| (*m, *p, d.as_slice()))
                    .collect();
                betp_encode_tx(&batch)
            };
            if let Some(bytes) = self.send_app(datagram) {
                self.started_once = true;
                self.streaming = true;
                out.writes.push(bytes);
                out.events.push(Event::State("navigation started"));
            }
        } else if !self.wanted && self.streaming {
            let stop = pos_req_bytes(0);
            if let Some(bytes) = self.send_app(betp_encode_tx(&[(MIDSID_POS_REQ, 2, &stop)])) {
                self.streaming = false;
                out.writes.push(bytes);
                out.events.push(Event::State("navigation stopped"));
            }
        }
        out
    }

    fn on_datagram(&mut self, datagram: &[u8], now: Instant, out: &mut Output) {
        let Some((app, inner)) = app_header(datagram) else {
            return;
        };
        match self.phase {
            Phase::Discovery { sent, responses }
                if app.handle == CHPP_HANDLE_DISCOVERY
                    && app.msg_type == 1
                    && app.error == 0
                    && app.command == CHPP_DISCOVERY_DISCOVER_ALL =>
            {
                self.phase = Phase::Discovery {
                    sent,
                    responses: responses.saturating_add(1),
                };
            }
            Phase::WaitTimesync
                if app.handle == CHPP_HANDLE_TIMESYNC
                    && app.msg_type == 1
                    && app.error == 0
                    && app.command == CHPP_TIMESYNC_GET_TIME =>
            {
                self.phase = Phase::SendServiceOpen;
                out.events.push(Event::State("timesync complete"));
            }
            Phase::WaitServiceOpen
                if app.handle == BETP_HANDLE
                    && app.msg_type == 1
                    && app.command == CHPP_SERVICE_OPEN
                    && app.error == 0 =>
            {
                /*
                 * The prologue is a replay of what stock sends here, and stock
                 * rebuilds it from gps.cfg every session -- nothing about it
                 * persists, so a board without a captured file is not a board
                 * that cannot run. Skip straight to navigation when there is
                 * none; the receiver opens its service and streams either way.
                 */
                self.phase = if self.prologue.is_empty() {
                    Phase::Ready
                } else {
                    Phase::Prologue { step: 0 }
                };
                self.due = Some(now);
                out.events.push(Event::State("BETP service open"));
            }
            _ => {}
        }

        if app.handle == BETP_HANDLE && app.command == BETP_CMD_RX {
            for record in betp_records(inner) {
                let entry = self
                    .seen_records
                    .entry(record.midsid)
                    .or_insert((0, record.data.len()));
                entry.0 += 1;
                entry.1 = record.data.len();
                if entry.0 == 1 {
                    self.new_records
                        .push((record.midsid, record.proto, record.data.len()));
                }
                if record.midsid == MIDSID_DCXO_CORRECTIONS {
                    self.dcxo = Some(record.data.to_vec());
                }
                if record.midsid == MIDSID_GEODETIC {
                    if let Some(position) = Geodetic::parse(record.data) {
                        self.fixed_once = true;
                        out.events.push(Event::Position(position));
                    }
                }
            }
        }
    }
}

/// Pause between prologue records. Stock's own gaps run from tens of
/// milliseconds to seconds, but the long ones are it doing unrelated work
/// rather than the receiver needing the time, so one modest gap per record is
/// enough to keep them in separate datagrams and in order.
const PROLOGUE_GAP: Duration = Duration::from_millis(250);

fn is_plain_ack(bytes: &[u8]) -> bool {
    chpp_frames(bytes).next().is_some_and(|frame| {
        frame.payload.is_empty()
            && link::attr(frame.packet_code) == link::ATTR_NONE
            && link::err(frame.packet_code) == link::ERR_NONE
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnss_betp::{app_header, betp_records_tx, chpp_encode, ChppFrame, SESSION_OPEN};

    fn prologue() -> Vec<PrologueRecord> {
        [0x00e4, 0x0edd, 0x08ad, 0x0d46, 0x7304, 0x09d3]
            .into_iter()
            .enumerate()
            .map(|(i, midsid)| PrologueRecord {
                midsid,
                proto: if i == 4 { 3 } else { 2 },
                data: vec![i as u8],
            })
            .collect()
    }

    fn owned(seq: u8, ack_seq: u8, code: u8, payload: Vec<u8>) -> ChppOwnedFrame {
        ChppOwnedFrame {
            flags: 0,
            packet_code: code,
            ack_seq,
            seq,
            payload,
        }
    }

    fn response(handle: u8, command: u16) -> Vec<u8> {
        let mut bytes = vec![handle, 1, 0, 0];
        bytes.extend_from_slice(&command.to_le_bytes());
        bytes
    }

    fn app_of_write(bytes: &[u8]) -> (gnss_betp::AppHeader, Vec<u8>) {
        let frame = chpp_frames(bytes).next().unwrap();
        let (app, inner) = app_header(frame.payload).unwrap();
        (app, inner.to_vec())
    }

    #[test]
    fn a_cached_batch_opens_the_session_and_carries_the_live_period() {
        // What a previous run recorded, with a stale period baked into POS_REQ.
        let cached = vec![
            PrologueRecord {
                midsid: 0xff84,
                proto: 2,
                data: vec![0x00],
            },
            PrologueRecord {
                midsid: MIDSID_POS_REQ,
                proto: 2,
                data: pos_req_bytes(9999).to_vec(),
            },
        ];
        let now = Instant::now();
        let mut p = Protocol::with_session_open(Vec::new(), cached.clone(), 1000);
        p.set_wanted(true, now);
        p.begin();
        p.on_frame(&owned(0, 1, link::ATTR_RESET_ACK, vec![]), now);
        for seq in 1..=2 {
            p.on_frame(
                &owned(
                    seq,
                    seq + 1,
                    0,
                    response(CHPP_HANDLE_DISCOVERY, CHPP_DISCOVERY_DISCOVER_ALL),
                ),
                now,
            );
        }
        p.on_frame(
            &owned(
                3,
                4,
                0,
                response(CHPP_HANDLE_TIMESYNC, CHPP_TIMESYNC_GET_TIME),
            ),
            now,
        );
        p.on_frame(&owned(4, 5, 0, response(BETP_HANDLE, CHPP_SERVICE_OPEN)), now);

        let sent = p.session_open_used();
        assert!(!sent.is_empty(), "the session should have opened");
        assert_eq!(
            sent.iter().map(|r| r.midsid).collect::<Vec<_>>(),
            cached.iter().map(|r| r.midsid).collect::<Vec<_>>(),
            "the cached records are what gets sent, not the built-in table"
        );
        let pos = sent.iter().find(|r| r.midsid == MIDSID_POS_REQ).unwrap();
        assert_eq!(
            pos.data,
            pos_req_bytes(1000).to_vec(),
            "POS_REQ must carry the live period, not the recorded one"
        );
        assert!(
            !p.has_fixed(),
            "nothing is worth caching until a position arrives"
        );
    }

    #[test]
    fn an_encoded_batch_reads_back_identically() {
        let records = prologue();
        assert_eq!(parse_prologue(&encode_prologue(&records)).unwrap(), records);
        assert!(encode_prologue(&[]).is_empty());
    }

    #[test]
    fn parser_round_trips_a_profile_and_rejects_a_malformed_one() {
        let mut raw = Vec::new();
        for record in prologue() {
            raw.extend_from_slice(&record.midsid.to_le_bytes());
            raw.extend_from_slice(&record.proto.to_le_bytes());
            raw.extend_from_slice(&(record.data.len() as u16).to_le_bytes());
            raw.extend_from_slice(&record.data);
        }
        assert_eq!(parse_prologue(&raw).unwrap(), prologue());

        // A different board sends a different sequence, and that is data
        // rather than an error: komodo has no 0x0edd and only five records.
        let komodo: Vec<u8> = [
            (0x00e4u16, 2u16, 4usize),
            (0x08ad, 2, 3),
            (0x7304, 3, 1),
            (0x0d46, 2, 2),
            (0x17d3, 2, 1),
        ]
        .iter()
        .flat_map(|&(midsid, proto, len)| {
            let mut r = Vec::new();
            r.extend_from_slice(&midsid.to_le_bytes());
            r.extend_from_slice(&proto.to_le_bytes());
            r.extend_from_slice(&(len as u16).to_le_bytes());
            r.extend(std::iter::repeat_n(0u8, len));
            r
        })
        .collect();
        assert_eq!(parse_prologue(&komodo).unwrap().len(), 5);

        // Structure still has to hold.
        assert!(parse_prologue(&raw[..raw.len() - 1])
            .unwrap_err()
            .contains("truncated"));
        let mut bad_proto = raw.clone();
        bad_proto[2] = 9;
        assert!(parse_prologue(&bad_proto).unwrap_err().contains("proto"));
    }

    #[test]
    fn setup_error_responses_do_not_advance_the_session() {
        let now = Instant::now();
        let mut protocol = Protocol::with_session_open(prologue(), Vec::new(), 1_000);
        let mut out = Output::default();

        protocol.phase = Phase::Discovery {
            sent: 1,
            responses: 0,
        };
        let mut error = response(CHPP_HANDLE_DISCOVERY, CHPP_DISCOVERY_DISCOVER_ALL);
        error[3] = 1;
        protocol.on_datagram(&error, now, &mut out);
        assert_eq!(
            protocol.phase,
            Phase::Discovery {
                sent: 1,
                responses: 0
            }
        );

        protocol.phase = Phase::WaitTimesync;
        let mut error = response(CHPP_HANDLE_TIMESYNC, CHPP_TIMESYNC_GET_TIME);
        error[3] = 1;
        protocol.on_datagram(&error, now, &mut out);
        assert_eq!(protocol.phase, Phase::WaitTimesync);
    }

    #[test]
    fn setup_then_first_last_and_next_subscriber_use_the_right_messages() {
        let now = Instant::now();
        let mut protocol = Protocol::with_session_open(prologue(), Vec::new(), 1_000);
        let begin = protocol.begin();
        assert_eq!(
            link::attr(chpp_frames(&begin.writes[0]).next().unwrap().packet_code),
            link::ATTR_RESET
        );

        // RESET_ACK opens the link and immediately sends discovery #1.
        let out = protocol.on_frame(&owned(0, 1, link::ATTR_RESET_ACK, vec![]), now);
        assert_eq!(app_of_write(&out.writes[0]).0.handle, CHPP_HANDLE_DISCOVERY);

        // Each discovery response advances directly to the next request.
        let out = protocol.on_frame(
            &owned(
                1,
                2,
                0,
                response(CHPP_HANDLE_DISCOVERY, CHPP_DISCOVERY_DISCOVER_ALL),
            ),
            now,
        );
        assert_eq!(app_of_write(&out.writes[0]).0.handle, CHPP_HANDLE_DISCOVERY);
        let out = protocol.on_frame(
            &owned(
                2,
                3,
                0,
                response(CHPP_HANDLE_DISCOVERY, CHPP_DISCOVERY_DISCOVER_ALL),
            ),
            now,
        );
        assert_eq!(app_of_write(&out.writes[0]).0.handle, CHPP_HANDLE_TIMESYNC);

        let out = protocol.on_frame(
            &owned(
                3,
                4,
                0,
                response(CHPP_HANDLE_TIMESYNC, CHPP_TIMESYNC_GET_TIME),
            ),
            now,
        );
        assert_eq!(app_of_write(&out.writes[0]).0.command, CHPP_SERVICE_OPEN);
        let out = protocol.on_frame(
            &owned(4, 5, 0, response(BETP_HANDLE, CHPP_SERVICE_OPEN)),
            now,
        );
        assert_eq!(
            betp_records_tx(&app_of_write(&out.writes[0]).1)[0].midsid,
            0x00e4
        );

        // One datagram per record, then the transition to Ready. The first
        // record went out above, so step the rest.
        let mut at = now + PROLOGUE_GAP;
        for _ in 1..prologue().len() {
            let out = protocol.tick(at);
            assert_eq!(out.writes.len(), 1);
            at += PROLOGUE_GAP;
        }
        assert!(protocol.tick(at).writes.is_empty());
        assert!(protocol.is_ready());
        assert!(!protocol.is_streaming());

        // First subscriber gets the complete five-record opening batch.
        let out = protocol.set_wanted(true, at);
        let (_, inner) = app_of_write(&out.writes[0]);
        let records = betp_records_tx(&inner);
        assert_eq!(
            records.iter().map(|r| r.midsid).collect::<Vec<_>>(),
            SESSION_OPEN.iter().map(|r| r.0).collect::<Vec<_>>()
        );
        assert_eq!(
            u32::from_le_bytes(records[2].data[..4].try_into().unwrap()),
            1_000
        );
        assert!(protocol.is_streaming());

        // Last subscriber stops with POS_REQ(tbf=0), and the next first
        // subscriber restarts with POS_REQ alone rather than replaying config.
        let out = protocol.set_wanted(false, at);
        let (_, inner) = app_of_write(&out.writes[0]);
        let records = betp_records_tx(&inner);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].midsid, MIDSID_POS_REQ);
        assert_eq!(
            u32::from_le_bytes(records[0].data[..4].try_into().unwrap()),
            0
        );
        assert!(!protocol.is_streaming());

        let out = protocol.set_wanted(true, at);
        let (_, inner) = app_of_write(&out.writes[0]);
        let records = betp_records_tx(&inner);
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].midsid, MIDSID_POS_REQ);
        assert_eq!(
            u32::from_le_bytes(records[0].data[..4].try_into().unwrap()),
            1_000
        );
    }

    #[test]
    fn receiver_reset_clears_application_state_but_keeps_demand() {
        let mut protocol = Protocol::with_session_open(prologue(), Vec::new(), 1_000);
        protocol.wanted = true;
        protocol.streaming = true;
        protocol.started_once = true;
        protocol.phase = Phase::Ready;
        let generation = protocol.setup_generation();

        let reset = owned(
            0,
            0,
            link::ATTR_RESET,
            vec![1, 0, 0, 0, 0, 5, 1, 0, 0xe8, 3],
        );
        let out = protocol.on_frame(&reset, Instant::now());
        assert_eq!(
            link::attr(chpp_frames(&out.writes[0]).next().unwrap().packet_code),
            link::ATTR_RESET_ACK
        );
        assert!(!protocol.streaming);
        assert!(!protocol.started_once);
        assert_eq!(protocol.phase, Phase::LinkReset);
        assert_eq!(protocol.setup_generation(), generation.wrapping_add(1));
        assert!(protocol.wanted, "a connected client still wants navigation");
    }

    #[test]
    fn test_frame_helper_produces_valid_crc() {
        let raw = chpp_encode(&ChppFrame {
            flags: 0,
            packet_code: 0,
            ack_seq: 0,
            seq: 1,
            payload: b"x",
        });
        assert_eq!(chpp_frames(&raw).count(), 1);
    }
}
