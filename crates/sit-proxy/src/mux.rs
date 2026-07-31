// SPDX-License-Identifier: GPL-2.0-or-later
//
//! Per-port multiplexing state: token rewriting, the client registry and the
//! indication-filter union.
//!
//! Pure -- it owns no file descriptor and does no I/O -- so every routing rule
//! here is unit-testable without a modem, which matters because the distro
//! build runs `cargo test` with no device attached.
//!
//! The proxy is deliberately dumb: it routes on the 8-byte header and never
//! looks at a payload. There is exactly one exception, and it is forced by the
//! protocol -- see [`Mux::on_request`] and `SET_INDICATION_FILTER`.

use std::collections::HashMap;

use samsung_sit::{msg_id, msg_type, HEADER_SIZE};

/// Offset of the low half of the CP's token. The CP's real token is a `u32` at
/// `@6`, but every observed request and response leaves `@8..9` zero (checked
/// across the whole capture corpus), and both ModemManager and the codec model
/// only this low half -- so rewriting two bytes is enough and assumes nothing
/// about whether the CP echoes the high half.
const TOKEN_OFFSET: usize = 6;

/// Offset of the `SET_INDICATION_FILTER` mask: past the 8-byte header and the
/// four body bytes the builder reserves (`build_set_indication_filter` writes
/// the `u32` at body `+4`).
const FILTER_MASK_OFFSET: usize = 12;

/// Smallest `SET_INDICATION_FILTER` frame we will rewrite.
const FILTER_FRAME_LEN: usize = FILTER_MASK_OFFSET + 4;

/// Cap on tracked in-flight requests, across all clients on one port. A client
/// that dies mid-request, or a CP that never answers, would otherwise leak an
/// entry forever; past this we evict the oldest, which is the one least likely
/// to still be waited on.
const MAX_INFLIGHT: usize = 4096;

/// Identifies one connected client for the lifetime of its connection.
pub type ClientId = u64;

/// A request we forwarded and are still waiting on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InFlight {
    client: ClientId,
    /// The token the client used, restored on the way back.
    client_token: u16,
    /// Monotonic insertion order, for eviction.
    seq: u64,
}

/// One connected client.
#[derive(Debug, Clone)]
pub struct Client {
    pub id: ClientId,
    /// Human label for the trace log, from `SO_PEERCRED` (see `peer_label`).
    pub label: String,
    /// The last indication mask this client asked for, if any.
    filter: Option<u32>,
}

/// Why a client's frame could not be forwarded.
#[derive(Debug, PartialEq, Eq)]
pub enum MuxError {
    /// Shorter than the 8-byte header.
    Short,
    /// Not a request. Clients may only send requests; responses and
    /// indications come from the CP.
    NotARequest(u8),
    /// The token space is exhausted -- 65535 requests in flight at once.
    NoToken,
}

impl std::fmt::Display for MuxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MuxError::Short => write!(f, "frame shorter than a SIT header"),
            MuxError::NotARequest(t) => write!(f, "client sent message type {t}, expected a request"),
            MuxError::NoToken => write!(f, "SIT token space exhausted"),
        }
    }
}

/// The routing table for one SIT port.
#[derive(Debug, Default)]
pub struct Mux {
    clients: Vec<Client>,
    inflight: HashMap<u16, InFlight>,
    next_token: u16,
    seq: u64,
}

impl Mux {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn add_client(&mut self, id: ClientId, label: String) {
        self.clients.push(Client {
            id,
            label,
            filter: None,
        });
    }

    /// Drop a client and everything it was waiting on, so a disconnect during a
    /// pending request cannot strand a table entry or misroute the late reply.
    pub fn remove_client(&mut self, id: ClientId) {
        self.clients.retain(|c| c.id != id);
        self.inflight.retain(|_, f| f.client != id);
    }

    pub fn label_of(&self, id: ClientId) -> &str {
        self.clients
            .iter()
            .find(|c| c.id == id)
            .map(|c| c.label.as_str())
            .unwrap_or("?")
    }

    /// Rewrite a client's request for the wire.
    ///
    /// The returned frame carries a proxy-allocated token; the client's own
    /// token is remembered and restored by [`Mux::on_response`].
    ///
    /// `SET_INDICATION_FILTER` is the one message whose body we touch, and we
    /// have no choice: the mask is CP-global state, so a client asking for a
    /// narrow set of indications would otherwise silence every other client.
    /// We record what this client wants and send the union of all of them.
    pub fn on_request(&mut self, client: ClientId, frame: &[u8]) -> Result<Vec<u8>, MuxError> {
        if frame.len() < HEADER_SIZE {
            return Err(MuxError::Short);
        }
        if frame[0] != msg_type::REQUEST {
            return Err(MuxError::NotARequest(frame[0]));
        }

        let client_token = u16::from_le_bytes([frame[TOKEN_OFFSET], frame[TOKEN_OFFSET + 1]]);
        let proxy_token = self.alloc_token()?;
        self.evict_if_full();
        self.seq += 1;
        self.inflight.insert(
            proxy_token,
            InFlight {
                client,
                client_token,
                seq: self.seq,
            },
        );

        let mut out = frame.to_vec();
        out[TOKEN_OFFSET..TOKEN_OFFSET + 2].copy_from_slice(&proxy_token.to_le_bytes());

        let id = u16::from_le_bytes([frame[2], frame[3]]);
        if id == msg_id::SET_INDICATION_FILTER && out.len() >= FILTER_FRAME_LEN {
            let asked = u32::from_le_bytes([
                out[FILTER_MASK_OFFSET],
                out[FILTER_MASK_OFFSET + 1],
                out[FILTER_MASK_OFFSET + 2],
                out[FILTER_MASK_OFFSET + 3],
            ]);
            if let Some(c) = self.clients.iter_mut().find(|c| c.id == client) {
                c.filter = Some(asked);
            }
            let union = self.filter_union().unwrap_or(asked);
            out[FILTER_MASK_OFFSET..FILTER_MASK_OFFSET + 4].copy_from_slice(&union.to_le_bytes());
        }

        Ok(out)
    }

    /// Map a CP response back to the client that asked, restoring its token.
    ///
    /// `None` means nobody is waiting on it -- a reply to a request whose
    /// client has since disconnected, or a duplicate. Dropping it is correct:
    /// ModemManager fails whatever command is queued when it sees a response it
    /// did not ask for, so leaking a stray frame to it is worse than silence.
    pub fn on_response(&mut self, frame: &[u8]) -> Option<(ClientId, Vec<u8>)> {
        if frame.len() < HEADER_SIZE {
            return None;
        }
        let proxy_token = u16::from_le_bytes([frame[TOKEN_OFFSET], frame[TOKEN_OFFSET + 1]]);
        let entry = self.inflight.remove(&proxy_token)?;

        let mut out = frame.to_vec();
        out[TOKEN_OFFSET..TOKEN_OFFSET + 2].copy_from_slice(&entry.client_token.to_le_bytes());
        Some((entry.client, out))
    }

    /// Forget a request we could not put on the wire, so a write that failed
    /// does not hold a token until the table wraps.
    pub fn cancel(&mut self, proxy_token: u16) {
        self.inflight.remove(&proxy_token);
    }

    /// Every request currently in flight is unanswerable -- the CP restarted.
    /// Callers drop the device fd at the same time.
    pub fn reset_inflight(&mut self) {
        self.inflight.clear();
    }

    /// The OR of every mask any client has asked for, or `None` if none has --
    /// in which case the CP keeps whatever default it booted with.
    pub fn filter_union(&self) -> Option<u32> {
        self.clients
            .iter()
            .filter_map(|c| c.filter)
            .reduce(|a, b| a | b)
    }

    /// Next free proxy token, skipping 0 (which the CP uses for indications).
    fn alloc_token(&mut self) -> Result<u16, MuxError> {
        for _ in 0..=u16::MAX {
            self.next_token = self.next_token.wrapping_add(1);
            if self.next_token == 0 {
                self.next_token = 1;
            }
            if !self.inflight.contains_key(&self.next_token) {
                return Ok(self.next_token);
            }
        }
        Err(MuxError::NoToken)
    }

    fn evict_if_full(&mut self) {
        if self.inflight.len() < MAX_INFLIGHT {
            return;
        }
        if let Some(&oldest) = self
            .inflight
            .iter()
            .min_by_key(|(_, f)| f.seq)
            .map(|(t, _)| t)
        {
            self.inflight.remove(&oldest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal frame of `kind` with `id` and `token`, padded to `len`.
    fn frame(kind: u8, id: u16, token: u16, len: usize) -> Vec<u8> {
        let mut f = vec![0u8; len.max(HEADER_SIZE)];
        f[0] = kind;
        f[2..4].copy_from_slice(&id.to_le_bytes());
        let total = f.len() as u16;
        f[4..6].copy_from_slice(&total.to_le_bytes());
        f[6..8].copy_from_slice(&token.to_le_bytes());
        f
    }

    fn mux_with(n: u64) -> Mux {
        let mut m = Mux::new();
        for i in 0..n {
            m.add_client(i, format!("client{i}"));
        }
        m
    }

    #[test]
    fn request_gets_a_proxy_token_and_the_response_gets_it_back() {
        let mut m = mux_with(1);
        let req = frame(msg_type::REQUEST, msg_id::GET_RADIO_POWER, 0x1234, 12);

        let wire = m.on_request(0, &req).unwrap();
        let on_wire = u16::from_le_bytes([wire[6], wire[7]]);
        assert_ne!(on_wire, 0, "0 is reserved for indications");

        // Everything except the token is passed through untouched.
        assert_eq!(&wire[..6], &req[..6]);
        assert_eq!(&wire[8..], &req[8..]);

        let resp = frame(msg_type::RESPONSE, msg_id::GET_RADIO_POWER, on_wire, 16);
        let (client, back) = m.on_response(&resp).unwrap();
        assert_eq!(client, 0);
        assert_eq!(u16::from_le_bytes([back[6], back[7]]), 0x1234);
    }

    #[test]
    fn two_clients_reusing_one_token_do_not_cross() {
        let mut m = mux_with(2);
        // Both pick token 1 -- the case a shared port cannot survive without a
        // rewrite, since MM asserts on a response whose token it did not send.
        let a = m.on_request(0, &frame(msg_type::REQUEST, 0x0801, 1, 12)).unwrap();
        let b = m.on_request(1, &frame(msg_type::REQUEST, 0x0801, 1, 12)).unwrap();
        let ta = u16::from_le_bytes([a[6], a[7]]);
        let tb = u16::from_le_bytes([b[6], b[7]]);
        assert_ne!(ta, tb);

        let (client, back) = m
            .on_response(&frame(msg_type::RESPONSE, 0x0801, tb, 16))
            .unwrap();
        assert_eq!(client, 1, "must reach the client that asked");
        assert_eq!(u16::from_le_bytes([back[6], back[7]]), 1);
    }

    #[test]
    fn a_response_is_delivered_once() {
        let mut m = mux_with(1);
        let wire = m.on_request(0, &frame(msg_type::REQUEST, 0x0801, 7, 12)).unwrap();
        let t = u16::from_le_bytes([wire[6], wire[7]]);
        let resp = frame(msg_type::RESPONSE, 0x0801, t, 16);
        assert!(m.on_response(&resp).is_some());
        assert!(m.on_response(&resp).is_none(), "no duplicate delivery");
    }

    #[test]
    fn token_allocation_skips_live_entries_when_it_wraps() {
        let mut m = mux_with(1);
        m.next_token = u16::MAX - 1;
        let mut seen = Vec::new();
        for _ in 0..4 {
            let w = m.on_request(0, &frame(msg_type::REQUEST, 0x0801, 1, 12)).unwrap();
            seen.push(u16::from_le_bytes([w[6], w[7]]));
        }
        assert!(!seen.contains(&0), "0 is never handed out: {seen:?}");
        let mut sorted = seen.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), seen.len(), "no reuse while in flight: {seen:?}");
    }

    #[test]
    fn a_disconnect_drops_that_clients_pending_requests() {
        let mut m = mux_with(2);
        let a = m.on_request(0, &frame(msg_type::REQUEST, 0x0801, 5, 12)).unwrap();
        let b = m.on_request(1, &frame(msg_type::REQUEST, 0x0801, 6, 12)).unwrap();
        let ta = u16::from_le_bytes([a[6], a[7]]);
        let tb = u16::from_le_bytes([b[6], b[7]]);

        m.remove_client(0);
        assert!(m.on_response(&frame(msg_type::RESPONSE, 0x0801, ta, 16)).is_none());
        assert!(m.on_response(&frame(msg_type::RESPONSE, 0x0801, tb, 16)).is_some());
    }

    #[test]
    fn clients_may_not_inject_responses_or_indications() {
        let mut m = mux_with(1);
        assert_eq!(
            m.on_request(0, &frame(msg_type::RESPONSE, 0x0801, 1, 16)),
            Err(MuxError::NotARequest(msg_type::RESPONSE))
        );
        assert_eq!(
            m.on_request(0, &frame(msg_type::INDICATION, 0x0906, 0, 16)),
            Err(MuxError::NotARequest(msg_type::INDICATION))
        );
        assert_eq!(m.on_request(0, &[0u8; 4]), Err(MuxError::Short));
    }

    /// Build a SET_INDICATION_FILTER request carrying `mask`.
    fn filter_req(token: u16, mask: u32) -> Vec<u8> {
        let mut f = frame(
            msg_type::REQUEST,
            msg_id::SET_INDICATION_FILTER,
            token,
            FILTER_FRAME_LEN,
        );
        f[FILTER_MASK_OFFSET..FILTER_MASK_OFFSET + 4].copy_from_slice(&mask.to_le_bytes());
        f
    }

    fn mask_of(frame: &[u8]) -> u32 {
        u32::from_le_bytes([
            frame[FILTER_MASK_OFFSET],
            frame[FILTER_MASK_OFFSET + 1],
            frame[FILTER_MASK_OFFSET + 2],
            frame[FILTER_MASK_OFFSET + 3],
        ])
    }

    #[test]
    fn indication_filters_are_unioned_not_overwritten() {
        let mut m = mux_with(2);

        let a = m.on_request(0, &filter_req(1, 0b0001)).unwrap();
        assert_eq!(mask_of(&a), 0b0001);

        // The second client wants a different bit. If we forwarded its mask
        // verbatim the first client would go deaf.
        let b = m.on_request(1, &filter_req(2, 0b0100)).unwrap();
        assert_eq!(mask_of(&b), 0b0101);
        assert_eq!(m.filter_union(), Some(0b0101));

        // A client narrowing its own request still cannot narrow the other's.
        let c = m.on_request(1, &filter_req(3, 0b0000)).unwrap();
        assert_eq!(mask_of(&c), 0b0001);
    }

    #[test]
    fn a_departed_client_stops_holding_the_filter_open() {
        let mut m = mux_with(2);
        m.on_request(0, &filter_req(1, 0b0001)).unwrap();
        m.on_request(1, &filter_req(2, 0b0100)).unwrap();
        m.remove_client(1);
        assert_eq!(m.filter_union(), Some(0b0001));
    }

    #[test]
    fn a_truncated_filter_request_is_forwarded_untouched() {
        // Short enough that the mask is not there to read; route it, do not
        // guess at the body.
        let mut m = mux_with(1);
        let short = frame(msg_type::REQUEST, msg_id::SET_INDICATION_FILTER, 1, 10);
        let out = m.on_request(0, &short).unwrap();
        assert_eq!(out.len(), short.len());
        assert_eq!(m.filter_union(), None);
    }

    #[test]
    fn the_inflight_table_is_bounded() {
        let mut m = mux_with(1);
        for _ in 0..MAX_INFLIGHT + 64 {
            m.on_request(0, &frame(msg_type::REQUEST, 0x0801, 1, 12)).unwrap();
        }
        assert!(m.inflight.len() <= MAX_INFLIGHT);
    }
}
