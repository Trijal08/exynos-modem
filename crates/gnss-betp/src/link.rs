//! The CHPP transport link: reset handshake, sequence numbers, acknowledgement.
//!
//! Deliberately a pure state machine -- events in, actions out, no I/O and no
//! clock -- because this is the fiddliest part of making the receiver stream
//! and it is far better exercised against captured frame sequences than
//! against hardware. The daemon owns the file descriptor and the timer and
//! feeds this.
//!
//! Semantics are upstream CHRE's (`chpp/include/chpp/transport.h`), confirmed
//! against the 2026-08-10 capture, which contains exactly one `RESET` from the
//! host and one `RESET_ACK` back:
//!
//! * `packetCode` is a nibble pair: high = attribute (0 none, 1 reset,
//!   2 reset-ack, 3/4 loopback), low = error code (5 = out-of-order, which the
//!   capture shows roughly a hundred of in each direction -- retransmission is
//!   normal traffic here, not an exception path).
//! * `seq` numbers payload-bearing packets; `ackSeq` is the *next expected*
//!   sequence number, so it acknowledges everything before it.
//! * `flags` bit 0 marks a datagram that continues in the next packet.

use crate::{chpp_encode, ChppFrame, CHPP_FLAG_UNFINISHED};

/// `packetCode` attribute nibble.
pub const ATTR_NONE: u8 = 0x00;
pub const ATTR_RESET: u8 = 0x10;
pub const ATTR_RESET_ACK: u8 = 0x20;

/// Transport configuration carried by RESET in the stock conversation.
///
/// The receiver echoes these ten bytes in RESET_ACK. Sending a header-only
/// RESET is not equivalent: KEPLER answers it with its own RESET packets and
/// does not settle the link promptly.
const RESET_CONFIG: [u8; 10] = [1, 0, 0, 0, 0, 5, 1, 0, 0xe8, 0x03];

/// `packetCode` error nibble.
pub const ERR_NONE: u8 = 0x0;
pub const ERR_ORDER: u8 = 0x5;

pub fn attr(code: u8) -> u8 {
    code & 0xF0
}
pub fn err(code: u8) -> u8 {
    code & 0x0F
}

/// What the link wants the caller to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Write these bytes to the device.
    Send(Vec<u8>),
    /// A complete application datagram arrived.
    Deliver(Vec<u8>),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// Nothing sent yet.
    Closed,
    /// A reset handshake is in progress.
    Resetting,
    /// Handshake complete; datagrams may flow.
    Open,
}

/// The link half of CHPP.
#[derive(Debug)]
pub struct Link {
    state: State,
    /// Sequence number of the next packet we send.
    tx_seq: u8,
    /// Next sequence number we expect from the device.
    rx_seq: u8,
    /// We answered a device RESET with RESET_ACK and await its bare ACK.
    reset_ack_pending: bool,
    /// Partial datagram accumulated across unfinished packets.
    rx_acc: Vec<u8>,
}

impl Default for Link {
    fn default() -> Self {
        Self::new()
    }
}

impl Link {
    pub fn new() -> Link {
        Link {
            state: State::Closed,
            tx_seq: 0,
            rx_seq: 0,
            reset_ack_pending: false,
            rx_acc: Vec::new(),
        }
    }

    pub fn state(&self) -> State {
        self.state
    }

    fn frame(&self, flags: u8, code: u8, payload: &[u8]) -> Vec<u8> {
        self.frame_with_seq(flags, code, self.tx_seq, payload)
    }

    fn frame_with_seq(&self, flags: u8, code: u8, seq: u8, payload: &[u8]) -> Vec<u8> {
        chpp_encode(&ChppFrame {
            flags,
            packet_code: code,
            // Every packet we send carries the current expectation, so an
            // acknowledgement rides along with ordinary traffic.
            ack_seq: self.rx_seq,
            seq,
            payload,
        })
    }

    fn empty_frame(&self, code: u8) -> Vec<u8> {
        // Empty transport packets do not consume the payload sequence space.
        // The stock GNSS client leaves seq at zero on its bare ACKs.
        self.frame_with_seq(0, code, 0, &[])
    }

    /// Open the link: send `RESET` and wait for `RESET_ACK`.
    pub fn open(&mut self) -> Action {
        self.state = State::Resetting;
        self.tx_seq = 0;
        self.rx_seq = 0;
        self.reset_ack_pending = false;
        self.rx_acc.clear();
        Action::Send(self.frame(0, ATTR_RESET | ERR_NONE, &RESET_CONFIG))
    }

    /// Queue an application datagram. Only valid once open.
    pub fn send(&mut self, datagram: &[u8]) -> Option<Action> {
        if self.state != State::Open {
            return None;
        }
        let out = self.frame(0, ATTR_NONE | ERR_NONE, datagram);
        self.tx_seq = self.tx_seq.wrapping_add(1);
        Some(Action::Send(out))
    }

    /// Feed one received frame; returns whatever it provokes.
    pub fn on_frame(&mut self, f: &ChppFrame<'_>) -> Vec<Action> {
        let mut acts = Vec::new();

        match attr(f.packet_code) {
            ATTR_RESET => {
                // The device can reset us too; answer and start over.
                //
                // RESET restarts the sequence space, and RESET_ACK is its first
                // payload-bearing packet. Keep application traffic blocked
                // until the peer acknowledges sequence zero: upstream CHPP's
                // stop-and-wait queue does the same, while marking the link
                // Open here races discovery ahead of RESET_ACK.
                self.tx_seq = 0;
                self.rx_seq = f.seq.wrapping_add(1);
                self.rx_acc.clear();
                self.state = State::Resetting;
                self.reset_ack_pending = true;
                let ack = self.frame(0, ATTR_RESET_ACK | ERR_NONE, &RESET_CONFIG);
                acts.push(Action::Send(ack));
                return acts;
            }
            ATTR_RESET_ACK => {
                if self.state == State::Open {
                    // A simultaneous reset gives both endpoints a sequence-0
                    // RESET_ACK. Upstream CHPP ignores the second one once its
                    // own reset has completed.
                    return acts;
                }
                self.state = State::Open;
                self.reset_ack_pending = false;
                self.rx_seq = f.seq.wrapping_add(1);
                // Adopt the peer's expectation rather than assuming our own:
                // its ackSeq is the sequence number it wants next, and the
                // RESET we sent consumed one. Getting this wrong is not
                // visible as a bad frame -- the device simply answers every
                // subsequent packet with ERR_ORDER and sends nothing else.
                self.tx_seq = f.ack_seq;
                return acts;
            }
            _ => {}
        }

        // The sender of RESET_ACK waits for an ordinary empty ACK before it
        // reopens application services. This is the receiver-initiated reset
        // path; a second RESET_ACK is not part of the upstream CHPP exchange.
        if self.state == State::Resetting
            && self.reset_ack_pending
            && attr(f.packet_code) == ATTR_NONE
            && err(f.packet_code) == ERR_NONE
            && f.ack_seq == 1
            && f.payload.is_empty()
        {
            self.state = State::Open;
            self.reset_ack_pending = false;
            self.tx_seq = f.ack_seq;
            return acts;
        }

        // Upstream discards ordinary packets until the reset handshake has
        // completed. In particular, they cannot open an application service.
        if self.state != State::Open {
            return acts;
        }

        // An out-of-order report tells us what the peer actually wants next,
        // so resynchronise instead of repeating the same wrong number.
        if err(f.packet_code) == ERR_ORDER {
            self.tx_seq = f.ack_seq;
        }

        if f.payload.is_empty() {
            // A bare acknowledgement, or an error report with nothing attached.
            return acts;
        }

        // Out-of-order: do not consume the payload, and re-state what we want.
        // The capture shows this happening routinely rather than exceptionally.
        if f.seq != self.rx_seq {
            let code = if f.seq == self.rx_seq.wrapping_sub(1) {
                // The previous ACK was lost. Re-ACK a duplicate without
                // delivering its payload twice.
                ATTR_NONE | ERR_NONE
            } else {
                ATTR_NONE | ERR_ORDER
            };
            acts.push(Action::Send(self.empty_frame(code)));
            return acts;
        }

        self.rx_seq = self.rx_seq.wrapping_add(1);
        self.rx_acc.extend_from_slice(f.payload);
        if f.flags & CHPP_FLAG_UNFINISHED == 0 {
            acts.push(Action::Deliver(std::mem::take(&mut self.rx_acc)));
        }
        // Acknowledge by advertising the new expectation.
        acts.push(Action::Send(self.empty_frame(ATTR_NONE | ERR_NONE)));
        acts
    }
}
