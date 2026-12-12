//! The oem_ipc0 channel (`/dev/umts_oem0`), downstream's `vendor.google.radioext`
//! HAL.
//!
//! Its schema is `sit_ipc_message.IpcMessage` (proto/sit_ipc.proto), recovered
//! from the stock `libsit_oem_proto.so`. The envelope's first four fields match
//! oem_ipc1's `ModemSvcMessage`, but the payload id spaces do not agree -- id 6
//! is `thermal_message` here and `extendedlog_message` there -- so the two
//! channels get separate decoders.
//!
//! **The CP owes us nothing on this channel.** The AP is the requester: the
//! stock HAL exports `sitSendPingReq` and drives thermal mitigation, config and
//! debug from the AP side, while the CP's own direction is indications --
//! Bluetooth coexistence, radio-link condition, congestion, per-call KPIs.  So
//! draining is the whole job, and a REQUEST arriving here would be a surprise.
//!
//! What we lose by only draining: the Bluetooth AFH channel mask, which tells
//! the local controller which of the 79 1 MHz channels the modem's own
//! transmissions leave usable. Mainline's Bluetooth stack has no path for an
//! externally supplied AFH map, so this logs it. Wiring it into hci0 would be a
//! separate piece of work.

use std::collections::HashSet;
use std::path::Path;
use std::sync::Mutex;

use prost::Message;

use crate::chan::{self, Handler};
use crate::pb::sit_ipc::{
    coex_message, ipc_message::Payload, ping_message, IpcMessage, IpcMessageType, IpcResult,
};

/// Serve the radioext channel forever (see [`chan::run`]).
pub fn run(dev: &Path, verbose: bool) {
    let re = RadioExt::new(verbose);
    eprintln!(
        "radioext: serving {}{}",
        dev.display(),
        if verbose { " (verbose)" } else { "" }
    );
    chan::run(dev, &re);
}

pub struct RadioExt {
    verbose: bool,
    /// Payload ids already reported, so an indication we do not decode is named
    /// once rather than every time it arrives.
    seen: Mutex<HashSet<u32>>,
}

impl Handler for RadioExt {
    fn name(&self) -> &str {
        "radioext"
    }

    fn handle(&self, frame: &[u8]) -> Vec<Vec<u8>> {
        RadioExt::handle(self, frame)
    }
    /// The AP is the requester on this channel, and until now we never spoke:
    /// stock pushes 47 requests here between registration and its first IMS
    /// PDN, and we sent none of them. Replayed from the capture because the
    /// payloads are not understood -- see [`crate::android_replay`].
    fn prologue(&self) -> &'static [&'static [u8]] {
        crate::android_replay::RADIOEXT_PROLOGUE
    }

}

impl RadioExt {
    pub fn new(verbose: bool) -> RadioExt {
        RadioExt {
            verbose,
            seen: Mutex::new(HashSet::new()),
        }
    }

    /// Decode one frame and return the encoded replies (0 or 1).
    pub fn handle(&self, frame: &[u8]) -> Vec<Vec<u8>> {
        let req = match IpcMessage::decode(frame) {
            Ok(m) => m,
            Err(e) => {
                eprintln!(
                    "radioext: decode failed ({} bytes): {} [{}]",
                    frame.len(),
                    e,
                    chan::hex(frame)
                );
                return Vec::new();
            }
        };
        let kind = IpcMessageType::try_from(req.r#type);
        if self.verbose {
            eprintln!(
                "radioext <= {:?} {}({}) token {:?}",
                kind,
                message_name(req.message_id),
                req.message_id,
                req.token
            );
        }

        match kind {
            Ok(IpcMessageType::Indication) => {
                self.log_indication(&req);
                Vec::new()
            }
            // The AP is the requester on this channel, so this direction is
            // unexpected -- but an unanswered request is exactly what leaves a
            // CP task blocked on its own queue (the uecap starvation that
            // asserted in LTE-RRC). Answer with the schema's own "unknown id"
            // rather than with silence.
            //
            // UNVERIFIED: no capture shows the CP requesting anything here, so
            // neither this reply nor the silence it replaces has been observed
            // on hardware. The id to implement, if one ever arrives, is logged.
            Ok(IpcMessageType::Request) => {
                eprintln!(
                    "radioext: unimplemented request {}({}), answering INVALID_MESSAGE_ID",
                    message_name(req.message_id),
                    req.message_id
                );
                vec![IpcMessage {
                    r#type: IpcMessageType::Response as i32,
                    message_id: req.message_id,
                    token: req.token,
                    result: Some(IpcResult::InvalidMessageId as i32),
                    payload: None,
                }
                .encode_to_vec()]
            }
            // A RESPONSE answers something we never sent.
            other => {
                eprintln!(
                    "radioext: unexpected {:?} {}({})",
                    other,
                    message_name(req.message_id),
                    req.message_id
                );
                Vec::new()
            }
        }
    }

    fn log_indication(&self, req: &IpcMessage) {
        match &req.payload {
            Some(Payload::CoexMessage(c)) => {
                let Some(coex_message::Ipc::BluetoothCoexInd(b)) = &c.ipc else {
                    return;
                };
                let mask = b.channel_mask.as_deref().unwrap_or(&[]);
                eprintln!(
                    "radioext: bluetooth coex mask {} ({} of {} channels usable)",
                    chan::hex(mask),
                    mask.iter().map(|b| b.count_ones()).sum::<u32>(),
                    mask.len() * 8
                );
            }
            Some(Payload::PingMessage(p)) => {
                if let Some(ping_message::Ipc::PingIndication(i)) = &p.ipc {
                    eprintln!("radioext: ping indication {:?}", i.pong);
                }
            }
            // Telemetry we do not act on -- radio-link condition, congestion,
            // per-call KPIs, metrics. Every schema is compiled in, so print the
            // whole thing; it is the only record of what the modem reports.
            Some(other) => {
                let first = self
                    .seen
                    .lock()
                    .map(|mut s| s.insert(req.message_id))
                    .unwrap_or(true);
                if first || self.verbose {
                    eprintln!(
                        "radioext: {}({}) {}",
                        message_name(req.message_id),
                        req.message_id,
                        crate::detail::describe(other),
                    );
                }
            }
            // A payload field absent from every schema we recovered.
            None => {
                let first = self
                    .seen
                    .lock()
                    .map(|mut s| s.insert(req.message_id))
                    .unwrap_or(true);
                if first || self.verbose {
                    eprintln!(
                        "radioext: {}({}) indication, not decoded{}",
                        message_name(req.message_id),
                        req.message_id,
                        if first && !self.verbose {
                            " (further ones need -v)"
                        } else {
                            ""
                        }
                    );
                }
            }
        }
    }
}

/// Name a payload id, whether or not this daemon decodes it.  From ipc.proto's
/// oneof (research/exynos-modem/sit_ipc/ipc.proto); message_id == the payload's
/// field number, the same rule the oem_ipc1 schema uses over its own id space.
pub fn message_name(id: u32) -> &'static str {
    match id {
        5 => "ping_message",
        6 => "thermal_message",
        7 => "scone_activity_input_message",
        8 => "metrics_data_message",
        9 => "config_message",
        10 => "debug_message",
        11 => "device_state_message",
        12 => "data_validation_message",
        13 => "data_flow_message",
        14 => "coex_message",
        15 => "txas_message",
        16 => "mch_message",
        17 => "marginal_coverage_message",
        18 => "nwcongestion_message",
        19 => "percallstatskpi_message",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The coex indication the stock RadioExt HAL logged on oem_ipc0, verbatim
    /// (research/data/downstream-logcat.log:42729).  This is byte-for-byte what
    /// mainline was dropping as
    /// `fmt rxq drop unhandled ch 0x81 payload 28 first 0x8`.
    const COEX_IND: &[u8] = &[
        0x08, 0x03, 0x15, 0x0e, 0x00, 0x00, 0x00, 0x1d, 0x00, 0x00, 0x00, 0x00, 0x72, 0x0e, 0x0a,
        0x0c, 0x0a, 0x0a, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
    ];

    #[test]
    fn decodes_the_stock_coex_indication() {
        let m = IpcMessage::decode(COEX_IND).expect("decode");
        assert_eq!(m.r#type, IpcMessageType::Indication as i32);
        assert_eq!(m.message_id, 14);
        assert_eq!(m.token, Some(0));
        assert_eq!(message_name(m.message_id), "coex_message");

        let Some(Payload::CoexMessage(c)) = &m.payload else {
            panic!("no coex payload");
        };
        let Some(coex_message::Ipc::BluetoothCoexInd(b)) = &c.ipc else {
            panic!("no bluetooth indication");
        };
        let mask = b.channel_mask.as_deref().expect("mask");
        // 79 of the 80 mask bits set: all Bluetooth channels usable, which fits
        // a capture camped on band 20 (796/837 MHz), nowhere near 2.4 GHz.
        assert_eq!(mask.len(), 10);
        assert_eq!(mask.iter().map(|b| b.count_ones()).sum::<u32>(), 79);
    }

    #[test]
    fn indications_are_not_answered() {
        assert!(RadioExt::new(false).handle(COEX_IND).is_empty());
    }

    #[test]
    fn unimplemented_requests_get_a_defined_error() {
        let req = IpcMessage {
            r#type: IpcMessageType::Request as i32,
            message_id: 9, // config_message, which we do not implement
            token: Some(7),
            result: None,
            payload: None,
        }
        .encode_to_vec();
        let replies = RadioExt::new(false).handle(&req);
        assert_eq!(replies.len(), 1);
        let m = IpcMessage::decode(&replies[0][..]).expect("decode reply");
        assert_eq!(m.r#type, IpcMessageType::Response as i32);
        assert_eq!(m.message_id, 9);
        assert_eq!(m.token, Some(7));
        assert_eq!(m.result, Some(IpcResult::InvalidMessageId as i32));
    }

    #[test]
    fn garbage_is_dropped_not_answered() {
        assert!(RadioExt::new(false).handle(&[0xff, 0xff, 0xff]).is_empty());
    }
}
