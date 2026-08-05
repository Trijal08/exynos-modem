// SPDX-License-Identifier: GPL-2.0-or-later
//
//! `HIDDEN_MENU` (0x0d07) -- the CP's IMS configuration channel.
//!
//! Despite the name this is not a debug menu: it is how every SIP timer, MTU,
//! codec description and the SIP `User-Agent` string reach the CP's IMS stack.
//! An unprovisioned CP holds zeros here, and it cannot invent a User-Agent, so
//! this is a hard prerequisite for registration rather than tuning.
//!
//! The encoding is `HiddenMenuBuilder` in `ShannonIms.apk`, which appends one
//! record per configured tag:
//!
//! ```text
//! integer   [u16le tag][u32le value]
//! byte      [u16le tag][u8 value]
//! string    [u16le tag][bytes]"##"
//! struct    [u16le tag][bytes]"##"      (base64 in the carrier config)
//! ```
//!
//! There is no length or type on the wire -- a reader must already know each
//! tag's type, which is why [`Value`] carries it and why an unknown tag cannot
//! be skipped. Records are concatenated and split into frames of at most
//! [`HIDDEN_MENU_MAX_DATA`] bytes, each carrying a `more_expected` flag.
//!
//! Validated against every distinct `0x0d07` frame in the capture corpus: the
//! three carrier-config frames (403, 411 and 442 bytes) and the User-Agent frame
//! (192 bytes) decode to their last byte with no leftovers.

use samsung_sit::SitError;

use crate::{frame, msg_id};

/// Segment size `HiddenMenuBuilder.buildSegmentedHiddenMenuData` splits at. A
/// record is never split across frames, so a frame may be shorter.
pub const HIDDEN_MENU_MAX_DATA: usize = 900;

/// A configuration value, with the type the CP will read it back as.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    Int(u32),
    /// A single byte. Rare -- the builder has the method but the corpus shows
    /// no use of it.
    Byte(u8),
    /// Terminated by `##`, so it cannot itself contain that sequence. The
    /// vendor never escapes it either.
    Str(String),
    /// An opaque descriptor -- codec payload maps, video media parameters --
    /// terminated the same way. Carried as base64 in Android's carrier config.
    Bytes(Vec<u8>),
}

/// Tags this codec names. Numbering is `HiddenMenuBuilder`'s own; the full set
/// is 70 carrier-config tags plus the User-Agent and timer families.
pub mod tag {
    pub const SIP_SERVER_PORT_NUMBER: u16 = 10;
    pub const REGISTRATION_EXPIRY_TIMER_SEC: u16 = 11;
    pub const IPSEC_ENCRYPTION_ALGORITHM: u16 = 15;
    pub const IPSEC_AUTHENTICATION_ALGORITHM: u16 = 16;
    pub const REGISTRATION_RETRY_BASE_TIMER_MS: u16 = 20;
    pub const REGISTRATION_RETRY_MAX_TIMER_MS: u16 = 21;
    pub const AUDIO_CODEC_CAPABILITY: u16 = 258;
    pub const SESSION_EXPIRES_TIMER_SEC: u16 = 517;
    /// The assembled SIP `User-Agent`, which the CP puts in REGISTER verbatim.
    pub const USER_AGENT: u16 = 519;
    pub const SIP_TIMER_TA_MS: u16 = 523;
    pub const SIP_TIMER_TB_MS: u16 = 524;
    pub const SIP_TIMER_TC_MS: u16 = 525;
    pub const SIP_TIMER_TD_MS: u16 = 526;
    pub const SIP_TIMER_TE_MS: u16 = 527;
    pub const SIP_TIMER_TF_MS: u16 = 528;
    pub const SIP_TIMER_TG_MS: u16 = 529;
    pub const SIP_TIMER_TH_MS: u16 = 530;
    pub const SIP_TIMER_TI_MS: u16 = 531;
    pub const SIP_TIMER_TJ_MS: u16 = 532;
    pub const SIP_TIMER_TK_MS: u16 = 533;
    pub const SIP_TIMER_T1_MS: u16 = 534;
    pub const SIP_TIMER_T2_MS: u16 = 535;
    pub const SIP_TIMER_T4_MS: u16 = 536;
    pub const SESSION_REFRESHER_TYPE: u16 = 539;
    pub const UA_MANUFACTURER: u16 = 772;
    pub const UA_MODEL: u16 = 773;
    pub const UA_SOFTWARE_VERSION: u16 = 774;
    pub const UA_PRODUCT_LINE: u16 = 775;
    pub const UA_OS_VERSION: u16 = 776;
    pub const PHONE_CONTEXT_URI: u16 = 1025;
    pub const SIP_URI_TYPE: u16 = 1026;
    pub const MINIMUM_SESSION_EXPIRES_TIMER_SEC: u16 = 1027;
    pub const IPV4_MTU_SIZE: u16 = 1028;
    pub const IPV6_MTU_SIZE: u16 = 1029;
    pub const PRACK_ENABLED_FOR_18X: u16 = 1030;
    pub const SIP_OVER_IPSEC_ENABLED: u16 = 1031;
    pub const CONFERENCE_FACTORY_URI: u16 = 1032;
    pub const CONFERENCE_SUBSCRIBE_TYPE: u16 = 1033;
    pub const FLASH_SIP_TIMER_TQOS_MS: u16 = 1034;
    pub const AUDIO_RTP_INACTIVITY_TIMER_MS: u16 = 1035;
    pub const RINGBACK_TIMER_MS: u16 = 1036;
    pub const RINGING_TIMER_MS: u16 = 1037;
    pub const XCAP_AS_SERVER_FQDN: u16 = 1038;
    pub const XCAP_AS_SERVER_PORT: u16 = 1039;
    pub const XCAP_AS_TRANSPORT_TYPE: u16 = 1040;
    pub const XCAP_BSF_SERVER_FQDN: u16 = 1041;
    pub const XCAP_BSF_SERVER_PORT: u16 = 1042;
    pub const XCAP_BSF_TRANSPORT_TYPE: u16 = 1043;
    pub const GRUU_ENABLED: u16 = 1046;
    /// Recovered from HiddenMenuBuilder's own tag enum while joining the
    /// carrier-config mapping; not seen in the capture corpus, so it is named
    /// here but never sent from a compiled-in set.
    pub const REGISTRATION_EVENT_PACKAGE_SUPPORTED: u16 = 1047;
    pub const REGISTRATION_SUBSCRIBE_EXPIRY_TIMER_SEC: u16 = 1048;
    pub const SIP_PREFERRED_TRANSPORT: u16 = 1049;
    pub const SESSION_PRIVACY_TYPE: u16 = 1050;
    pub const VOICE_QOS_PRECONDITION_ENABLED: u16 = 1051;
    pub const MEDIA_ALLOWED_ON_DEFAULT_BEARER: u16 = 1052;
    pub const SRVCC_SUPPORT_ENABLED: u16 = 1055;
    pub const AUDIO_INACTIVITY_HANDLING: u16 = 1056;
    pub const AUDIO_RTCP_INACTIVITY_TIMER_MS: u16 = 1057;
    pub const TIMER_MO_REQUEST_TIMEOUT_MS: u16 = 1058;
    pub const OIP_SOURCE_FROM_HEADER: u16 = 1059;
    pub const AMR_WB_PAYLOAD_DESCRIPTION: u16 = 1060;
    pub const AMR_NB_PAYLOAD_DESCRIPTION: u16 = 1061;
    pub const EVS_PAYLOAD_DESCRIPTION: u16 = 1062;
    pub const SESSION_REFRESH_METHOD: u16 = 1063;
    pub const TEXT_CODEC_CAPABILITY: u16 = 1064;
    pub const TEXT_AS_BANDWIDTH: u16 = 1065;
    pub const TEXT_RR_BANDWIDTH: u16 = 1066;
    pub const TEXT_RS_BANDWIDTH: u16 = 1067;
    pub const NETWORK_INITIATED_USSD_SUPPORTED: u16 = 1073;
    pub const DTMF_PAYLOAD_DESCRIPTION: u16 = 1074;
    pub const AUDIO_AS_BANDWIDTH: u16 = 1075;
    pub const AUDIO_RS_BANDWIDTH: u16 = 1076;
    pub const AUDIO_RR_BANDWIDTH: u16 = 1077;
    pub const EPSFB_SILENT_RETRY_ERROR: u16 = 1080;
    pub const VOLTE_VOWIFI_SILENT_RETRY: u16 = 1081;
    pub const VOLTE_VOWIFI_RETRY_ERROR_CODE: u16 = 1082;
    pub const SIPMSG_MTU_CHECK: u16 = 1083;
    pub const RTT_SUPPORTED: u16 = 1084;
}

/// A configuration set, in the order it will reach the CP. Order is preserved
/// because the vendor preserves it; nothing suggests the CP cares, but a replay
/// that differs only in ordering is a variable we do not need.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HiddenMenu {
    pub entries: Vec<(u16, Value)>,
}

impl HiddenMenu {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn int(mut self, tag: u16, value: u32) -> Self {
        self.entries.push((tag, Value::Int(value)));
        self
    }

    pub fn string(mut self, tag: u16, value: &str) -> Self {
        self.entries.push((tag, Value::Str(value.to_owned())));
        self
    }

    pub fn bytes(mut self, tag: u16, value: &[u8]) -> Self {
        self.entries.push((tag, Value::Bytes(value.to_vec())));
        self
    }

    /// Encode the records, without framing.
    pub fn encode(&self) -> Result<Vec<u8>, SitError> {
        let mut out = Vec::new();
        for (tag, value) in &self.entries {
            let record = encode_one(*tag, value)?;
            if record.len() > HIDDEN_MENU_MAX_DATA {
                return Err(SitError::ArgTooLong("hidden-menu record"));
            }
            out.extend_from_slice(&record);
        }
        Ok(out)
    }
}

fn encode_one(tag: u16, value: &Value) -> Result<Vec<u8>, SitError> {
    let mut r = tag.to_le_bytes().to_vec();
    match value {
        Value::Int(v) => r.extend_from_slice(&v.to_le_bytes()),
        Value::Byte(v) => r.push(*v),
        Value::Str(s) => {
            if s.contains("##") {
                return Err(SitError::Malformed("hidden-menu string contains ##"));
            }
            r.extend_from_slice(s.as_bytes());
            r.extend_from_slice(b"##");
        }
        Value::Bytes(b) => {
            if b.windows(2).any(|w| w == b"##") {
                return Err(SitError::Malformed("hidden-menu value contains ##"));
            }
            r.extend_from_slice(b);
            r.extend_from_slice(b"##");
        }
    }
    Ok(r)
}

/// Build the `HIDDEN_MENU` frames for a configuration set.
///
/// Returns one frame per segment, in order; all but the last carry
/// `more_expected = 1`. Send them in order and wait for each response, which is
/// what the capture shows and what the segmentation flag is for. `token` is the
/// first token to use; each frame takes the next one.
pub fn build_hidden_menu(token: u16, menu: &HiddenMenu) -> Result<Vec<Vec<u8>>, SitError> {
    let mut segments: Vec<Vec<u8>> = Vec::new();
    let mut current: Vec<u8> = Vec::new();
    for (tag, value) in &menu.entries {
        let record = encode_one(*tag, value)?;
        if record.len() > HIDDEN_MENU_MAX_DATA {
            return Err(SitError::ArgTooLong("hidden-menu record"));
        }
        if current.len() + record.len() > HIDDEN_MENU_MAX_DATA {
            segments.push(std::mem::take(&mut current));
        }
        current.extend_from_slice(&record);
    }
    if segments.is_empty() || !current.is_empty() {
        segments.push(current);
    }

    let last = segments.len() - 1;
    Ok(segments
        .into_iter()
        .enumerate()
        .map(|(i, data)| {
            let mut payload = Vec::with_capacity(3 + data.len());
            payload.push(u8::from(i != last)); // more_expected
            payload.extend_from_slice(&(data.len() as u16).to_le_bytes());
            payload.extend_from_slice(&data);
            frame(msg_id::HIDDEN_MENU, token.wrapping_add(i as u16), &payload)
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The head of the captured 442-byte o2 frame, byte for byte: envelope,
    /// reserved word, `more_expected`, length, then the first two records.
    #[test]
    fn matches_the_captured_carrier_config_frame() {
        let menu = HiddenMenu::new()
            .int(tag::SESSION_EXPIRES_TIMER_SEC, 1800)
            .string(tag::PHONE_CONTEXT_URI, "")
            .int(tag::SIP_URI_TYPE, 1);
        let frames = build_hidden_menu(0x1e8, &menu).unwrap();
        assert_eq!(frames.len(), 1);
        let f = &frames[0];
        assert_eq!(&f[8..12], &[0, 0, 0, 0]); // reserved word
        assert_eq!(f[12], 0); // more_expected -- one segment
        assert_eq!(u16::from_le_bytes([f[13], f[14]]), 16);
        assert_eq!(
            &f[15..],
            &[
                0x05, 0x02, 0x08, 0x07, 0x00, 0x00, // 517 = 1800
                0x01, 0x04, 0x23, 0x23, // 1025 = "" -> bare ##
                0x02, 0x04, 0x01, 0x00, 0x00, 0x00, // 1026 = 1
            ]
        );
    }

    /// The User-Agent is the one entry the CP cannot supply for itself.
    #[test]
    fn the_user_agent_is_a_terminated_string() {
        let ua = "Google Pixel9a Android 17 CP2A.260705.006 EU01454";
        let f = &build_hidden_menu(1, &HiddenMenu::new().string(tag::USER_AGENT, ua)).unwrap()[0];
        assert_eq!(&f[15..17], &[0x07, 0x02]); // tag 519
        assert_eq!(&f[17..17 + ua.len()], ua.as_bytes());
        assert_eq!(&f[17 + ua.len()..], b"##");
    }

    #[test]
    fn a_long_set_segments_and_flags_all_but_the_last() {
        let mut menu = HiddenMenu::new();
        for i in 0..200 {
            menu = menu.int(i, i as u32); // 6 bytes each -> 1200 bytes
        }
        let frames = build_hidden_menu(0, &menu).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[0][12], 1); // more expected
        assert_eq!(frames[1][12], 0);
        // No record is split: the first segment holds a whole number of them.
        assert_eq!(u16::from_le_bytes([frames[0][13], frames[0][14]]) % 6, 0);
        assert_eq!(frames[0].len() - 15 + frames[1].len() - 15, 1200);
    }

    /// `##` is the only terminator, so a value containing it would be read
    /// short by the CP -- refuse rather than emit something misparsed.
    #[test]
    fn a_value_that_would_terminate_itself_is_refused() {
        let menu = HiddenMenu::new().string(tag::CONFERENCE_FACTORY_URI, "a##b");
        assert!(build_hidden_menu(1, &menu).is_err());
    }
}
