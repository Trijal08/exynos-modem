// SPDX-License-Identifier: GPL-2.0-or-later
//
//! `REGISTRATION` (0x0d05) -- the CP reporting the state of its own SIP
//! registration.
//!
//! This is the answer the whole provisioning sequence is asking for. A
//! [`RegState::Registered`] indication carrying a P-Associated-URI list means
//! the CP completed a REGISTER with the network and got a 200 OK back.
//!
//! Layout from `RilIndRegistration.update()`. The URI and reason share one
//! string field with two lengths in front, so they are split by offset rather
//! than by a separator.

use samsung_sit::SitError;

use crate::{ind_id, payload_of};

/// `ProtocolImsRegIndAdapter::GetRegState` maps 2 to registered and 1 to not;
/// anything else it reports as unknown, so this does the same.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegState {
    NotRegistered,
    Registered,
    Unknown(u8),
}

impl From<u8> for RegState {
    fn from(v: u8) -> Self {
        match v {
            1 => RegState::NotRegistered,
            2 => RegState::Registered,
            other => RegState::Unknown(other),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub state: RegState,
    /// Which IMS service this is about -- 19 for the voice/SMS set in every
    /// captured registration, 0 on the short teardown indications.
    pub feature: u8,
    pub feature_bitmask: u32,
    /// SIP status of the last registration attempt; 0 on success.
    pub status_code: u16,
    /// The P-Associated-URI list from the 200 OK, comma-separated as the CP
    /// sends it: `<sip:+…@…>,<tel:+…>`. Empty unless registered.
    pub uris: String,
    /// A textual release reason, when the CP has one.
    pub reason: String,
}

/// The vendor's own caps, which also bound a malformed frame.
const MAX_URI: usize = 1000;
const MAX_REASON: usize = 256;

/// Parse a `REGISTRATION` indication.
pub fn parse_registration(frame: &[u8]) -> Result<Registration, SitError> {
    let hdr = samsung_sit::SitHeader::parse(frame)?;
    if hdr.id != ind_id::REGISTRATION {
        return Err(SitError::UnexpectedMessage {
            want: ind_id::REGISTRATION,
            got: hdr.id,
        });
    }
    if hdr.msg_type != samsung_sit::msg_type::INDICATION {
        return Err(SitError::NotAnIndication);
    }
    let p = payload_of(frame, true)?;
    if p.len() < 12 {
        return Err(SitError::Truncated);
    }
    let u16at = |o: usize| u16::from_le_bytes([p[o], p[o + 1]]) as usize;
    let uri_len = u16at(8);
    let reason_len = u16at(10);
    if uri_len > MAX_URI || reason_len > MAX_REASON {
        return Err(SitError::Malformed("registration string length"));
    }
    let text = p.get(12..12 + uri_len + reason_len).ok_or(SitError::Truncated)?;
    let (uris, reason) = text.split_at(uri_len);
    Ok(Registration {
        state: p[0].into(),
        feature: p[1],
        feature_bitmask: u32::from_le_bytes([p[2], p[3], p[4], p[5]]),
        status_code: u16at(6) as u16,
        uris: String::from_utf8_lossy(uris).into_owned(),
        reason: String::from_utf8_lossy(reason).into_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn indication(state: u8, uris: &str, reason: &str) -> Vec<u8> {
        let mut p = vec![state, 19, 0, 0, 0, 0, 0, 0];
        p.extend_from_slice(&(uris.len() as u16).to_le_bytes());
        p.extend_from_slice(&(reason.len() as u16).to_le_bytes());
        p.extend_from_slice(uris.as_bytes());
        p.extend_from_slice(reason.as_bytes());
        p.extend_from_slice(&[0u8; 84]); // trailing capability words
        let total = 8 + p.len();
        let mut f = vec![2, 0, 0x05, 0x0d];
        f.extend_from_slice(&(total as u16).to_le_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(&p);
        f
    }

    /// The shape of the frame that says VoLTE is up. Modelled on the captured
    /// 157-byte indication, with the subscriber's own number replaced.
    #[test]
    fn a_registered_indication_carries_the_associated_uris() {
        let uris = "<sip:+441632960001@example.net>,<tel:+441632960001>";
        let r = parse_registration(&indication(2, uris, "")).unwrap();
        assert_eq!(r.state, RegState::Registered);
        assert_eq!(r.feature, 19);
        assert_eq!(r.status_code, 0);
        assert_eq!(r.uris, uris);
        assert!(r.reason.is_empty());
    }

    /// A deregistration is the same frame with no URI list.
    #[test]
    fn a_deregistration_has_no_uris() {
        let r = parse_registration(&indication(1, "", "")).unwrap();
        assert_eq!(r.state, RegState::NotRegistered);
        assert!(r.uris.is_empty());
    }

    /// Both lengths index into one string field, so a reason must not be read
    /// as part of the URI list.
    #[test]
    fn the_reason_is_split_off_by_length() {
        let r = parse_registration(&indication(1, "<sip:a@b>", "Forbidden")).unwrap();
        assert_eq!(r.uris, "<sip:a@b>");
        assert_eq!(r.reason, "Forbidden");
    }

    #[test]
    fn a_short_or_foreign_frame_is_an_error() {
        let mut f = indication(2, "x", "");
        f.truncate(14);
        assert!(parse_registration(&f).is_err());

        let mut other = indication(2, "", "");
        other[2] = 0x04; // CALL_STATUS
        assert!(matches!(
            parse_registration(&other),
            Err(SitError::UnexpectedMessage { .. })
        ));
    }
}
