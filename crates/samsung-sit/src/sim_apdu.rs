//! Logical SIM channels and APDUs. The SIT transport selects the modem stack;
//! the channel field selects an application session on that stack's card.
//!
//! Layouts follow the downstream ProtocolSimBuilder and ProtocolSim adapters.
//! Captured ISD-R sessions use OPEN_CHANNEL_WITH_P2 with P2 = 0 and padded
//! TRANSMIT_APDU_CHANNEL requests (two wire bytes per byte of command data).

use crate::{expect_ok_response, frame_header, le16, le32, msg_id, SitError};

/// A short command APDU in the modem's RIL-style representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimApduRequest<'a> {
    pub channel: u32,
    pub cla: u8,
    pub ins: u8,
    pub p1: u8,
    pub p2: u8,
    /// Lc for outgoing data, Le for a read. Zero can encode Le = 256.
    pub p3: u8,
    pub data: &'a [u8],
}

/// Card status is independent of the enclosing SIT command status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimApduResponse {
    pub sw1: u8,
    pub sw2: u8,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SimOpenChannelResponse {
    pub channel: u32,
    pub select: SimApduResponse,
}

/// Open an application using its binary AID and SELECT's P2.
pub fn build_sim_open_channel(token: u16, aid: &[u8], p2: u8) -> Result<Vec<u8>, SitError> {
    if aid.is_empty() || aid.len() > 16 {
        return Err(SitError::ArgOutOfRange("logical channel AID length"));
    }
    let mut body = [0u8; 22];
    body[4] = aid.len() as u8;
    body[5..5 + aid.len()].copy_from_slice(aid);
    body[21] = p2;
    Ok(frame_header(msg_id::SIM_OPEN_CHANNEL_WITH_P2, token, &body))
}

pub fn build_sim_close_channel(token: u16, channel: u32) -> Vec<u8> {
    let mut body = [0u8; 8];
    body[4..8].copy_from_slice(&channel.to_le_bytes());
    frame_header(msg_id::SIM_CLOSE_CHANNEL, token, &body)
}

/// Match the downstream ES10 form, including its trailing zero padding.
/// Short APDUs keep the whole frame within the SIT transport's TX limit.
pub fn build_sim_transmit_apdu(token: u16, apdu: &SimApduRequest<'_>) -> Result<Vec<u8>, SitError> {
    if apdu.data.len() > 255 {
        return Err(SitError::ArgTooLong("short APDU data"));
    }
    let mut body = vec![0u8; 30 + 2 * apdu.data.len()];
    for (i, value) in [
        apdu.channel,
        apdu.cla as u32,
        apdu.ins as u32,
        apdu.p1 as u32,
        apdu.p2 as u32,
        apdu.p3 as u32,
    ]
    .iter()
    .enumerate()
    {
        body[4 + i * 4..8 + i * 4].copy_from_slice(&value.to_le_bytes());
    }
    body[28..30].copy_from_slice(&(apdu.data.len() as u16).to_le_bytes());
    body[30..30 + apdu.data.len()].copy_from_slice(apdu.data);
    Ok(frame_header(
        msg_id::SIM_TRANSMIT_APDU_CHANNEL,
        token,
        &body,
    ))
}

fn card_response(frame: &[u8], sw_at: usize, max: usize) -> Result<SimApduResponse, SitError> {
    let len = le16(frame, sw_at + 2)? as usize;
    if len > max {
        return Err(SitError::FieldTooLong("APDU response"));
    }
    let data = frame
        .get(sw_at + 4..sw_at + 4 + len)
        .ok_or(SitError::Truncated)?;
    Ok(SimApduResponse {
        sw1: frame[sw_at],
        sw2: frame[sw_at + 1],
        data: data.to_vec(),
    })
}

pub fn parse_sim_open_channel(frame: &[u8]) -> Result<SimOpenChannelResponse, SitError> {
    expect_ok_response(frame, msg_id::SIM_OPEN_CHANNEL_WITH_P2)?;
    Ok(SimOpenChannelResponse {
        channel: le32(frame, 12)?,
        select: card_response(frame, 16, 256)?,
    })
}

pub fn parse_sim_close_channel(frame: &[u8]) -> Result<(), SitError> {
    expect_ok_response(frame, msg_id::SIM_CLOSE_CHANNEL)?;
    Ok(())
}

pub fn parse_sim_transmit_apdu(frame: &[u8]) -> Result<SimApduResponse, SitError> {
    expect_ok_response(frame, msg_id::SIM_TRANSMIT_APDU_CHANNEL)?;
    card_response(frame, 12, 16384)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        s.split_whitespace()
            .map(|b| u8::from_str_radix(b, 16).unwrap())
            .collect()
    }

    #[test]
    fn isdr_open_matches_downstream_layout() {
        let aid = hex("a0 00 00 05 59 10 10 ff ff ff ff 89 00 00 01 00");
        assert_eq!(
            build_sim_open_channel(1, &aid, 0).unwrap(),
            hex("00 00 47 02 1e 00 01 00 00 00 00 00 10
             a0 00 00 05 59 10 10 ff ff ff ff 89 00 00 01 00 00")
        );
        assert!(build_sim_open_channel(1, &[0; 17], 0).is_err());
    }

    #[test]
    fn store_data_has_binary_payload_and_downstream_padding() {
        let frame = build_sim_transmit_apdu(
            1,
            &SimApduRequest {
                channel: 1,
                cla: 0x81,
                ins: 0xe2,
                p1: 0x91,
                p2: 0,
                p3: 3,
                data: &[0xbf, 0x22, 0],
            },
        )
        .unwrap();
        assert_eq!(
            frame,
            hex("00 00 0f 02 2c 00 01 00 00 00 00 00
             01 00 00 00 81 00 00 00 e2 00 00 00 91 00 00 00
             00 00 00 00 03 00 00 00 03 00 bf 22 00 00 00 00")
        );
    }

    #[test]
    fn card_failure_is_preserved_but_cp_failure_is_an_error() {
        let mut frame = hex("01 00 0f 02 10 00 01 00 00 00 00 00 6a 82 00 00");
        let reply = parse_sim_transmit_apdu(&frame).unwrap();
        assert_eq!((reply.sw1, reply.sw2), (0x6a, 0x82));
        frame[10] = 2;
        assert!(matches!(
            parse_sim_transmit_apdu(&frame),
            Err(SitError::CpStatus(2))
        ));
    }

    #[test]
    fn malformed_card_lengths_and_truncated_frames_are_rejected() {
        let frame = hex("01 00 47 02 16 00 01 00 00 00 00 00 01 00 00 00 90 00 02 00 62 00");
        assert_eq!(
            parse_sim_open_channel(&frame).unwrap().select.data,
            [0x62, 0]
        );
        for end in 0..frame.len() {
            assert!(parse_sim_open_channel(&frame[..end]).is_err());
        }
        let mut too_long = frame;
        too_long[18..20].copy_from_slice(&257u16.to_le_bytes());
        assert!(matches!(
            parse_sim_open_channel(&too_long),
            Err(SitError::FieldTooLong(_))
        ));
    }
}
