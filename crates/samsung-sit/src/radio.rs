//! Radio power state: `SET_RADIO_POWER` (0x0800) / `GET_RADIO_POWER` (0x0801)
//! responses and the `RADIO_STATE_CHANGED` (0x0802) indication.

use crate::{expect_message, le16, le32, msg_id, msg_type, SitError, HEADER_SIZE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RadioState {
    Unknown = 0,
    Off = 1,
    On = 2,
}

pub fn parse_radio_state(frame: &[u8]) -> Result<RadioState, SitError> {
    let hdr = expect_message(
        frame,
        &[
            (msg_id::SET_RADIO_POWER, msg_type::RESPONSE),
            (msg_id::GET_RADIO_POWER, msg_type::RESPONSE),
            (msg_id::RADIO_STATE_CHANGED, msg_type::INDICATION),
        ],
    )?;

    // The "already in state" SET reply is 12 bytes with the state overlaid as a
    // u16 at offset 10; everything else carries a u32 (at 12 for GET, else 8).
    let state = if hdr.id == msg_id::SET_RADIO_POWER && frame.len() == 12 {
        le16(frame, 10)? as u32
    } else {
        let off = if hdr.id == msg_id::GET_RADIO_POWER {
            12
        } else {
            HEADER_SIZE
        };
        le32(frame, off)?
    };

    match hdr.id {
        // GET normalizes 2..10 all to radio-on.
        msg_id::GET_RADIO_POWER => match state {
            0 => Ok(RadioState::Unknown),
            1 => Ok(RadioState::Off),
            2..=10 => Ok(RadioState::On),
            other => Err(SitError::Unsupported {
                what: "radio state",
                value: other as usize,
            }),
        },
        msg_id::RADIO_STATE_CHANGED => Ok(match state {
            0 | 1 => RadioState::Unknown,
            2 => RadioState::On,
            _ => RadioState::Off,
        }),
        _ => match state {
            0 => Ok(RadioState::Unknown),
            1 => Ok(RadioState::Off),
            2 => Ok(RadioState::On),
            other => Err(SitError::Unsupported {
                what: "radio state",
                value: other as usize,
            }),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radio_states() {
        // Byte-exact captured frames.
        let get_on = [1, 0, 1, 8, 16, 0, 1, 0, 0, 0, 0, 0, 2, 0, 0, 0];
        let get_android_on = [1, 0, 1, 8, 16, 0, 1, 0, 0, 0, 0, 0, 10, 0, 0, 0];
        let ind_on = [2, 0, 2, 8, 12, 0, 0, 0, 2, 0, 0, 0];
        let ind_unknown = [2, 0, 2, 8, 12, 0, 0, 0, 1, 0, 0, 0];

        assert_eq!(parse_radio_state(&get_on).unwrap(), RadioState::On);
        assert_eq!(parse_radio_state(&get_android_on).unwrap(), RadioState::On);
        assert_eq!(parse_radio_state(&ind_on).unwrap(), RadioState::On);
        assert_eq!(
            parse_radio_state(&ind_unknown).unwrap(),
            RadioState::Unknown
        );
    }
}
