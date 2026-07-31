//! Radio power state: `SET_RADIO_POWER` (0x0800) / `GET_RADIO_POWER` (0x0801)
//! responses and the `RADIO_STATE_CHANGED` (0x0802) indication.

use crate::{expect_message, le32, msg_id, msg_type, SitError, HEADER_SIZE, STATUS_SIZE};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RadioState {
    Unknown = 0,
    Off = 1,
    On = 2,
}

/// Parse a `GET_RADIO_POWER` (0x0801) response or a `RADIO_STATE_CHANGED`
/// (0x0802) indication.
///
/// `SET_RADIO_POWER` (0x0800) is deliberately *not* accepted: its reply carries
/// no state. A successful one is 13 bytes whose single payload byte is zero,
/// and the 12-byte reply the CP sends when the radio is already in the
/// requested state is an ordinary error response -- status `2`
/// (`GENERIC_FAILURE`) at `@10`, which [`expect_message`] now reports. An
/// earlier reading took that byte for the resulting state, which happened to
/// agree only because [`RadioState::On`] is also 2; asking for *off* while
/// already off decoded as "on".
pub fn parse_radio_state(frame: &[u8]) -> Result<RadioState, SitError> {
    let hdr = expect_message(
        frame,
        &[
            (msg_id::GET_RADIO_POWER, msg_type::RESPONSE),
            (msg_id::RADIO_STATE_CHANGED, msg_type::INDICATION),
        ],
    )?;

    // The response carries the state past its status word; the indication has
    // neither token nor status, so its payload starts right after the header.
    let state = if hdr.id == msg_id::GET_RADIO_POWER {
        le32(frame, HEADER_SIZE + STATUS_SIZE)?
    } else {
        le32(frame, HEADER_SIZE)?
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
        _ => Ok(match state {
            0 | 1 => RadioState::Unknown,
            2 => RadioState::On,
            _ => RadioState::Off,
        }),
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
