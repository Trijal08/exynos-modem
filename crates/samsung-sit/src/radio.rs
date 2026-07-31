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

    // The two messages do NOT share a value space, and each has its own vendor
    // converter to the Android `RIL_RadioState` (0 OFF, 1 UNAVAILABLE, 10 ON):
    //
    //   GET: ProtocolNetRadioStateRespAdapter::ConvertRilRadioState
    //        (stream.so @ 0x4bf60) -- 0 -> 0, 2..=10 -> 10, everything else -> 1.
    //   IND: ProtocolRadioStateAdapter::ConvertRilRadioState (@ 0x4c0f0) --
    //        a 3-entry table at .rodata 0x2aad0 = {0, 0, 10} for 0..=2, and 1
    //        for anything above.
    //
    // So an indication's 1 means *off* while a GET's 1 means *unavailable*, and
    // a GET reports off as 0. Reading both through one mapping is what made
    // `mm-sit-tool radio off` sit in its poll until it gave up with "SIT radio
    // did not reach state 1": the CP answered 0 fifteen times and every one
    // decoded as unknown.
    Ok(match hdr.id {
        msg_id::GET_RADIO_POWER => match state {
            0 => RadioState::Off,
            2..=10 => RadioState::On,
            _ => RadioState::Unknown,
        },
        _ => match state {
            0 | 1 => RadioState::Off,
            2 => RadioState::On,
            _ => RadioState::Unknown,
        },
    })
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

        assert_eq!(parse_radio_state(&get_on).unwrap(), RadioState::On);
        assert_eq!(parse_radio_state(&get_android_on).unwrap(), RadioState::On);
        assert_eq!(parse_radio_state(&ind_on).unwrap(), RadioState::On);
    }

    /// A whole power cycle off the mainline trace, in the order the CP sent it.
    /// These are the frames the old mapping could not read: nothing in this
    /// sequence ever decoded as `Off`.
    #[test]
    fn a_radio_off_is_visible_in_both_the_poll_and_the_indication() {
        // GET right after SET_RADIO_POWER(1): the CP reports 0, repeatedly.
        let get_off = [1, 0, 1, 8, 16, 0, 0xaa, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        // The indication that accompanies it carries 1 -- the value asked for,
        // not the value GET reports.
        let ind_off = [2, 0, 2, 8, 12, 0, 0, 0, 1, 0, 0, 0];
        // And the one at early boot, before the CP has brought the radio up.
        let ind_boot = [2, 0, 2, 8, 12, 0, 0, 0, 0, 0, 0, 0];

        assert_eq!(parse_radio_state(&get_off).unwrap(), RadioState::Off);
        assert_eq!(parse_radio_state(&ind_off).unwrap(), RadioState::Off);
        assert_eq!(parse_radio_state(&ind_boot).unwrap(), RadioState::Off);
    }

    /// GET's 1 is UNAVAILABLE, not off -- the CP answers it while it is still
    /// coming up (first poll of the session, before any SET_RADIO_POWER).
    #[test]
    fn a_get_of_one_is_unavailable_not_off() {
        let get_unavailable = [1, 0, 1, 8, 16, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0];
        let get_out_of_range = [1, 0, 1, 8, 16, 0, 1, 0, 0, 0, 0, 0, 99, 0, 0, 0];
        let ind_out_of_range = [2, 0, 2, 8, 12, 0, 0, 0, 7, 0, 0, 0];

        assert_eq!(
            parse_radio_state(&get_unavailable).unwrap(),
            RadioState::Unknown
        );
        assert_eq!(
            parse_radio_state(&get_out_of_range).unwrap(),
            RadioState::Unknown
        );
        assert_eq!(
            parse_radio_state(&ind_out_of_range).unwrap(),
            RadioState::Unknown
        );
    }
}
