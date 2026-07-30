//! Network time: the `GET_NITZ_TIME` (0x0955) response.
//!
//! The CP does not run a clock for the AP to read -- it caches the last NITZ
//! the network sent and reports it together with an *age*, so the current time
//! is the timestamp plus the age. A fresh NITZ arrives on every (re-)attach,
//! which is what keeps the cached value from drifting away from the network.
//!
//! The timestamp is UTC; `timezone_quarter_hours` is the network's offset from
//! it and `daylight_saving_hours` is how much of that offset is DST. That is the
//! same split the downstream RIL passes to `NitzTimeBuilder::BuildNitzTime`.

use crate::{expect_ok_response, msg_id, registration::read_plmn, SitError};

/// The last NITZ the CP received, and how stale it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NitzTime {
    /// Full year. The wire carries a 2000-based two-digit year.
    pub year: u16,
    /// Month, 1-12. Note this is *not* the 0-based month of
    /// [`build_set_ap_system_time`](crate::build_set_ap_system_time).
    pub month: u8,
    pub day: u8,
    /// Time of day in **UTC**, not in the network's local time.
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    /// The network's offset from UTC, in quarter-hours; signed (west of
    /// Greenwich is negative).
    pub timezone_quarter_hours: i8,
    /// How many hours of the offset above are daylight saving.
    pub daylight_saving_hours: u8,
    /// ISO day of week: 1 = Monday.
    pub day_of_week: u8,
    /// The PLMN that sent the time.
    pub plmn: String,
    /// Milliseconds since the CP received this NITZ.
    pub age_ms: u64,
}

/// Parse a `GET_NITZ_TIME` (0x0955) response.
///
/// `Ok(None)` means the CP answered but holds no network time -- it has not
/// been handed a NITZ since it booted. That is an ordinary state (an unattached
/// or NITZ-less network), not a malformed frame, so it is not an error; only a
/// short or non-zero-status frame is.
///
/// Field offsets, all HW-derived from a live o2 attach (see
/// `research/sit-protocol.md`): the calendar/clock run `@13..18`, timezone
/// `@19`, DST `@20`, day-of-week `@21`, a six-byte PLMN `@23`, and the age as a
/// `u64le` at `@29`. `@12` and `@22` read 1 whenever a NITZ is cached and are
/// not decoded.
pub fn parse_nitz_time(frame: &[u8]) -> Result<Option<NitzTime>, SitError> {
    expect_ok_response(frame, msg_id::GET_NITZ_TIME)?;
    if frame.len() < 37 {
        return Err(SitError::Truncated);
    }

    let time = NitzTime {
        year: 2000 + frame[13] as u16,
        month: frame[14],
        day: frame[15],
        hour: frame[16],
        minute: frame[17],
        second: frame[18],
        timezone_quarter_hours: frame[19] as i8,
        daylight_saving_hours: frame[20],
        day_of_week: frame[21],
        plmn: read_plmn(&frame[23..]),
        age_ms: u64::from_le_bytes(frame[29..37].try_into().expect("8 bytes")),
    };

    // With no NITZ cached the whole struct reads back zero, and a zero month is
    // the cheapest tell. Range-check the rest too rather than trusting the CP:
    // a bogus timestamp would otherwise reach ModemManager as a real one.
    let sane = (1..=12).contains(&time.month)
        && (1..=31).contains(&time.day)
        && time.hour < 24
        && time.minute < 60
        && time.second < 60;
    Ok(sane.then_some(time))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The captured response, with the live PLMN replaced by the 001/01 test
    /// network: 2026-07-30 16:55:50 UTC, +02:00 including 1 h of DST, on a
    /// Thursday, received 91171 ms before the CP was asked.
    fn captured() -> [u8; 37] {
        let mut f = [0u8; 37];
        f[..8].copy_from_slice(&[1, 0, 0x55, 0x09, 37, 0, 1, 0]);
        f[12] = 1;
        f[13..22].copy_from_slice(&[26, 7, 30, 16, 55, 50, 8, 1, 4]);
        f[22] = 1;
        f[23..29].copy_from_slice(b"00101#");
        f[29..37].copy_from_slice(&91_171u64.to_le_bytes());
        f
    }

    #[test]
    fn nitz_time_from_captured_response() {
        let t = parse_nitz_time(&captured()).unwrap().unwrap();
        assert_eq!(t.year, 2026);
        assert_eq!((t.month, t.day), (7, 30));
        assert_eq!((t.hour, t.minute, t.second), (16, 55, 50));
        assert_eq!(t.timezone_quarter_hours, 8);
        assert_eq!(t.daylight_saving_hours, 1);
        assert_eq!(t.day_of_week, 4);
        assert_eq!(t.plmn, "00101");
        assert_eq!(t.age_ms, 91_171);
    }

    #[test]
    fn western_timezone_is_signed() {
        let mut f = captured();
        f[19] = 0xe0; // -32 quarter-hours = UTC-08:00
        let t = parse_nitz_time(&f).unwrap().unwrap();
        assert_eq!(t.timezone_quarter_hours, -32);
    }

    #[test]
    fn no_cached_nitz_is_not_an_error() {
        let mut f = [0u8; 37];
        f[..8].copy_from_slice(&[1, 0, 0x55, 0x09, 37, 0, 1, 0]);
        assert!(parse_nitz_time(&f).unwrap().is_none());

        // A plausible-looking frame with an impossible field is discarded whole.
        let mut f = captured();
        f[16] = 24; // hour
        assert!(parse_nitz_time(&f).unwrap().is_none());
    }

    #[test]
    fn short_and_mismatched_frames_are_errors() {
        let short = [
            1, 0, 0x55, 0x09, 20, 0, 1, 0, 0, 0, 0, 0, 1, 26, 7, 30, 16, 55, 50, 8,
        ];
        assert!(matches!(parse_nitz_time(&short), Err(SitError::Truncated)));

        let mut wrong_id = captured();
        wrong_id[2] = 0x54;
        assert!(matches!(
            parse_nitz_time(&wrong_id),
            Err(SitError::UnexpectedMessage { .. })
        ));

        let mut failed = captured();
        failed[8] = 2; // non-zero transport status
        assert!(matches!(
            parse_nitz_time(&failed),
            Err(SitError::TransportStatus(2))
        ));
    }
}
