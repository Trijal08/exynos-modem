// SPDX-License-Identifier: GPL-2.0-or-later
//
//! modem-suspend: run by systemd-suspend.service in place of systemd-sleep.
//!
//! The modem saves its settings through us about 90 seconds after they changed,
//! and wakes the system for it. That takes a fraction of a second, but for
//! logind it is a resume like any other: the display comes on and the desktop
//! only suspends again after its idle timeout. Android goes back to sleep as
//! soon as nothing holds a wake lock.
//!
//! So this stays in the suspend job, which keeps logind from announcing the
//! resume, and suspends again unless something happened that a user or a program
//! waits for. A wakeup source or a message of the modem that it does not know
//! ends the job, and the system wakes up normally.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::os::unix::fs::OpenOptionsExt;
use std::process::{exit, Command};
use std::sync::mpsc;
use std::thread::{self, sleep};
use std::time::{Duration, Instant, SystemTime};

use samsung_sit::{msg_type, SitHeader};
use sit_client::{Error, SitClient, DEFAULT_SOCKET_DIR};

const SYSTEMD_SLEEP: &str = "/usr/lib/systemd/systemd-sleep";
const WAKEUP_COUNT: &str = "/sys/power/wakeup_count";
const WAKEUP_CLASS: &str = "/sys/class/wakeup";
const WAKE_LOCK: &str = "/sys/power/wake_lock";

/// Held by exynos-modem while the modem transfers a file.
const SAVE_LOCK: &str = "exynos-modem-rfs";

/// Wakeup sources that follow from the modem being awake, or that come with
/// every resume. An event of any other one is a reason to wake up.
const QUIET_SOURCES: [&str; 3] = [SAVE_LOCK, "bluetooth", "gnss-kepler"];

/// Its first tap also has a wakeup event, but only a gesture has a key.
const GESTURE_SOURCE: &str = "aoc-gesture-wake";
const GESTURE_INPUT: &str = "/dev/input/by-path/platform-aoc-gesture-wake-event";
const O_NONBLOCK: i32 = 0o4000;
const INPUT_EVENT_SIZE: usize = 24;
const EV_KEY: u16 = 1;

/// The modem is judged by what it says, its wakeup source has the name of a PCI
/// device.
const MODEM_DRIVER: &str = "s5xxx-modem";

/// Indications the modem sends on its own while it is camped on a cell. What
/// runs as a system service still gets them before the system sleeps again.
const QUIET_INDICATIONS: [u16; 13] = [
    0x000d, // EMERGENCY_CALL_LIST_IND
    0x0303, // SIM toolkit, from the background applet of the SIM
    0x0306, // SIM toolkit, same
    0x0604, // DATA_CALL_LIST_CHANGED
    0x070e, // SERVING_NETWORK
    0x0720, // SIT_IND_AC_BARRING_INFO
    0x0742, // SIT_IND_PHYSICAL_CHANNEL_CONFIG
    0x074b, // BARRING_INFO_CHANGED
    0x0905, // NITZ_TIME_RECEIVED
    0x0906, // SIGNAL_STRENGTH_CHANGED
    0x0945, // no name, sent when the radio goes idle
    0x0c14, // SIT_SET_GPS_SUPL_NI_READY
    0x0d05, // AIMS_REGISTRATION, renewed every hour
];

/// How long the modem gets to say why it woke the system. A reason to wake up
/// ends it early.
const SETTLE: Duration = Duration::from_millis(1500);
const POLL: Duration = Duration::from_millis(50);
const SAVE_TIMEOUT: Duration = Duration::from_secs(5);
const COUNT_TIMEOUT: Duration = Duration::from_secs(5);
const RETRY_DELAY: Duration = Duration::from_secs(1);
/// A sleep shorter than this counts as a failure. After too many in a row
/// something keeps the system from sleeping, and logind may as well know.
const SHORT_SLEEP: Duration = Duration::from_secs(10);
const MAX_FAILURES: u32 = 10;

type Events = BTreeMap<String, u64>;

fn wakeup_events() -> Events {
    let mut events = Events::new();
    let Ok(dir) = fs::read_dir(WAKEUP_CLASS) else {
        return events;
    };
    for source in dir.flatten() {
        let driver = fs::read_link(source.path().join("device/driver"));
        if driver.is_ok_and(|d| d.ends_with(MODEM_DRIVER)) {
            continue;
        }
        let read = |attr| fs::read_to_string(source.path().join(attr)).unwrap_or_default();
        let count: u64 = read("event_count").trim().parse().unwrap_or(0);
        *events.entry(read("name").trim().to_string()).or_default() += count;
    }
    events
}

/// The wakeup sources that had an event since `before`.
fn changed(before: &Events, after: &Events) -> Vec<String> {
    after
        .iter()
        .filter(|(name, count)| **count > before.get(*name).copied().unwrap_or(0))
        .map(|(name, _)| name.clone())
        .collect()
}

fn save_running() -> bool {
    fs::read_to_string(WAKE_LOCK)
        .map(|locks| locks.split_whitespace().any(|name| name == SAVE_LOCK))
        .unwrap_or(false)
}

/// Have the kernel refuse to suspend when a wakeup event comes in from now on.
/// Reading the count waits for the events in progress, with no limit.
fn arm_wakeup_count() -> bool {
    let (tx, rx) = mpsc::channel();

    thread::spawn(move || {
        let _ = tx.send(fs::read_to_string(WAKEUP_COUNT));
    });
    match rx.recv_timeout(COUNT_TIMEOUT) {
        Ok(Ok(count)) => fs::write(WAKEUP_COUNT, count.trim()).is_ok(),
        _ => false,
    }
}

/// Everything the modem said until it was quiet for `wait`.
fn drain(ports: &mut [SitClient], wait: Duration) -> Result<Vec<u16>, Error> {
    let until = Instant::now() + wait;
    let mut ids = Vec::new();

    for port in ports {
        loop {
            let left = until.saturating_duration_since(Instant::now());
            match port.read_frame(left.max(Duration::from_millis(1))) {
                Ok(frame) => match SitHeader::parse(&frame) {
                    Ok(h) if h.msg_type == msg_type::INDICATION => ids.push(h.id),
                    _ => {}
                },
                Err(Error::Timeout) => break,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(ids)
}

/// Whether nothing happened that anybody has to know about. Keys, alarms,
/// chargers and so on all have a wakeup source, calls and messages an
/// indication, and gestures a key.
fn quiet(sources: &[String], indications: &[u16], gesture: bool) -> bool {
    !gesture
        && sources
            .iter()
            .all(|s| s == GESTURE_SOURCE || QUIET_SOURCES.contains(&s.as_str()))
        && indications.iter().all(|i| QUIET_INDICATIONS.contains(i))
}

/// Whether a key was pressed in a run of struct input_event.
fn has_key_press(events: &[u8]) -> bool {
    events.chunks_exact(INPUT_EVENT_SIZE).any(|e| {
        u16::from_ne_bytes([e[16], e[17]]) == EV_KEY
            && i32::from_ne_bytes([e[20], e[21], e[22], e[23]]) == 1
    })
}

/// A gesture since the last call.
fn gesture(input: &mut Option<File>) -> bool {
    let mut buf = [0; 64 * INPUT_EVENT_SIZE];
    let mut pressed = false;

    if let Some(input) = input {
        while let Ok(n) = input.read(&mut buf) {
            if n == 0 {
                break;
            }
            pressed |= has_key_press(&buf[..n]);
        }
    }
    pressed
}

fn suspend() -> Result<bool, std::io::Error> {
    Ok(Command::new(SYSTEMD_SLEEP).arg("suspend").status()?.success())
}

fn connect() -> Result<Vec<SitClient>, Error> {
    (0..2)
        .map(|n| SitClient::connect_proxy(format!("{DEFAULT_SOCKET_DIR}/{n}").as_ref()))
        .collect()
}

fn run() -> Result<bool, std::io::Error> {
    let mut ports = match connect() {
        Ok(ports) => ports,
        Err(e) => {
            eprintln!("cannot listen to the modem: {e}");
            for _ in 0..MAX_FAILURES {
                if suspend()? {
                    return Ok(true);
                }
                sleep(RETRY_DELAY);
            }
            return Ok(false);
        }
    };
    let mut input = OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(GESTURE_INPUT)
        .ok();
    let mut failures = 0;
    // Carried from one round to the next, so that nothing gets lost in between
    let mut before = wakeup_events();

    loop {
        if !arm_wakeup_count() {
            eprintln!("a wakeup event is in progress");
        }
        // From here on the kernel notices, look at what came in until now
        let mut indications = drain(&mut ports, Duration::ZERO).unwrap_or_default();
        let sources = changed(&before, &wakeup_events());
        if !quiet(&sources, &indications, gesture(&mut input)) {
            eprintln!("not sleeping: sources {sources:?}, modem {indications:04x?}");
            return Ok(true);
        }

        let start = SystemTime::now();
        // A transfer that is cut off stays stuck until the modem reboots
        let suspended = if save_running() { false } else { suspend()? };
        let slept = start.elapsed().unwrap_or_default();

        let settle = Instant::now();
        let mut pressed = false;
        let (after, sources, again) = loop {
            match drain(&mut ports, POLL) {
                Ok(ids) => indications.extend(ids),
                Err(e) => {
                    eprintln!("lost the modem: {e}");
                    return Ok(suspended);
                }
            }
            pressed |= gesture(&mut input);

            let after = wakeup_events();
            let sources = changed(&before, &after);
            // Without the keys, every tap has to count
            pressed |= input.is_none() && sources.iter().any(|s| s == GESTURE_SOURCE);
            let again = quiet(&sources, &indications, pressed);
            let limit = if save_running() { SAVE_TIMEOUT } else { SETTLE };
            if !again || settle.elapsed() >= limit {
                break (after, sources, again);
            }
        };
        eprintln!(
            "{} after {} s: sources {sources:?}, modem {indications:04x?}{}",
            if suspended { "woke up" } else { "did not sleep" },
            slept.as_secs(),
            if again { ", sleeping again" } else { "" },
        );
        if !again {
            return Ok(suspended);
        }
        before = after;

        if suspended && slept >= SHORT_SLEEP {
            failures = 0;
            continue;
        }
        failures += 1;
        if failures == MAX_FAILURES {
            eprintln!("the system does not stay asleep, giving up");
            return Ok(suspended);
        }
        // What is still busy from the last resume gets more time each round
        sleep(RETRY_DELAY * failures);
    }
}

fn main() {
    match run() {
        Ok(true) => {}
        Ok(false) => exit(1),
        Err(e) => {
            eprintln!("cannot run {SYSTEMD_SLEEP}: {e}");
            exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn only_what_nobody_waits_for_is_quiet() {
        let save = names(&["bluetooth", SAVE_LOCK]);
        assert!(quiet(&save, &[0x0906, 0x0604], false));
        assert!(quiet(&[], &[0x0306, 0x0303], false));
        assert!(quiet(&[], &[0x0d05], false));
        // A call and messages, also together with a save
        assert!(!quiet(&save, &[0x0906, 0x010c], false));
        assert!(!quiet(&[], &[0x0306, 0x0d1e], false));
        assert!(!quiet(&[], &[0x0009], false));
        // One tap, and two
        assert!(quiet(&names(&[GESTURE_SOURCE]), &[], false));
        assert!(!quiet(&names(&[GESTURE_SOURCE]), &[], true));
        // A key, an alarm
        assert!(!quiet(&names(&[SAVE_LOCK, "gpio-keys"]), &[], false));
        assert!(!quiet(&names(&["s2mpg10-rtc"]), &[], false));
    }

    #[test]
    fn a_key_press_is_found() {
        let event = |kind: u16, value: i32| {
            let mut e = [0; INPUT_EVENT_SIZE];
            e[16..18].copy_from_slice(&kind.to_ne_bytes());
            e[20..24].copy_from_slice(&value.to_ne_bytes());
            e
        };
        assert!(has_key_press(&[event(0, 0), event(EV_KEY, 1)].concat()));
        assert!(!has_key_press(&[event(EV_KEY, 0), event(0, 1)].concat()));
    }

    #[test]
    fn a_source_that_appears_counts_from_zero() {
        let before = Events::from([("a".into(), 3), ("b".into(), 1)]);
        let after = Events::from([("a".into(), 3), ("b".into(), 2), ("c".into(), 1)]);
        assert_eq!(changed(&before, &after), names(&["b", "c"]));
    }
}
