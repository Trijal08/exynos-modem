// SPDX-License-Identifier: GPL-2.0-only
//
// Hold the AoC telephony PCM (device 4) open in the PREPARED state so the
// modem<->AoC call-audio binding (CMD_AUDIO_OUTPUT_TELEPHONY_MODEM_START,
// fired by the driver's .prepare) stays active.
//
// The voice ASoC component (aoc_alsa_voice.c) exposes only .prepare -- no
// .trigger, no .pointer -- so the PCM can be prepared but never *run*: any
// writei() returns -EIO (which is why aplay dies instantly and tears the
// binding back down). We therefore drive the raw ALSA PCM ioctl interface
// directly: open, HW_PARAMS, PREPARE, then block. Call audio flows
// modem<->AoC<->speaker on its own; we only need the fd held open. Closing it
// (Ctrl-C / kill) issues MODEM_STOP.

use std::io;
use std::os::fd::AsRawFd;

const DEFAULT_PCM: &str = "/dev/snd/pcmC0D4p";

// --- struct snd_pcm_hw_params (asound.h), aarch64 layout (608 bytes) ---
#[repr(C)]
#[derive(Clone, Copy)]
struct SndMask {
    bits: [u32; 8],
}
#[repr(C)]
#[derive(Clone, Copy)]
struct SndInterval {
    min: u32,
    max: u32,
    // openmin:1, openmax:1, integer:1, empty:1
    flags: u32,
}
#[repr(C)]
struct HwParams {
    flags: u32,
    masks: [SndMask; 3],          // ACCESS, FORMAT, SUBFORMAT
    mres: [SndMask; 5],           // reserved
    intervals: [SndInterval; 12], // SAMPLE_BITS .. TICK_TIME (first = 8)
    ires: [SndInterval; 9],       // reserved
    rmask: u32,
    cmask: u32,
    info: u32,
    msbits: u32,
    rate_num: u32,
    rate_den: u32,
    fifo_size: u64,
    reserved: [u8; 64],
}

// Param indices.
const MASK_ACCESS: usize = 0;
const MASK_FORMAT: usize = 1;
const MASK_SUBFORMAT: usize = 2;
const IVAL_CHANNELS: usize = 10 - 8;
const IVAL_RATE: usize = 11 - 8;

const ACCESS_RW_INTERLEAVED: u32 = 3;
const FORMAT_S16_LE: u32 = 2;
const SUBFORMAT_STD: u32 = 0;
const INTERVAL_INTEGER: u32 = 1 << 2;

// ioctl encodings: dir(2)<<30 | size(14)<<16 | type(8)<<8 | nr(8).
// aarch64 musl `ioctl(2)` takes the request as c_int; the bit pattern carries.
const fn iowr(nr: u32, size: usize) -> libc::c_int {
    ((3u32 << 30) | ((size as u32) << 16) | (0x41 << 8) | nr) as libc::c_int
}
const fn io(nr: u32) -> libc::c_int {
    (((0x41u32) << 8) | nr) as libc::c_int
}

fn hw_params_ioctl() -> libc::c_int {
    iowr(0x11, std::mem::size_of::<HwParams>())
}
fn prepare_ioctl() -> libc::c_int {
    io(0x40)
}

impl HwParams {
    fn refine_template(rate: u32, channels: u32) -> HwParams {
        // Start every mask all-ones and every interval full-range, then narrow
        // the ones we care about (tinyalsa's param_init strategy).
        let full_mask = SndMask {
            bits: [0xffff_ffff; 8],
        };
        let full_iv = SndInterval {
            min: 0,
            max: 0xffff_ffff,
            flags: 0,
        };
        let mut p = HwParams {
            flags: 0,
            masks: [full_mask; 3],
            mres: [SndMask { bits: [0; 8] }; 5],
            intervals: [full_iv; 12],
            ires: [SndInterval {
                min: 0,
                max: 0,
                flags: 0,
            }; 9],
            rmask: 0xffff_ffff,
            cmask: 0,
            info: 0xffff_ffff,
            msbits: 0,
            rate_num: 0,
            rate_den: 0,
            fifo_size: 0,
            reserved: [0; 64],
        };
        set_single_bit(&mut p.masks[MASK_ACCESS], ACCESS_RW_INTERLEAVED);
        set_single_bit(&mut p.masks[MASK_FORMAT], FORMAT_S16_LE);
        set_single_bit(&mut p.masks[MASK_SUBFORMAT], SUBFORMAT_STD);
        p.intervals[IVAL_CHANNELS] = fixed(channels);
        p.intervals[IVAL_RATE] = fixed(rate);
        p
    }
}

fn set_single_bit(mask: &mut SndMask, bit: u32) {
    mask.bits = [0; 8];
    mask.bits[(bit >> 5) as usize] |= 1 << (bit & 31);
}

fn fixed(v: u32) -> SndInterval {
    SndInterval {
        min: v,
        max: v,
        flags: INTERVAL_INTEGER,
    }
}

/// Open the telephony PCM, prepare it (fires MODEM_START), and block until the
/// process is signalled. Returns only on error.
pub fn hold(pcm: Option<&str>) -> io::Result<()> {
    let path = pcm.unwrap_or(DEFAULT_PCM);
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)?;
    let fd = f.as_raw_fd();

    let mut params = HwParams::refine_template(16000, 1);
    // SAFETY: `params` is a correctly-sized #[repr(C)] snd_pcm_hw_params and the
    // fd is an open ALSA PCM playback node.
    let rc = unsafe { libc::ioctl(fd, hw_params_ioctl() as _, &mut params as *mut HwParams) };
    if rc < 0 {
        return Err(io::Error::last_os_error())
            .map_err(|e| io::Error::new(e.kind(), format!("SNDRV_PCM_IOCTL_HW_PARAMS: {e}")));
    }
    let rc = unsafe { libc::ioctl(fd, prepare_ioctl() as _) };
    if rc < 0 {
        return Err(io::Error::last_os_error())
            .map_err(|e| io::Error::new(e.kind(), format!("SNDRV_PCM_IOCTL_PREPARE: {e}")));
    }

    println!(
        "voice-hold: {} prepared -- MODEM_START issued, call audio bound.\n\
         Keeping the PCM open; Ctrl-C to release (MODEM_STOP).",
        path
    );
    // Block forever holding the fd; a signal / kill closes it -> MODEM_STOP.
    loop {
        unsafe { libc::pause() };
    }
}
