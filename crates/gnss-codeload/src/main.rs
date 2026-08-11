//! Start the Samsung KEPLER GNSS receiver.
//!
//! The receiver is a coprocessor beside the Exynos CP: its firmware lives in a
//! window of CP shared memory, and the command train that makes the CP start it
//! from there runs over CP link channel 0xf0.  The mainline driver exposes both
//! halves on `/dev/gnss_boot0` -- the channel as `read`/`write`, the window as
//! `IOCTL_LOAD_GNSS_IMAGE` -- so this is the whole of the codeload.
//!
//! Every constant here was read off the wire from the stock `gnssd` on
//! 2026-08-10 (two cold boots and one warm restart), not from a third-party
//! fork; `docs/subsystems/gps.md` tabulates the capture and how it was taken.
//! Three things that capture settled, each of which is easy to get wrong:
//!
//!   * The receiver cannot be touched until the **CP is up**.  The stock daemon
//!     polls the modem state at 1 Hz and starts only at ONLINE.
//!   * The image is staged **twice**: the whole file at window offset 0, then
//!     the header block *from file offset 4* back to window offset 0, which
//!     drops the image's 4-byte leading magic so the header sits at the base.
//!     Staging only the file leaves a window the stock stack never produces.
//!   * The train **branches**: `INIT`'s reply reports the receiver's state, and
//!     a receiver that is already running is torn down rather than powered on.
//!
//! What is deliberately not here: the periodic `(0x24, 0x23, 0x23)` poll that
//! follows the codeload in the stock capture.  It is a status read, not part of
//! starting the receiver -- `--poll` runs one round of it as a sign of life.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// ioctl encoding (asm-generic): dir[31:30] size[29:16] type[15:8] nr[7:0].
const fn io(t: u32, nr: u32) -> u32 {
    (t << 8) | nr
}
const fn iow(t: u32, nr: u32, sz: u32) -> u32 {
    (1 << 30) | (sz << 16) | (t << 8) | nr
}

const MAGIC: u32 = b'o' as u32;
/// On `/dev/umts_boot0`; returns `enum modem_state` as the ioctl result.
const IOCTL_GET_CP_STATUS: u32 = io(MAGIC, 0x27);
/// On `/dev/gnss_boot0`; stages one chunk into the shared window.
const IOCTL_LOAD_GNSS_IMAGE: u32 = iow(MAGIC, 0x41, 16);

const CP_STATE_ONLINE: i32 = 4;

/// `struct s5300_gnss_image` -- note the pointer comes *first*, unlike
/// downstream's `struct gnss_image`, so the layout is the same for 32- and
/// 64-bit callers.
#[repr(C, packed)]
struct GnssImage {
    binary: u64,
    size: u32,
    offset: u32,
}

// Commands.  Low byte is the subcommand, high byte the group: 0x02 control,
// 0x0e loader.  The control commands are a bare 2-byte write.
const OP_INIT: u16 = 0x0201;
const OP_POWER_ON: u16 = 0x0202;
const OP_ASSERT_RESET: u16 = 0x0203;
const OP_RELEASE_RESET: u16 = 0x0204;
const OP_LOAD: u16 = 0x0e05;
const OP_BLC: u16 = 0x0e09;

/// The one `BLC` that is part of the codeload; everything after it in the stock
/// capture is the status poll.
const BLC_START: (u32, u32) = (0x0002_0020, 0x6000_0001);
/// Sent instead of `POWER_ON` when `INIT` reports the receiver already running.
const BLC_TEARDOWN: (u32, u32) = (0x0102_0000, 0);
/// The status poll: a counter read, used here only to show signs of life.
const BLC_POLL: [(u32, u32); 3] = [(0x0024_0000, 0), (0x0023_0000, 0), (0x0023_0000, 0)];

/// Pixel 9a policy serialized by stock `gnssd` into the second staging block.
///
/// Android obtains most of these values from `gps.cfg`; ACT-L5 falls back to
/// ACT, customer 4 is the parser default, and product model 0x1f is hard-coded
/// by `getProductModel()`.  Keeping them named makes the board policy explicit
/// without claiming compatibility with the vendor daemon's much larger config
/// file.  The offsets are window/header offsets, four bytes before their
/// positions in `kepler.bin`.
struct TeguHeaderConfig {
    rf_misc_ctrl: u32,
    aiding_configuration: u32,
    mems_data_configuration: u32,
    act: u8,
    act_l5: u8,
    sdl_bypass: bool,
    android_measurement_corrections: bool,
    constellation_constraints: u16,
    scheduling_enabled: bool,
    dcxo_crystal_type: u8,
    customer: u8,
    product_model: u8,
    mailbox_disabled: u8,
    watchdog_period: u16,
    vdr_high_distance: u32,
    vdr_low_distance: u32,
    vdr_high_time: u32,
    vdr_low_time: u32,
    timemark_option: u8,
}

const TEGU_HEADER_CONFIG: TeguHeaderConfig = TeguHeaderConfig {
    rf_misc_ctrl: 0x8000_8001,
    aiding_configuration: 0x0002_0046,
    mems_data_configuration: 5,
    act: 5,
    act_l5: 5,
    sdl_bypass: true,
    android_measurement_corrections: true,
    constellation_constraints: 0x602f,
    scheduling_enabled: true,
    dcxo_crystal_type: 1,
    customer: 4,
    product_model: 0x1f,
    mailbox_disabled: 0,
    watchdog_period: 0,
    vdr_high_distance: 200,
    vdr_low_distance: 200,
    vdr_high_time: 20,
    vdr_low_time: 20,
    timemark_option: 1,
};

const TEGU_HEADER_LEN: usize = 912;
/// FNV-1a over the complete known input header and stock staged header.
const TEGU_HEADER_INPUT_FNV64: u64 = 0x130d_19c4_9b54_df0e;
const TEGU_HEADER_STAGED_FNV64: u64 = 0x4b22_85df_989b_80c9;

/// `INIT` reply `payload[0]`.
const STATE_OFF: u8 = 0;
const STATE_RUNNING: u8 = 1;
const STATE_RESET: u8 = 2;

/// The CP answered every command within a few ms in the capture; the slowest was
/// the `LOAD` that follows the 1 MB stage, at ~80 ms.
const REPLY_TIMEOUT: i32 = 2000;

fn err<E: std::fmt::Display>(msg: E) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.to_string())
}

fn fnv1a64(bytes: &[u8]) -> u64 {
    bytes.iter().fold(0xcbf2_9ce4_8422_2325, |hash, byte| {
        (hash ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
    })
}

fn put_u16(header: &mut [u8], offset: usize, value: u16) {
    header[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(header: &mut [u8], offset: usize, value: u32) {
    header[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

fn set_u32_flag(header: &mut [u8], offset: usize, mask: u32, enabled: bool) {
    let mut bytes = [0; 4];
    bytes.copy_from_slice(&header[offset..offset + 4]);
    let old = u32::from_le_bytes(bytes);
    put_u32(
        header,
        offset,
        if enabled { old | mask } else { old & !mask },
    );
}

fn configure_tegu_header(header: &mut [u8]) -> io::Result<()> {
    if header.len() != TEGU_HEADER_LEN || fnv1a64(header) != TEGU_HEADER_INPUT_FNV64 {
        return Err(err(format!(
            "unsupported firmware header ({} bytes, hash {:#018x})",
            header.len(),
            fnv1a64(header)
        )));
    }

    let config = &TEGU_HEADER_CONFIG;
    put_u32(header, 0x00c, config.rf_misc_ctrl);
    put_u32(header, 0x018, config.aiding_configuration);
    put_u32(header, 0x01c, config.mems_data_configuration);
    header[0x028] = config.act;
    header[0x029] = config.act_l5;
    set_u32_flag(header, 0x02c, 1 << 0, config.sdl_bypass);
    set_u32_flag(
        header,
        0x02c,
        1 << 10,
        config.android_measurement_corrections,
    );
    put_u16(header, 0x20e, config.constellation_constraints);
    set_u32_flag(header, 0x23c, 1 << 0, config.scheduling_enabled);
    header[0x256] = config.dcxo_crystal_type;
    header[0x289] = config.customer;
    header[0x28a] = config.product_model;
    header[0x325] = config.mailbox_disabled;
    put_u16(header, 0x330, config.watchdog_period);
    put_u32(header, 0x340, config.vdr_high_distance);
    put_u32(header, 0x344, config.vdr_low_distance);
    put_u32(header, 0x348, config.vdr_high_time);
    put_u32(header, 0x34c, config.vdr_low_time);
    header[0x38c] = config.timemark_option;

    if fnv1a64(header) != TEGU_HEADER_STAGED_FNV64 {
        return Err(err(
            "configured firmware header does not match stock readback",
        ));
    }
    Ok(())
}

/// The 14-byte packed command body, kept separate from the I/O so the wire
/// format can be checked against the capture in tests.
fn encode14(opcode: u16, a: u32, b: u32, c: u32) -> [u8; 14] {
    let mut buf = [0u8; 14];
    buf[0..2].copy_from_slice(&opcode.to_le_bytes());
    buf[2..6].copy_from_slice(&a.to_le_bytes());
    buf[6..10].copy_from_slice(&b.to_le_bytes());
    buf[10..14].copy_from_slice(&c.to_le_bytes());
    buf
}

/// One reply: `{ u8 sub; u8 len; u8 status; u8 payload[len - 1]; }`.
struct Reply {
    sub: u8,
    status: u8,
    payload: Vec<u8>,
}

fn poll_in(fd: RawFd, ms: i32) -> io::Result<bool> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    let r = unsafe { libc::poll(&mut pfd, 1, ms) };
    if r < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(r > 0 && (pfd.revents & libc::POLLIN) != 0)
}

struct Boot {
    dev: File,
    verbose: bool,
}

impl Boot {
    /// Discard replies already queued on the channel.
    ///
    /// Every command here reads back the reply it expects, so a run that dies
    /// part-way leaves one behind.  The next run then reads *that* as the
    /// answer to its first command and is one reply out of step for good,
    /// failing on a mismatched opcode rather than on anything real -- and
    /// failing that way leaves another stale reply, so it never recovers on
    /// its own.  Start from a known-empty channel instead.
    fn drain(&mut self) {
        let mut buf = [0u8; 256];
        while poll_in(self.dev.as_raw_fd(), 0).unwrap_or(false) {
            match self.dev.read(&mut buf) {
                Ok(n) if n > 0 => {
                    if self.verbose {
                        eprintln!("  ** discarded stale reply: {:02x?}", &buf[..n]);
                    }
                }
                _ => break,
            }
        }
    }

    /// Read one reply, or time out.  The stock daemon reads with a 256-byte
    /// buffer on a thread of its own; one channel message arrives per read.
    fn read_reply(&mut self, ms: i32) -> io::Result<Reply> {
        if !poll_in(self.dev.as_raw_fd(), ms)? {
            return Err(err("timed out waiting for a reply"));
        }
        let mut buf = [0u8; 256];
        let n = self.dev.read(&mut buf)?;
        if n < 2 {
            return Err(err(format!("short reply ({n} bytes)")));
        }
        let sub = buf[0];
        let len = buf[1] as usize;
        // len counts the bytes after it; status is the first of them.
        if len == 0 || 2 + len > n {
            return Err(err(format!(
                "reply {sub:#04x} claims {len} bytes, read {n}: {:02x?}",
                &buf[..n]
            )));
        }
        let reply = Reply {
            sub,
            status: buf[2],
            payload: buf[3..2 + len].to_vec(),
        };
        if self.verbose {
            eprintln!(
                "  <- sub={:#04x} status={} payload={:02x?}",
                reply.sub, reply.status, reply.payload
            );
        }
        Ok(reply)
    }

    /// Write one command and pace against its reply, as the stock daemon does.
    fn cmd(&mut self, name: &str, bytes: &[u8]) -> io::Result<Reply> {
        if self.verbose {
            eprintln!("  -> {name} {:02x?}", bytes);
        }
        let n = self.dev.write(bytes)?;
        if n != bytes.len() {
            return Err(err(format!("{name}: short write ({n}/{})", bytes.len())));
        }
        let reply = self.read_reply(REPLY_TIMEOUT)?;
        // The reply echoes the command's low opcode byte.
        if reply.sub != bytes[0] {
            return Err(err(format!(
                "{name}: reply for {:#04x}, expected {:#04x}",
                reply.sub, bytes[0]
            )));
        }
        if reply.status != 0 {
            return Err(err(format!("{name}: status {}", reply.status)));
        }
        Ok(reply)
    }

    fn op(&mut self, name: &str, opcode: u16) -> io::Result<Reply> {
        self.cmd(name, &opcode.to_le_bytes())
    }

    /// `{ __le16 opcode; __le32 a; __le32 b; __le32 c; }`, packed -- 14 bytes.
    /// `LOAD` is (addr, reserved, size) and `BLC` is (field0, arg, pad), so the
    /// third word is not always padding.
    fn cmd14(&mut self, name: &str, opcode: u16, a: u32, b: u32, c: u32) -> io::Result<Reply> {
        self.cmd(name, &encode14(opcode, a, b, c))
    }

    /// `LOAD`: @addr is the segment's offset *in the file*, not a window address.
    fn load(&mut self, addr: u32, size: u32) -> io::Result<Reply> {
        self.cmd14(
            &format!("LOAD(addr={addr}, size={size})"),
            OP_LOAD,
            addr,
            0,
            size,
        )
    }

    /// `BLC`: a subcommand selector in @field0 and its argument in @arg.
    fn blc(&mut self, name: &str, field0: u32, arg: u32) -> io::Result<Reply> {
        self.cmd14(name, OP_BLC, field0, arg, 0)
    }

    /// Stage @data at @offset in the shared firmware window.
    fn stage(&mut self, data: &[u8], offset: u32) -> io::Result<()> {
        let img = GnssImage {
            binary: data.as_ptr() as u64,
            size: data.len() as u32,
            offset,
        };
        let r = unsafe {
            libc::ioctl(
                self.dev.as_raw_fd(),
                IOCTL_LOAD_GNSS_IMAGE as _,
                &img as *const GnssImage as *mut libc::c_void,
            )
        };
        if r < 0 {
            return Err(err(format!(
                "IOCTL_LOAD_GNSS_IMAGE({} bytes at {offset}): {}",
                data.len(),
                io::Error::last_os_error()
            )));
        }
        if self.verbose {
            eprintln!("  ** staged {} bytes at window offset {offset}", data.len());
        }
        Ok(())
    }
}

/// Wait for the CP to reach ONLINE.  Nothing on the GNSS side works before
/// this: the firmware window is CP shared memory and channel 0xf0 is a CP link
/// channel, so the stock daemon gates its whole start-up on the same thing.
fn wait_for_cp(path: &PathBuf, timeout: Duration) -> io::Result<()> {
    let dev = File::open(path).map_err(|e| err(format!("cannot open {}: {e}", path.display())))?;
    let deadline = Instant::now() + timeout;
    let mut last = i32::MIN;
    loop {
        let st = unsafe { libc::ioctl(dev.as_raw_fd(), IOCTL_GET_CP_STATUS as _) };
        if st == CP_STATE_ONLINE {
            return Ok(());
        }
        if st != last {
            eprintln!("waiting for CP (modem state {st})");
            last = st;
        }
        if Instant::now() >= deadline {
            return Err(err(format!("CP not ONLINE after {timeout:?} (state {st})")));
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

struct Args {
    firmware: PathBuf,
    boot_dev: PathBuf,
    cp_dev: PathBuf,
    cp_wait: u64,
    poll: bool,
    verbose: bool,
}

fn parse_args() -> Result<Args, lexopt::Error> {
    use lexopt::prelude::*;

    let mut args = Args {
        firmware: PathBuf::from("/lib/firmware/kepler.bin"),
        boot_dev: PathBuf::from("/dev/gnss_boot0"),
        cp_dev: PathBuf::from("/dev/umts_boot0"),
        cp_wait: 60,
        poll: false,
        verbose: false,
    };
    let mut parser = lexopt::Parser::from_env();
    while let Some(arg) = parser.next()? {
        match arg {
            Short('f') | Long("firmware") => args.firmware = parser.value()?.into(),
            Long("boot-dev") => args.boot_dev = parser.value()?.into(),
            Long("cp-dev") => args.cp_dev = parser.value()?.into(),
            Long("cp-wait") => args.cp_wait = parser.value()?.parse()?,
            Long("poll") => args.poll = true,
            Short('v') | Long("verbose") => args.verbose = true,
            Short('h') | Long("help") => {
                println!(
                    "usage: gnss-codeload [-f kepler.bin] [--boot-dev /dev/gnss_boot0]\n\
                     \x20                    [--cp-dev /dev/umts_boot0] [--cp-wait SECS]\n\
                     \x20                    [--poll] [-v]"
                );
                std::process::exit(0);
            }
            _ => return Err(arg.unexpected()),
        }
    }
    Ok(args)
}

fn run() -> io::Result<()> {
    let args = parse_args().map_err(err)?;

    let fw = std::fs::read(&args.firmware)
        .map_err(|e| err(format!("cannot read {}: {e}", args.firmware.display())))?;
    // The header block's size is the u32 at file offset 4 (0x390 in both images
    // seen so far); the LOAD that describes it names offset 4 as its start.
    if fw.len() < 8 {
        return Err(err(format!("{} is too small", args.firmware.display())));
    }
    let hdr_len = u32::from_le_bytes(fw[4..8].try_into().unwrap()) as usize;
    if hdr_len < 8 || 4 + hdr_len > fw.len() {
        return Err(err(format!(
            "implausible header size {hdr_len} at file offset 4"
        )));
    }
    eprintln!(
        "firmware {} ({} bytes, header block {hdr_len} at offset 4)",
        args.firmware.display(),
        fw.len()
    );

    // Validate the complete known header and construct the stock second-stage
    // block before opening either device. An unsupported image must not leave
    // a reset receiver or a partially loaded firmware behind.
    let mut header = fw[4..4 + hdr_len].to_vec();
    configure_tegu_header(&mut header)?;

    wait_for_cp(&args.cp_dev, Duration::from_secs(args.cp_wait))?;

    let dev = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&args.boot_dev)
        .map_err(|e| err(format!("cannot open {}: {e}", args.boot_dev.display())))?;
    let mut boot = Boot {
        dev,
        verbose: args.verbose,
    };
    boot.drain();

    // INIT three times, as the stock daemon does; the last reply is the one
    // whose state decides the path.
    let mut state = STATE_OFF;
    for _ in 0..3 {
        let r = boot.op("INIT", OP_INIT)?;
        state = *r.payload.first().unwrap_or(&STATE_OFF);
    }
    eprintln!("receiver state after INIT: {state}");

    match state {
        STATE_RUNNING => {
            // Warm path: the receiver is already up, so tear it down instead of
            // powering it on -- the stock daemon never sends POWER_ON here.
            eprintln!("receiver already running; resetting it");
            boot.blc("BLC(teardown)", BLC_TEARDOWN.0, BLC_TEARDOWN.1)?;
            boot.op("ASSERT_RESET", OP_ASSERT_RESET)?;
            boot.op("RELEASE_RESET", OP_RELEASE_RESET)?;
            let r = boot.op("INIT", OP_INIT)?;
            state = *r.payload.first().unwrap_or(&STATE_OFF);
            if state != STATE_RESET {
                eprintln!("warning: state {state} after reset, expected {STATE_RESET}");
            }
        }
        // Already reset and waiting for an image: this is exactly where the warm
        // path above leaves the receiver, so start staging from here. Sending
        // POWER_ON instead wedges it -- the receiver stops answering and every
        // later run fails the same way, because nothing takes it out of this
        // state. That is a dead receiver, and it looks like dead hardware
        // rather than a wrong command: the reply that comes back is the
        // previous INIT's, so the failure surfaces as a mismatched opcode.
        STATE_RESET => eprintln!("receiver already reset; staging straight away"),
        _ => {
            boot.op("POWER_ON", OP_POWER_ON)?;
            boot.op("ASSERT_RESET", OP_ASSERT_RESET)?;
            boot.op("RELEASE_RESET", OP_RELEASE_RESET)?;
        }
    }

    // Stage and describe, twice.  The second pass is what puts the header block
    // at the window's base with the leading magic dropped; without it the window
    // is not what the stock stack leaves behind.
    boot.stage(&fw, 0)?;
    boot.load(0, fw.len() as u32)?;
    boot.stage(&header, 0)?;
    boot.load(4, hdr_len as u32)?;

    boot.blc("BLC(start)", BLC_START.0, BLC_START.1)?;
    eprintln!("codeload sent");

    if args.poll {
        // The counter in these replies advances while the receiver runs, which
        // is the cheapest evidence that it actually started.
        for (a, b) in BLC_POLL {
            let r = boot.blc("BLC(poll)", a, b)?;
            eprintln!("  poll {a:#010x} -> {:02x?}", r.payload);
        }
    }

    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("gnss-codeload: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        let compact: Vec<_> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
        compact
            .chunks_exact(2)
            .map(|pair| {
                let digit = |b: u8| match b {
                    b'0'..=b'9' => b - b'0',
                    b'a'..=b'f' => b - b'a' + 10,
                    _ => panic!("non-hex digit"),
                };
                (digit(pair[0]) << 4) | digit(pair[1])
            })
            .collect()
    }

    // Every expected value below is the literal payload of a write() or read()
    // in the 2026-08-10 capture of the stock gnssd (docs/subsystems/gps.md).

    #[test]
    fn control_commands_are_a_bare_opcode() {
        assert_eq!(OP_INIT.to_le_bytes(), [0x01, 0x02]);
        assert_eq!(OP_POWER_ON.to_le_bytes(), [0x02, 0x02]);
        assert_eq!(OP_ASSERT_RESET.to_le_bytes(), [0x03, 0x02]);
        assert_eq!(OP_RELEASE_RESET.to_le_bytes(), [0x04, 0x02]);
    }

    #[test]
    fn load_commands_match_the_capture() {
        // seg0: the whole 1026880-byte image at file offset 0.
        assert_eq!(
            encode14(OP_LOAD, 0, 0, 1_026_880),
            [0x05, 0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0x40, 0xab, 0x0f, 0x00]
        );
        // seg1: the 912-byte header block, which starts at file offset 4.
        assert_eq!(
            encode14(OP_LOAD, 4, 0, 912),
            [0x05, 0x0e, 0x04, 0, 0, 0, 0, 0, 0, 0, 0x90, 0x03, 0x00, 0x00]
        );
    }

    #[test]
    fn blc_commands_match_the_capture() {
        assert_eq!(
            encode14(OP_BLC, BLC_START.0, BLC_START.1, 0),
            [0x09, 0x0e, 0x20, 0x00, 0x02, 0x00, 0x01, 0x00, 0x00, 0x60, 0, 0, 0, 0]
        );
        // The warm-start teardown, sent in place of POWER_ON.
        assert_eq!(
            encode14(OP_BLC, BLC_TEARDOWN.0, BLC_TEARDOWN.1, 0),
            [0x09, 0x0e, 0x00, 0x00, 0x02, 0x01, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            encode14(OP_BLC, BLC_POLL[0].0, BLC_POLL[0].1, 0),
            [0x09, 0x0e, 0x00, 0x00, 0x24, 0x00, 0, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(
            encode14(OP_BLC, BLC_POLL[1].0, BLC_POLL[1].1, 0),
            [0x09, 0x0e, 0x00, 0x00, 0x23, 0x00, 0, 0, 0, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn tegu_header_configuration_matches_the_stock_window_readback() {
        let mut header = hex(include_str!("../testdata/tegu-header.hex"));
        let original = header.clone();
        assert_eq!(header.len(), TEGU_HEADER_LEN);
        assert_eq!(fnv1a64(&header), TEGU_HEADER_INPUT_FNV64);

        configure_tegu_header(&mut header).unwrap();

        assert_eq!(fnv1a64(&header), TEGU_HEADER_STAGED_FNV64);
        assert_eq!(
            header
                .iter()
                .zip(original.iter())
                .filter(|(configured, input)| configured != input)
                .count(),
            26
        );
    }

    #[test]
    fn tegu_header_configuration_rejects_an_unknown_header() {
        let mut header = hex(include_str!("../testdata/tegu-header.hex"));
        header[0x100] ^= 1;
        assert!(configure_tegu_header(&mut header).is_err());
    }

    #[test]
    fn ioctl_numbers_match_the_kernel() {
        // strace decoded both staging calls as _IOC(_IOC_WRITE, 0x6f, 0x41, 0x10).
        assert_eq!(IOCTL_LOAD_GNSS_IMAGE, 0x4010_6f41);
        assert_eq!(IOCTL_GET_CP_STATUS, 0x0000_6f27);
        assert_eq!(std::mem::size_of::<GnssImage>(), 16);
    }

    /// `{ u8 sub; u8 len; u8 status; u8 payload[len - 1]; }`, as observed.
    fn parse(buf: &[u8]) -> (u8, u8, Vec<u8>) {
        let len = buf[1] as usize;
        assert!(len > 0 && 2 + len <= buf.len());
        (buf[0], buf[2], buf[3..2 + len].to_vec())
    }

    #[test]
    fn replies_parse_as_captured() {
        // INIT, cold: state 0.  Warm: state 1.  After a reset: state 2.
        assert_eq!(
            parse(&[0x01, 0x05, 0, 0, 0, 0, 0]),
            (0x01, 0, vec![0, 0, 0, 0])
        );
        assert_eq!(parse(&[0x01, 0x05, 0, 1, 0, 0, 0]).2[0], STATE_RUNNING);
        assert_eq!(parse(&[0x01, 0x05, 0, 2, 0, 0, 0]).2[0], STATE_RESET);
        // The three-byte replies are status-only.
        for sub in [0x02u8, 0x03, 0x04, 0x05] {
            assert_eq!(parse(&[sub, 0x01, 0x00]), (sub, 0, vec![]));
        }
        // A poll reply carries the receiver's advancing counter.
        assert_eq!(
            parse(&[0x09, 0x05, 0x00, 0xce, 0x43, 0, 0]).2,
            vec![0xce, 0x43, 0, 0]
        );
    }
}
