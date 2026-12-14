// SPDX-License-Identifier: GPL-2.0-or-later
//! Run lpac's existing LPA engine, serving its stdio APDU requests over SIT.
//! Only lpac's normal result/progress JSON reaches stdout, so this executable
//! can stand in for lpac when called by lpa-gtk. No HTTP or ES10 implementation
//! is duplicated here, and the modem is shared exclusively through sit-proxy.

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode, Stdio};
use std::time::Duration;

use samsung_sit as sit;
use serde_json::{json, Value};
use sit_client::SitClient;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
const MAX_JSON_LINE: u64 = 16 * 1024 * 1024;
const USAGE: &str = "\
sit-lpa -- run lpac through the Exynos SIT proxy

Usage: sit-lpa [OPTIONS] -- LPAC_COMMAND [ARG...]
       sit-lpa chip info
       sit-lpa profile list

Options:
  --port N        logical SIT stack 0 or 1 (bypass physical-slot discovery)
  --socket PATH   explicit sit-proxy socket (never a raw device)
  --lpac PATH     lpac executable (default: /usr/bin/lpac)
  --timeout SEC   each SIT response timeout (default: 60)
  --authorize     request interactive polkit access (separate 130s timeout)
  --check-access  use polkit without opening an authentication dialog
  --session       serve sequential JSON commands over stdin/stdout until EOF
  -h, --help      this help

Without --port/--socket, use the live slot map to find one active eUICC port.
SIT_LPA_SLOT selects a physical slot (1-based). For lpa-gtk's slot discovery,
LPAC_APDU_QMI_UIM_SLOT or its older name UIM_SLOT supplies the same selection.
SIT_LPA_LPAC overrides the default lpac executable; it must not name this wrapper.
SIT_LPA_AUTH=polkit is equivalent to --authorize; none is the default.
SIT_LPA_DEBUG=1 logs every SIT exchange with its round-trip time, and every APDU
with its response length and status word, to stderr.

lpac handles profile operations and HTTPS. This bridge forces LPAC_APDU=stdio
and LPAC_HTTP=curl. Diagnostics go to stderr; stdout keeps lpac's JSON format.
";

#[derive(Clone)]
struct Args {
    socket: Option<PathBuf>,
    slot: Option<usize>,
    lpac: OsString,
    timeout: Duration,
    command: Vec<OsString>,
    authorize: Option<bool>,
    session: bool,
}

fn physical_slot() -> Result<Option<usize>> {
    for name in ["SIT_LPA_SLOT", "LPAC_APDU_QMI_UIM_SLOT", "UIM_SLOT"] {
        if let Some(value) = std::env::var_os(name) {
            let n: usize = value.to_str().ok_or("non-UTF8 SIM slot")?.parse()?;
            if !(1..=sit::MAX_SLOTS).contains(&n) {
                return Err(format!("{name} must be 1..={}", sit::MAX_SLOTS).into());
            }
            return Ok(Some(n - 1));
        }
    }
    Ok(None)
}

fn args() -> Result<Option<Args>> {
    use lexopt::prelude::*;
    let mut socket = None;
    let mut lpac = std::env::var_os("SIT_LPA_LPAC").unwrap_or_else(|| "/usr/bin/lpac".into());
    // An ES10 response over 256 bytes is chained (GET RESPONSE) between the CP
    // and the eUICC at the SIM interface's default rate, inside a single SIT
    // transaction: GetProfilesInfo with one icon (~0.9 KB) takes 2.5 s on an
    // idle CP and 18-30 s on a busy one. Downloads move far more.
    let mut timeout = Duration::from_secs(60);
    let mut command = Vec::new();
    let mut session = false;
    let mut authorize = match std::env::var("SIT_LPA_AUTH").as_deref() {
        Ok("polkit") => Some(true),
        Ok("none") | Err(std::env::VarError::NotPresent) => None,
        _ => return Err("SIT_LPA_AUTH must be none or polkit".into()),
    };
    let mut p = lexopt::Parser::from_env();
    while let Some(arg) = p.next()? {
        match arg {
            Long("port") => {
                if socket.is_some() {
                    return Err("choose only one --port or --socket".into());
                }
                let port: usize = p.value()?.parse()?;
                if port > 1 {
                    return Err("SIT port must be 0 or 1".into());
                }
                socket = Some(PathBuf::from(sit_client::DEFAULT_SOCKET_DIR).join(port.to_string()));
            }
            Long("socket") => {
                if socket.is_some() {
                    return Err("choose only one --port or --socket".into());
                }
                socket = Some(PathBuf::from(p.value()?));
            }
            Long("lpac") => lpac = p.value()?,
            Long("authorize") => authorize = Some(true),
            Long("check-access") => authorize = Some(false),
            Long("session") => session = true,
            Long("timeout") => {
                let secs: u64 = p.value()?.parse()?;
                if !(1..=300).contains(&secs) {
                    return Err("timeout must be 1..=300 seconds".into());
                }
                timeout = Duration::from_secs(secs);
            }
            Short('h') | Long("help") => {
                print!("{USAGE}");
                return Ok(None);
            }
            Value(v) => {
                command.push(v);
                command.extend(p.raw_args()?);
                break;
            }
            _ => return Err(arg.unexpected().into()),
        }
    }
    if command.is_empty() && !session {
        return Err("missing lpac command; see --help".into());
    }
    if session && !command.is_empty() {
        return Err("--session does not take an lpac command".into());
    }
    let slot = if socket.is_none() && !session {
        physical_slot()?
    } else {
        None
    };
    Ok(Some(Args {
        socket,
        slot,
        lpac,
        timeout,
        command,
        authorize,
        session,
    }))
}

/// A physical eUICC may have multiple ports. Do not silently choose a port
/// if more than one is mapped: the proof of concept requires --port then.
fn euicc_stack(slots: &sit::SimSlotStatus, wanted: Option<usize>) -> Result<usize> {
    let mut stacks = Vec::new();
    for (slot_id, slot) in slots.slots.iter().enumerate() {
        if wanted.is_some_and(|n| n != slot_id) || slot.card_state != 1 || slot.eid.is_empty() {
            continue;
        }
        for port in &slot.ports {
            if port.state == 1 && port.logical_slot_id <= 1 {
                stacks.push(port.logical_slot_id as usize);
            }
        }
    }
    match stacks.as_slice() {
        [stack] => Ok(*stack),
        [] => Err("no mapped, active eUICC port in the selected physical slot(s)".into()),
        _ => Err("multiple active eUICC ports; select a logical stack with --port".into()),
    }
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    fn digit(c: u8) -> Result<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err("invalid hexadecimal APDU parameter".into()),
        }
    }
    if s.len() % 2 != 0 || s.len() > 4096 {
        return Err("invalid APDU parameter length".into());
    }
    s.as_bytes()
        .chunks_exact(2)
        .map(|c| Ok(digit(c[0])? * 16 + digit(c[1])?))
        .collect()
}

fn hex_encode(bytes: &[u8]) -> String {
    const DIGITS: &[u8] = b"0123456789ABCDEF";
    bytes
        .iter()
        .flat_map(|b| {
            [
                DIGITS[(b >> 4) as usize] as char,
                DIGITS[(b & 15) as usize] as char,
            ]
        })
        .collect()
}

fn short_apdu(tx: &[u8], channel: u32) -> Result<sit::SimApduRequest<'_>> {
    if tx.len() < 5 {
        return Err("expected a short APDU with P3".into());
    }
    // lpac's current ES10 engine encodes channels in the low CLA nibble.
    // It does not implement ISO 7816's alternate CLA encoding for channels >3.
    if channel == 0 || channel > 3 || tx[0] & 0x03 != channel as u8 || tx[0] & 0x40 != 0 {
        return Err("APDU CLA does not select the opened channel (1..3)".into());
    }
    let data = &tx[5..];
    if !data.is_empty() && (tx[4] == 0 || data.len() != tx[4] as usize) {
        return Err("extended APDUs and combined Lc/Le APDUs are not supported".into());
    }
    Ok(sit::SimApduRequest {
        channel,
        cla: tx[0],
        ins: tx[1],
        p1: tx[2],
        p2: tx[3],
        p3: tx[4],
        data,
    })
}

#[derive(Default)]
struct Connections {
    clients: HashMap<PathBuf, SitClient>,
    persistent: bool,
}

impl Connections {
    fn take(&mut self, args: &Args, path: &std::path::Path) -> Result<SitClient> {
        if let Some(client) = self.clients.remove(path) {
            return Ok(client);
        }
        Ok(match (args.authorize, self.persistent) {
            (Some(interactive), true) => {
                SitClient::connect_proxy_session(path, interactive, Duration::from_secs(130))?
            }
            (Some(interactive), false) => {
                SitClient::connect_proxy_authorized(path, interactive, Duration::from_secs(130))?
            }
            (None, _) => SitClient::connect_proxy(path)?,
        })
    }

    fn slots(&mut self, args: &Args) -> Result<sit::SimSlotStatus> {
        let path = PathBuf::from(sit_client::DEFAULT_SOCKET_DIR).join("0");
        let mut client = self.take(args, &path)?;
        let token = client.next_token();
        let response = client.command(
            &sit::build_query(sit::msg_id::GET_SIM_SLOT_STATUS, token),
            args.timeout,
        )?;
        client.take_indications();
        if self.persistent {
            self.clients.insert(path, client);
        }
        Ok(sit::parse_sim_slot_status(&response)?)
    }
}

struct Session<'a> {
    args: &'a Args,
    connections: &'a mut Connections,
    client: Option<SitClient>,
    client_path: Option<PathBuf>,
    channel: Option<u32>,
    failed: bool,
}

impl Session<'_> {
    fn connect(&mut self) -> Result<()> {
        if self.client.is_some() {
            return Err("APDU session already connected".into());
        }
        let path = match &self.args.socket {
            Some(path) => path.clone(),
            None => {
                let slots = self.connections.slots(self.args)?;
                let stack = euicc_stack(&slots, self.args.slot)?;
                PathBuf::from(sit_client::DEFAULT_SOCKET_DIR).join(stack.to_string())
            }
        };
        self.client = Some(self.connections.take(self.args, &path)?);
        self.client_path = Some(path);
        Ok(())
    }

    fn disconnect(&mut self) -> Result<()> {
        self.close()?;
        if !self.failed {
            if let (Some(path), Some(client)) = (self.client_path.take(), self.client.take()) {
                if self.connections.persistent {
                    self.connections.clients.insert(path, client);
                }
            }
        } else {
            self.client = None;
            self.connections.clients.clear();
        }
        Ok(())
    }

    fn command(&mut self, build: impl FnOnce(u16) -> Result<Vec<u8>>) -> Result<Vec<u8>> {
        let client = self
            .client
            .as_mut()
            .ok_or("APDU session is not connected")?;
        let request = build(client.next_token())?;
        let started = std::time::Instant::now();
        let result = client.command(&request, self.args.timeout);
        if std::env::var_os("SIT_LPA_DEBUG").is_some() {
            let id = request.get(2..4).map_or(0, |b| u16::from_le_bytes([b[0], b[1]]));
            let head: String = request.iter().skip(8).take(24).map(|b| format!("{b:02x}")).collect();
            eprintln!(
                "sit-lpa: SIT {id:#06x} {:>6} ms {} [{head}]",
                started.elapsed().as_millis(),
                if result.is_ok() { "ok" } else { "ERR" }
            );
        }
        // MM receives its own copy of indications. This short-lived bridge
        // has no state machine consuming them, so avoid accumulating them.
        client.take_indications();
        Ok(result?)
    }

    fn close(&mut self) -> Result<()> {
        if let Some(channel) = self.channel {
            let frame = self.command(|t| Ok(sit::build_sim_close_channel(t, channel)))?;
            sit::parse_sim_close_channel(&frame)?;
            self.channel = None;
        }
        Ok(())
    }

    fn handle(&mut self, request: &Value) -> Result<Value> {
        let payload = request.get("payload").ok_or("missing APDU payload")?;
        let func = payload
            .get("func")
            .and_then(Value::as_str)
            .ok_or("missing APDU function")?;
        let param = || -> Result<Vec<u8>> {
            hex_decode(
                payload
                    .get("param")
                    .and_then(Value::as_str)
                    .ok_or("missing APDU parameter")?,
            )
        };
        match func {
            "connect" => {
                self.connect()?;
            }
            "disconnect" => {
                self.disconnect()?;
            }
            "logic_channel_open" => {
                if self.channel.is_some() {
                    return Err("an APDU channel is already open".into());
                }
                let aid = param()?;
                let frame = self.command(|t| Ok(sit::build_sim_open_channel(t, &aid, 0)?))?;
                let reply = sit::parse_sim_open_channel(&frame)?;
                if reply.channel != 0 {
                    self.channel = Some(reply.channel);
                }
                if reply.channel == 0 || reply.channel > 3 {
                    self.close()?;
                    return Err("lpac ES10 requires an APDU channel in 1..3".into());
                }
                if reply.select.sw1 & 0xf0 != 0x90 && reply.select.sw1 != 0x61 {
                    self.close()?;
                    return Err(format!(
                        "SELECT returned {:02x}{:02x}",
                        reply.select.sw1, reply.select.sw2
                    )
                    .into());
                }
                return Ok(json!({"ecode": reply.channel}));
            }
            "logic_channel_close" => {
                let channel = param()?;
                if channel.len() != 1 || self.channel != Some(channel[0] as u32) {
                    return Err("cannot close a channel not owned by this APDU session".into());
                }
                self.close()?;
            }
            "transmit" => {
                let tx = param()?;
                let apdu = short_apdu(&tx, self.channel.ok_or("no APDU channel is open")?)?;
                let frame = self.command(|t| Ok(sit::build_sim_transmit_apdu(t, &apdu)?))?;
                let reply = sit::parse_sim_transmit_apdu(&frame)?;
                if std::env::var_os("SIT_LPA_DEBUG").is_some() {
                    eprintln!(
                        "sit-lpa: APDU {} -> {} B, SW {:02x}{:02x}",
                        hex_encode(&tx),
                        reply.data.len(),
                        reply.sw1,
                        reply.sw2
                    );
                }
                let mut rx = reply.data;
                rx.extend_from_slice(&[reply.sw1, reply.sw2]);
                return Ok(json!({"ecode": 0, "data": hex_encode(&rx)}));
            }
            _ => return Err(format!("unsupported APDU function {func}").into()),
        }
        Ok(json!({"ecode": 0}))
    }
}

impl Drop for Session<'_> {
    fn drop(&mut self) {
        if let Err(e) = self.disconnect() {
            self.connections.clients.clear();
            eprintln!("sit-lpa: channel cleanup failed: {e}");
        }
    }
}

fn relay(
    reader: &mut impl BufRead,
    child_stdin: &mut impl Write,
    output: &mut impl Write,
    session: &mut Session<'_>,
) -> Result<()> {
    loop {
        let mut line = Vec::new();
        let n = reader
            .take(MAX_JSON_LINE + 1)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(());
        }
        if n as u64 > MAX_JSON_LINE {
            return Err("lpac JSON line exceeds 16 MiB".into());
        }
        let message: Value = serde_json::from_slice(&line)?;
        if message.get("type").and_then(Value::as_str) == Some("apdu") {
            let payload = match session.handle(&message) {
                Ok(payload) => payload,
                Err(e) => {
                    session.failed = true;
                    eprintln!("sit-lpa: {e}");
                    json!({"ecode": -1})
                }
            };
            serde_json::to_writer(
                &mut *child_stdin,
                &json!({"type": "apdu", "payload": payload}),
            )?;
            child_stdin.write_all(b"\n")?;
            child_stdin.flush()?;
        } else {
            output.write_all(&line)?;
            output.flush()?;
        }
    }
}

fn parent_death_signal() -> io::Result<()> {
    let parent = unsafe { libc::getppid() };
    if parent == 1 || unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) } != 0 {
        return Err(io::Error::other("cannot tie helper lifetime to parent"));
    }
    if unsafe { libc::getppid() } != parent {
        return Err(io::Error::other("parent exited"));
    }
    Ok(())
}

fn run(args: &Args, connections: &mut Connections, output: &mut impl Write) -> Result<i32> {
    if std::fs::canonicalize(&args.lpac)? == std::fs::canonicalize(std::env::current_exe()?)? {
        return Err("--lpac points to sit-lpa itself; use the real lpac executable".into());
    }
    let mut command = Command::new(&args.lpac);
    // A killed GUI must not leave an approved helper or its HTTP/LPA child.
    unsafe {
        command.pre_exec(parent_death_signal);
    }
    let mut child = command
        .args(&args.command)
        .env("LPAC_APDU", "stdio")
        .env("LPAC_HTTP", "curl")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let mut session = Session {
        args,
        connections,
        client: None,
        client_path: None,
        channel: None,
        failed: false,
    };
    let result = relay(
        &mut BufReader::new(child.stdout.take().unwrap()),
        &mut child.stdin.take().unwrap(),
        output,
        &mut session,
    );
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    session.disconnect()?;
    if session.failed {
        return Err("SIT APDU session failed".into());
    }
    Ok(status.code().unwrap_or(1))
}

fn emit(output: &mut impl Write, message: Value) -> Result<()> {
    serde_json::to_writer(&mut *output, &message)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

fn serve(args: &Args, input: &mut impl BufRead, output: &mut impl Write) -> Result<i32> {
    // Raw sockets broadcast indications. Without authorization there is no
    // approval to preserve, so close those sockets between operations rather
    // than retaining an idle subscriber indefinitely.
    let mut connections = Connections {
        persistent: args.authorize.is_some(),
        ..Default::default()
    };
    let slots: Vec<usize> = if args.socket.is_some() {
        vec![1]
    } else {
        let status = connections.slots(args)?;
        (0..status.slots.len())
            .filter(|&n| euicc_stack(&status, Some(n)).is_ok())
            .map(|n| n + 1)
            .collect()
    };
    emit(
        output,
        json!({"type":"session", "version":1, "slots":slots}),
    )?;
    loop {
        let mut line = String::new();
        let count = input.take(65537).read_line(&mut line)?;
        if count == 0 {
            return Ok(0);
        }
        if count > 65536 {
            return Err("session command exceeds 64 KiB".into());
        }
        let request: Value = serde_json::from_str(&line)?;
        if request["type"] != "command" {
            return Err("expected a session command".into());
        }
        let slot = request["slot"].as_u64().ok_or("missing slot")? as usize;
        if !slots.contains(&slot) {
            return Err("unknown eUICC slot".into());
        }
        let command: Vec<OsString> = request["args"]
            .as_array()
            .ok_or("missing args")?
            .iter()
            .map(|v| {
                v.as_str()
                    .map(OsString::from)
                    .ok_or("command arguments must be strings")
            })
            .collect::<std::result::Result<_, _>>()?;
        // Control messages specify lpac arguments only, never executable paths
        // or sit-lpa options. All children have the desktop user's privileges.
        if command.is_empty() {
            return Err("empty lpac command".into());
        }
        let mut operation = args.clone();
        operation.command = command;
        operation.slot = Some(slot - 1);
        let result = run(&operation, &mut connections, output);
        let fatal = result.is_err();
        let code = match result {
            Ok(code) => code,
            Err(e) => {
                connections.clients.clear();
                emit(
                    output,
                    json!({"type":"lpa", "payload":{"code":-1,
                    "message":"SIT operation failed", "data":e.to_string()}}),
                )?;
                1
            }
        };
        emit(output, json!({"type":"exit", "code":code}))?;
        if fatal {
            return Ok(code);
        }
    }
}

fn main() -> ExitCode {
    let result = args().and_then(|args| match args {
        Some(args) if args.session => {
            parent_death_signal()?;
            serve(&args, &mut io::stdin().lock(), &mut io::stdout().lock())
        }
        Some(args) => run(&args, &mut Connections::default(), &mut io::stdout().lock()),
        None => Ok(0),
    });
    match result {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(e) => {
            eprintln!("sit-lpa: {e}");
            println!(
                "{}",
                json!({"type":"lpa", "payload":{
                "code":-1, "message":"SIT bridge failed", "data":e.to_string()}})
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn persistent_session_reuses_socket_but_closes_each_apdu_channel() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("sit-session-test-{}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("0");
        let listener = UnixListener::bind(dir.join("0.auth")).unwrap();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut hello = [0; 8];
            peer.read_exact(&mut hello).unwrap();
            assert_eq!(&hello, b"SITA\x02\x01\x01\x00");
            peer.write_all(b"SITA\x02\x00\x00\x00").unwrap();
            for _ in 0..2 {
                for (id, payload) in [
                    (0x0247u16, vec![1, 0, 0, 0, 0x90, 0, 0, 0]),
                    (0x020e, vec![]),
                ] {
                    let mut header = [0; 8];
                    peer.read_exact(&mut header).unwrap();
                    assert_eq!(u16::from_le_bytes([header[2], header[3]]), id);
                    let length = u16::from_le_bytes([header[4], header[5]]) as usize;
                    let mut body = vec![0; length - 8];
                    peer.read_exact(&mut body).unwrap();
                    let mut reply = header.to_vec();
                    reply[0] = 1;
                    reply[4..6].copy_from_slice(&((12 + payload.len()) as u16).to_le_bytes());
                    reply.extend_from_slice(&[0; 4]);
                    reply.extend_from_slice(&payload);
                    peer.write_all(&reply).unwrap();
                }
            }
            assert_eq!(
                peer.read(&mut hello).unwrap(),
                0,
                "stdin EOF must release approval"
            );
        });
        let lpac = dir.join("fake-lpac");
        std::fs::write(&lpac, r##"#!/bin/sh
printf '%s\n' '{"type":"apdu","payload":{"func":"connect","param":null}}'
read -r reply
printf '%s\n' '{"type":"apdu","payload":{"func":"logic_channel_open","param":"A0000005591010FFFFFFFF8900000100"}}'
read -r reply
printf '%s\n' '{"type":"lpa","payload":{"code":0,"message":"success","data":[]}}'
"##).unwrap();
        std::fs::set_permissions(&lpac, std::fs::Permissions::from_mode(0o700)).unwrap();
        let args = Args {
            socket: Some(path),
            slot: None,
            lpac: lpac.into(),
            timeout: Duration::from_secs(5),
            command: vec![],
            authorize: Some(true),
            session: true,
        };
        let input = "{\"type\":\"command\",\"slot\":1,\"args\":[\"profile\",\"list\"]}\n".repeat(2);
        let mut output = Vec::new();
        assert_eq!(serve(&args, &mut input.as_bytes(), &mut output).unwrap(), 0);
        server.join().unwrap();
        let messages: Vec<Value> = std::str::from_utf8(&output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(messages.len(), 5);
        assert_eq!(
            messages[0],
            json!({"type":"session","version":1,"slots":[1]})
        );
        for i in [1, 3] {
            assert_eq!(messages[i]["type"], "lpa");
            assert_eq!(messages[i + 1], json!({"type":"exit","code":0}));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stdio_relay_returns_card_bytes_and_closes_channel_at_eof() {
        use std::os::unix::net::UnixListener;
        let path = std::env::temp_dir().join(format!("sit-lpa-test-{}.sock", std::process::id()));
        let listener = UnixListener::bind(&path).unwrap();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            for (id, payload) in [
                (0x0247u16, vec![1, 0, 0, 0, 0x90, 0, 0, 0]),
                (0x020f, vec![0x90, 0, 3, 0, 0xbf, 0x22, 0]),
                (0x020e, vec![]),
            ] {
                let mut header = [0; 8];
                peer.read_exact(&mut header).unwrap();
                let length = u16::from_le_bytes([header[4], header[5]]) as usize;
                assert_eq!(u16::from_le_bytes([header[2], header[3]]), id);
                let mut body = vec![0; length - 8];
                peer.read_exact(&mut body).unwrap();
                assert_eq!(&body[..4], &[0, 0, 0, 0]);
                if id == 0x020f {
                    assert_eq!(&body[30..], &[0xbf, 0x22, 0, 0, 0, 0]);
                }
                let mut response = header.to_vec();
                response[0] = 1;
                response[4..6].copy_from_slice(&((12 + payload.len()) as u16).to_le_bytes());
                response.extend_from_slice(&[0; 4]);
                response.extend_from_slice(&payload);
                // The stream transport must tolerate a split SIT header.
                peer.write_all(&response[..7]).unwrap();
                peer.write_all(&response[7..]).unwrap();
            }
        });
        let args = Args {
            socket: Some(path.clone()),
            slot: None,
            lpac: "/usr/bin/lpac".into(),
            timeout: Duration::from_secs(5),
            command: vec![],
            authorize: None,
            session: false,
        };
        let requests = concat!(
            "{\"type\":\"apdu\",\"payload\":{\"func\":\"connect\",\"param\":null}}\n",
            "{\"type\":\"apdu\",\"payload\":{\"func\":\"logic_channel_open\",\"param\":\"A0000005591010FFFFFFFF8900000100\"}}\n",
            "{\"type\":\"apdu\",\"payload\":{\"func\":\"transmit\",\"param\":\"81E2910003BF2200\"}}\n",
            "{\"type\":\"lpa\",\"payload\":{\"code\":0,\"message\":\"success\",\"data\":[]}}\n",
        );
        let mut answers = Vec::new();
        let mut output = Vec::new();
        {
            let mut connections = Connections::default();
            let mut session = Session {
                args: &args,
                connections: &mut connections,
                client: None,
                client_path: None,
                channel: None,
                failed: false,
            };
            relay(
                &mut requests.as_bytes(),
                &mut answers,
                &mut output,
                &mut session,
            )
            .unwrap();
            assert!(!session.failed);
        }
        server.join().unwrap();
        std::fs::remove_file(path).unwrap();
        let answers: Vec<Value> = std::str::from_utf8(&answers)
            .unwrap()
            .lines()
            .map(|s| serde_json::from_str(s).unwrap())
            .collect();
        assert_eq!(answers[1]["payload"]["ecode"], 1);
        assert_eq!(answers[2]["payload"]["data"], "BF22009000");
        assert_eq!(
            std::str::from_utf8(&output).unwrap(),
            requests.lines().last().unwrap().to_owned() + "\n"
        );
    }

    #[test]
    fn short_apdu_distinguishes_lc_from_le_and_rejects_mismatches() {
        let get_response = short_apdu(&[0x81, 0xc0, 0, 0, 0], 1).unwrap();
        assert_eq!(get_response.p3, 0);
        assert!(get_response.data.is_empty());
        let tx = [0x81, 0xe2, 0x91, 0, 3, 0xbf, 0x22, 0];
        assert_eq!(short_apdu(&tx, 1).unwrap().data, &[0xbf, 0x22, 0]);
        assert!(short_apdu(&tx, 2).is_err());
        assert!(short_apdu(&[0x81, 0xe2, 0x91, 0, 0, 1, 0], 1).is_err());
        assert!(short_apdu(&[0x81, 0xe2, 0x91, 0, 1, 1, 0], 1).is_err());
    }

    #[test]
    fn discovery_distinguishes_physical_slot_from_logical_stack() {
        let mut slots = sit::SimSlotStatus {
            legacy: false,
            slots: vec![
                sit::SimSlot {
                    card_state: 1,
                    atr: vec![],
                    eid: vec![0; 16],
                    ports: vec![sit::SimPort {
                        iccid: vec![],
                        logical_slot_id: 1,
                        state: 1,
                    }],
                },
                sit::SimSlot {
                    card_state: 1,
                    atr: vec![],
                    eid: vec![],
                    ports: vec![sit::SimPort {
                        iccid: vec![],
                        logical_slot_id: 0,
                        state: 1,
                    }],
                },
            ],
        };
        assert_eq!(euicc_stack(&slots, None).unwrap(), 1);
        assert_eq!(euicc_stack(&slots, Some(0)).unwrap(), 1);
        assert!(euicc_stack(&slots, Some(1)).is_err());
        slots.slots[0].ports.push(sit::SimPort {
            iccid: vec![],
            logical_slot_id: 0,
            state: 1,
        });
        assert!(euicc_stack(&slots, None).is_err());
    }

    #[test]
    fn hex_rejects_non_ascii_and_odd_parameters() {
        assert_eq!(hex_decode("00AbFF").unwrap(), [0, 0xab, 0xff]);
        for s in ["f", "0g", "é"] {
            assert!(hex_decode(s).is_err());
        }
    }
}
