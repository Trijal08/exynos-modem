# sit-proxy

Owns the SIT device nodes and multiplexes complete SIT frames for ModemManager
and diagnostic tools. Root clients use `/run/sit-proxy/0` and `1` directly.

## Optional polkit support

The default build has no D-Bus dependency and preserves filesystem-controlled
access. Build support explicitly:

```sh
cargo build -p sit-proxy --release --features polkit
sit-proxy --auth polkit
```

`SIT_PROXY_AUTH=polkit` also enables authorization; `--auth` overrides the
environment. The default is `none`. Requesting `polkit` in a build without the
feature is an error. Neither the presence of a bus nor an environment variable
containing its address selects the mode. `DBUS_SYSTEM_BUS_ADDRESS` can override
the address used by the D-Bus library; normally it finds the system bus without
that variable. An unavailable bus or authority always denies new non-root
authorizations while root clients continue working.

Install `org.exynosmodem.sit-proxy.policy` in `/usr/share/polkit-1/actions/`.
The policy requires the active local user to authenticate (`auth_self`, no
retention), and denies inactive/remote sessions. The `exynos-modem-polkit` Alpine
subpackage installs this policy and a systemd drop-in enabling the mode.
Installing the main package alone does not require polkit or a running bus.
Restart with ModemManager stopped so it never falls back to the raw device:

```sh
systemctl stop ModemManager
systemctl daemon-reload
systemctl restart sit-proxy
sleep 3
systemctl start ModemManager
```

When enabled, the raw sockets are `0600` and also check that the peer UID is
root. Separate `0.auth` and `1.auth` sockets are `0666`; connecting to these
only permits requesting authorization. The device nodes remain restricted.
The socket directory must be owned by the daemon user and not writable by
untrusted users (systemd's `RuntimeDirectory=sit-proxy` provides this).

The optional gate identifies each peer through `SO_PEERCRED` and
`SO_PEERPIDFD`, then calls polkit's `CheckAuthorization` on the system bus.
The pidfd is transferred as a D-Bus `UNIX_FD`, not a numeric process ID. There
is no PID-only fallback; non-root authorization needs Linux 6.5 or later and
a polkit/bus stack supporting pidfds. Root and `--auth none` do not.

Pending sockets are never inserted into the modem multiplexer. Four bounded
workers across both ports wait independently of the modem I/O threads. Checks
time out after 120 seconds; disconnecting the client or losing the modem
cancels its pending check. Version 1 approves each connection separately.
Version 2 retains a process-bound lease while at least one approved connection
remains open, allowing the same live process to connect to both ports without
another prompt. The registry contains weak leases keyed by kernel UID/PID;
a retained pidfd must still name a live process, excluding PID reuse. Losing
the last connection, process exit or modem-port restart prevents grant reuse.
There is no user-wide retained authorization. Approval permits **full SIT
control**, including calls and SMS; this is not an eSIM operation allowlist.

## Client handshake

Use `SitClient::connect_proxy_authorized(raw_path, interactive, timeout)` from
`sit-client`. It appends `.auth`, completes authorization, then returns an
ordinary SIT client. It never falls back to raw access after any failure.
Interactive mode must correspond to a user action. Noninteractive discovery
can report that authentication is required without showing a dialog.

The protocol is eight bytes each way, followed by ordinary SIT frames:

| Bytes | Request | Response |
| --- | --- | --- |
| 0..3 | ASCII `SITA` | ASCII `SITA` |
| 4 | Version `1` or `2` | Same version |
| 5 | `0`: no prompt; `1`: allow user interaction | `0`: approved; `1`: denied; `2`: authentication required; `3`: error/cancelled |
| 6 | Version 1: zero. Version 2: `0` receives indications, `1` requests responses only | Zero |
| 7 | Zero | Zero |

Only response `0` admits traffic; every other outcome closes the socket.
Authorization has its own timeout, separate from modem response timeouts.

The LPA bridge opts in with `sit-lpa --authorize --port 1 -- profile list`,
or `SIT_LPA_AUTH=polkit`. `--check-access` uses the gate without prompting.
The patched `postmarketos/lpa-gtk` aport uses a persistent `sit-lpa --session`
helper, with `SitClient::connect_proxy_session` (version 2, responses only).
The private GUI/helper pipes are not a shared endpoint for other programs.
Other processes still need authorization; this does not turn Unix UID-based
process isolation into an application sandbox.

## Validation

```sh
cargo test -p sit-proxy -p sit-client --no-default-features
cargo test -p sit-proxy --features polkit
cargo build -p sit-proxy --features polkit
python3 crates/sit-proxy/tests/polkit-integration.py /path/to/built/sit-proxy
```

The integration test runs unprivileged with PyGObject and `dbus-daemon`. It uses
a private bus, a fake authority and a PTY modem to check real pidfd transfer,
traffic isolation before approval, continued I/O during prompts, denial,
challenge, cancellation, malformed input, cross-port lease reuse, same-UID
process isolation, last-connection expiry, indication suppression and
unavailable-authority behavior.
It never modifies the system policy or talks to real hardware.
