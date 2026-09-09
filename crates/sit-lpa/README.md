# sit-lpa

An lpac APDU transport bridge for the Exynos SIT modem. The installed `lpac`
binary supplies the LPA engine and HTTPS. `sit-lpa` launches it with
`LPAC_APDU=stdio`, answers its JSON APDU requests through `sit-proxy`, and
passes its result/progress JSON through unchanged.

```text
lpa-gtk --exec--> sit-lpa --exec--> /usr/bin/lpac
                    ^                 |
                    +-- APDU JSON ----+
                    |
                    +--> sit-proxy --> modem --> eUICC
```

There is no new shared library or ModemManager API. The binary uses the
`samsung-sit` codecs and `sit-client` transport. It requires lpac with the
stdio APDU and curl HTTP backends, and access to the SIT proxy sockets.

lpac 2.3.0 needs the upstream stdio fixes: its connect/open/transmit callbacks
mistakenly return failure when `json_request` succeeds. The local Alpine
`lpac-2.3.0-r1` package backports those checks and the NULL-safe error cleanup.
Stock `2.3.0-r0` exits with `euicc_init` before sending a SIT request.

## First checks

```sh
sit-lpa --port 1 -- chip info
sit-lpa --port 1 -- profile list
sit-lpa chip info
sit-lpa profile list
```

Without an explicit logical `--port`, it reads the physical-slot inventory
on SIT0 and follows the active eUICC port's mapping. It refuses an ambiguous
mapping. `SIT_LPA_SLOT=1` selects physical slot 1 (one-based); the equivalent
zero-based wire slot is 0. This is distinct from logical SIT stack 0 or 1.
The probe does not change the mapping or enable a profile.

Only proxy sockets are used, even if the proxy is unavailable. Opening the
raw modem device alongside ModemManager would steal replies from its receive
queue. Sessions close the channel on normal exit and recoverable errors.
A killed process or lost modem connection may leave a channel open; automatic
recovery from that condition is not implemented.

## lpa-gtk

The local `postmarketos/lpa-gtk` aport patches lpa-gtk 0.4 to launch one
`sit-lpa --session` helper for the application. The ordinary **eSIM Manager**
entry discovers SIT automatically when its proxy socket and helper exist.
There is one desktop entry. `LPA_GTK_BACKEND=sit` explicitly selects it;
other explicitly selected backends keep upstream behavior.

The helper discovers mapped eUICC slots once and accepts sequential commands
on private stdin/stdout pipes. Each command runs the real `/usr/bin/lpac`,
opens/closes an APDU channel, and retains its authorized proxy connections.
A lock serializes GTK operations and its background notification worker.
No system daemon, socket activation or shared user socket is needed.

With the proxy's optional [polkit feature](../sit-proxy/README.md), the helper
requests authorization at startup. Version-2 proxy authorization lets the
same live helper reuse that approval across SIT0 discovery and SIT1 APDUs.
The lease ends when its last authorized connection closes or its process dies;
another process needs its own approval. These connections request responses
only, avoiding an idle queue of unsolicited indications. Normal CLI calls
still use version 1 and authorize each connection.

On stdin EOF the helper exits and releases its sockets. Linux parent-death
signals also terminate it and its lpac child if the GUI/helper is killed.
Transport failure ends the session; it does not silently reopen and prompt.
A crash during an APDU operation may still leave a modem channel open.
Without polkit, the helper uses filesystem-controlled raw proxy connections
and closes them between operations, so it holds no idle indication subscriber.

The optional `exynos-modem-lpa` package also retains the `lpa-gtk-sit` CLI
launcher and private `/usr/libexec/sit-lpa/lpac` symlink for older unpatched
clients. That compatibility path may prompt repeatedly. The patched app calls
`sit-lpa` directly and does not need a PATH override.

For a CLI trial, `sit-lpa --authorize --port 1 -- profile list` requests one
prompt. `--check-access` checks without prompting. Authorization has a separate
130-second timeout, then normal SIT timeouts apply. Denial never falls back to
raw access. Close an old running lpa-gtk instance after upgrading: it is a
single-instance application.

### Session protocol

Start `sit-lpa --session --authorize`. It emits one JSON line:

```json
{"type":"session","version":1,"slots":[1]}
```

The slot numbers are one-based physical slots, already filtered to mapped
eUICCs. Send one command per line, for example:

```json
{"type":"command","slot":1,"args":["profile","list"]}
```

The helper forwards lpac's `lpa`/`progress` messages, then emits
`{"type":"exit","code":0}` as the command boundary. Commands are sequential;
stdin EOF closes the session. Bridge errors emit an LPA error and a nonzero
exit boundary before closing. The command protocol does not select executable
paths or bridge options.

## Scope

The bridge forwards lpac commands, including profile-changing commands.
For embedded modems, request SIM refresh explicitly when enabling or disabling
profiles: lpac 2.3.0 defaults the optional argument to zero.

```sh
sit-lpa --authorize -- profile enable <ICCID> 1
sit-lpa --authorize -- profile disable <ICCID> 1
```

The packaged lpa-gtk SIT backend supplies this argument. The helper transports
the APDUs; ModemManager consumes the resulting SIM notifications and owns
subscription identity and service recovery. The helper does not restart MM or
change radio policy. Hardware results and remaining validation are tracked in
the outer repository's `docs/subsystems/modem/reference/esim-lpa.md`.

The current lpac ES10 engine uses short APDUs and its CLA encoder supports
channels 1 through 3. The bridge rejects other channels, extended APDUs and
APDUs combining Lc and Le rather than truncating them. It preserves card
status words as `data || SW1 || SW2`; SIT transport errors fail the APDU call.

`--lpac PATH` or `SIT_LPA_LPAC` can select a different lpac binary. Diagnostics
go to stderr, with no APDU data logged by this wrapper. lpac's JSON output
and the proxy trace can contain subscriber identifiers.
