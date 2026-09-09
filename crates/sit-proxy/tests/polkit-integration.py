#!/usr/bin/env python3
"""Exercise the real proxy against a PTY modem and private D-Bus authority.

Run as a non-root user; needs python3, PyGObject and dbus-daemon:
  python3 crates/sit-proxy/tests/polkit-integration.py /path/to/sit-proxy
No system policy, system bus or hardware is touched.
"""
import contextlib
import os
from pathlib import Path
import queue
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import tty

from gi.repository import Gio, GLib

XML = """<node><interface name="org.freedesktop.PolicyKit1.Authority">
<method name="CheckAuthorization">
<arg type="(sa{sv})" direction="in"/><arg type="s" direction="in"/>
<arg type="a{ss}" direction="in"/><arg type="u" direction="in"/>
<arg type="s" direction="in"/><arg type="(bba{ss})" direction="out"/>
</method><method name="CancelCheckAuthorization"><arg type="s" direction="in"/></method>
</interface></node>"""


def wait_for(predicate, timeout=5):
    deadline = time.monotonic() + timeout
    while not predicate():
        assert time.monotonic() < deadline, "condition timed out"
        time.sleep(0.01)


def exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        assert chunk, "unexpected EOF"
        data += chunk
    return data


def frame(kind, token=1):
    return struct.pack("<BBHHH", kind, 0, 0x024d, 12, token) + bytes(4)


def main():
    assert os.getuid() != 0, "run unprivileged to exercise the polkit path"
    binary = str(Path(sys.argv[1]).resolve())
    requests, errors, cancellations = [], [], []
    allowed_pids = {os.getpid()}
    decisions = queue.Queue()
    pending = {}

    with contextlib.ExitStack() as cleanup:
        directory = Path(cleanup.enter_context(tempfile.TemporaryDirectory(prefix="sit-auth-test-")))
        bus = subprocess.Popen(["dbus-daemon", "--session", "--nofork", "--print-address=1"],
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        cleanup.callback(lambda: (bus.terminate(), bus.wait()))
        address = bus.stdout.readline().strip()
        assert address
        conn = Gio.DBusConnection.new_for_address_sync(address,
            Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
            None, None)
        conn.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
            "RequestName", GLib.Variant("(su)", ("org.freedesktop.PolicyKit1", 0)), None,
            Gio.DBusCallFlags.NONE, 1000, None)

        def method(connection, sender, path, interface, name, params, invocation):
            try:
                if name == "CancelCheckAuthorization":
                    key = (sender, params.unpack()[0])
                    cancellations.append(key)
                    if key in pending:
                        source, check = pending.pop(key)
                        GLib.source_remove(source)
                        check.return_dbus_error("org.freedesktop.PolicyKit1.Error.Cancelled", "cancelled")
                    invocation.return_value(GLib.Variant("()", ()))
                    return
                subject, action, details, flags, cancel_id = params.unpack()
                assert subject[0] == "unix-process"
                assert subject[1]["uid"] == os.getuid()
                assert action == "org.exynosmodem.sit-proxy.access"
                assert details == {} and flags in (0, 1)
                # Validate real descriptor transfer, not just a plausible PID.
                fields = params.get_child_value(0).get_child_value(1)
                index = fields.lookup_value("pidfd", GLib.VariantType.new("h")).get_handle()
                fd = invocation.get_message().get_unix_fd_list().get(index)
                try:
                    info = Path(f"/proc/self/fdinfo/{fd}").read_text()
                    peer_pid = int(next(line.split()[1] for line in info.splitlines() if line.startswith("Pid:")))
                    assert peer_pid in allowed_pids, info
                finally:
                    os.close(fd)
                decision, delay = decisions.get_nowait()
                requests.append((flags, decision))
                key = (sender, cancel_id)

                def finish():
                    pending.pop(key, None)
                    invocation.return_value(GLib.Variant("((bba{ss}))",
                        ((decision == "allow", decision == "challenge", {}),)))
                    return GLib.SOURCE_REMOVE

                pending[key] = (GLib.timeout_add(delay, finish), invocation)
            except Exception as error:
                errors.append(repr(error))
                invocation.return_dbus_error("org.freedesktop.PolicyKit1.Error.Failed", str(error))

        conn.register_object("/org/freedesktop/PolicyKit1/Authority",
            Gio.DBusNodeInfo.new_for_xml(XML).interfaces[0], method, None, None)
        loop = GLib.MainLoop()
        thread = threading.Thread(target=loop.run, daemon=True)
        thread.start()
        cleanup.callback(lambda: (loop.quit(), thread.join()))

        master, slave = os.openpty()
        cleanup.callback(os.close, master)
        cleanup.callback(os.close, slave)
        tty.setraw(slave)
        master1, slave1 = os.openpty()
        cleanup.callback(os.close, master1)
        cleanup.callback(os.close, slave1)
        tty.setraw(slave1)
        log = cleanup.enter_context(open(directory / "proxy.log", "w+"))
        env = dict(os.environ, DBUS_SYSTEM_BUS_ADDRESS=address)
        proxy = subprocess.Popen([binary, "--auth", "polkit", "--dev", os.ttyname(slave),
            "--dev", os.ttyname(slave1), "--socket-dir", str(directory)], env=env, stdout=log, stderr=log)
        cleanup.callback(lambda: (proxy.terminate(), proxy.wait()))
        endpoint = str(directory / "0.auth")
        wait_for(lambda: Path(endpoint).exists() or proxy.poll() is not None)
        assert proxy.poll() is None
        assert (directory / "0").stat().st_mode & 0o777 == 0o600
        assert Path(endpoint).stat().st_mode & 0o777 == 0o666

        def client(decision=None, delay=1, interactive=True, version=1, port=0, responses_only=False):
            if decision:
                decisions.put((decision, delay))
            sock = socket.socket(socket.AF_UNIX)
            cleanup.callback(sock.close)
            sock.settimeout(5)
            sock.connect(str(directory / f"{port}.auth"))
            sock.sendall(b"SITA" + bytes([version, interactive, responses_only, 0]))
            return sock

        # Filesystem permission alone must not bypass the root-only raw gate.
        raw = socket.socket(socket.AF_UNIX)
        with raw:
            raw.settimeout(2)
            raw.connect(str(directory / "0"))
            assert raw.recv(1) == b""
        assert not requests

        approved = client("allow")
        assert exact(approved, 8) == b"SITA\x01\x00\x00\x00"
        time.sleep(0.05)
        waiting = client("allow", delay=600)
        waiting.sendall(frame(0, 22))  # Must remain queued until approval.
        wait_for(lambda: len(requests) == 2)
        assert not select.select([master], [], [], 0.1)[0], "unapproved command reached modem"
        os.write(master, frame(2))
        assert exact(approved, 12) == frame(2)
        assert not select.select([waiting], [], [], 0.1)[0], "indication leaked before approval"
        # An existing client still completes a transaction during the prompt.
        approved.sendall(frame(0, 33))
        assert select.select([master], [], [], 1)[0]
        request = os.read(master, 12)
        assert len(request) == 12
        os.write(master, bytes([1]) + request[1:])
        assert exact(approved, 12) == frame(1, 33)
        assert exact(waiting, 8) == b"SITA\x01\x00\x00\x00"
        assert select.select([master], [], [], 1)[0]
        request = os.read(master, 12)
        os.write(master, bytes([1]) + request[1:])
        assert exact(waiting, 12) == frame(1, 22)

        for decision, status in [("deny", 1), ("challenge", 2)]:
            denied = client(decision, interactive=False)
            denied.sendall(frame(0))
            assert exact(denied, 8)[5] == status
            assert not select.select([master], [], [], 0.1)[0]

        abandoned = client("allow", delay=30000)
        wait_for(lambda: len(requests) == 5)
        abandoned.close()
        wait_for(lambda: len(cancellations) == 1)

        # A malformed handshake cannot solicit authorization or reach the CP.
        malformed = socket.socket(socket.AF_UNIX)
        with malformed:
            malformed.settimeout(2)
            malformed.connect(endpoint)
            malformed.sendall(b"SITA\x01\x02\x00\x00")
            assert exact(malformed, 8)[5] == 3
        assert len(requests) == 5

        # A version-2 grant spans both ports, but only for this exact process
        # and only while at least one approved connection remains alive.
        leased = client("allow", version=2, responses_only=True)
        assert exact(leased, 8) == b"SITA\x02\x00\x00\x00"
        second = client(version=2, port=1, responses_only=True)
        assert exact(second, 8) == b"SITA\x02\x00\x00\x00"
        assert len(requests) == 6
        time.sleep(0.05)
        os.write(master, frame(2, 66))
        assert exact(approved, 12) == frame(2, 66)
        assert not select.select([leased], [], [], 0.1)[0], "idle LPA client received an indication"
        second.sendall(frame(0, 77))
        assert select.select([master1], [], [], 1)[0]
        request = os.read(master1, 12)
        os.write(master1, bytes([1]) + request[1:])
        assert exact(second, 12) == frame(1, 77)

        # Legacy clients retain per-connection authorization even in a process
        # holding a version-2 lease.
        legacy = client("challenge", interactive=False)
        assert exact(legacy, 8)[5] == 2
        decisions.put(("challenge", 1))
        child = subprocess.Popen([sys.executable, "-c", """
import socket, sys
sys.stdin.read(1)
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(5)
    s.connect(sys.argv[1])
    s.sendall(b'SITA\\x02\\x00\\x01\\x00')
    reply = b''
    while len(reply) < 8:
        reply += s.recv(8 - len(reply))
    assert reply == b'SITA\\x02\\x02\\x00\\x00', reply
""", endpoint], stdin=subprocess.PIPE)
        allowed_pids.add(child.pid)
        child.communicate(b"x", timeout=10)
        assert child.returncode == 0
        assert len(requests) == 8, "another process reused the grant"
        leased.close()
        time.sleep(0.1)
        retained = client(version=2, responses_only=True)
        assert exact(retained, 8)[5] == 0
        assert len(requests) == 8
        second.close()
        retained.close()
        time.sleep(0.1)
        expired = client("challenge", interactive=False, version=2)
        assert exact(expired, 8) == b"SITA\x02\x02\x00\x00"
        assert len(requests) == 9

        # Removing the authority denies new access without affecting an
        # already-authorized socket. There must be no auth=none fallback.
        conn.call_sync("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus",
            "ReleaseName", GLib.Variant("(s)", ("org.freedesktop.PolicyKit1",)), None,
            Gio.DBusCallFlags.NONE, 1000, None)
        unavailable = client(version=2)
        assert exact(unavailable, 8) == b"SITA\x02\x03\x00\x00"
        assert not select.select([master], [], [], 0.1)[0]
        os.write(master, frame(2, 0))
        assert exact(approved, 12) == frame(2, 0)
        assert not errors, errors
        assert requests == [(1, "allow"), (1, "allow"), (0, "deny"), (0, "challenge"), (1, "allow"),
                            (1, "allow"), (0, "challenge"), (0, "challenge"), (0, "challenge")]
        print("PASS: pidfd/UID, raw gate, pending isolation, concurrent modem I/O, allow/deny/challenge, cancellation, malformed hello, cross-port session reuse, process isolation, lease expiry, responses-only sockets, unavailable authority")


if __name__ == "__main__":
    main()
