# SPDX-License-Identifier: AGPL-3.0-only
"""RT-SESSION-001 / RT-010–015: no live login manager or real account lookup."""
import ctypes as C
import io
import json
import os
import socket
import subprocess
import unittest
from contextlib import contextmanager, redirect_stdout
from dataclasses import asdict, replace
from unittest.mock import patch

from rollcall.client import discovery
from rollcall.client.discovery import (
    Inventory, Changes, changes_between, collect, discover, normalize,
)
from rollcall.client.sd_bus import BusError, ListedSession, Message, Native, decode_properties, decode_sessions
from rollcall.common import wire
from rollcall.common.models import Report, Position

EPOCH = ("a" * 32, ":1.10")
OTHER_EPOCH = ("b" * 32, ":1.10")


def listed(sid, username="dave", uid=1000, seat=""):
    return ListedSession(sid, uid, username, seat, "/org/freedesktop/login1/session/" + sid)


def properties(row, **kwargs):
    result = {"Id": row.session_id, "Name": row.username,
              "User": (row.uid, "/org/freedesktop/login1/user/_" + str(row.uid)),
              "State": "active", "Timestamp": 5, "Type": "tty", "Service": "sshd",
              "RemoteHost": "host.example.test", "TTY": "pts/1", "IdleHint": False,
              "IdleSinceHint": 0, "Class": "user", "Remote": True, "Leader": 123}
    result.update(kwargs)
    return result


class FakeBus:
    def __init__(self, rows=(), *, props=None, second=None, end_epoch=EPOCH,
                 signal=False, fail_list=False, trigger=False):
        self.rows = tuple(rows)
        self.second = tuple(second) if second is not None else self.rows
        self.props = props if props is not None else {r.path: properties(r) for r in rows}
        self.end_epoch = end_epoch
        self.changes = self.source_changes = 0
        self.signal = signal
        self.fail_list = fail_list
        self.trigger = trigger
        self.list_calls = self.epoch_calls = self.drain_calls = 0
        self.waited = []

    def drain(self):
        self.drain_calls += 1
        if self.signal and self.drain_calls > 1:
            self.changes += 1

    def epoch(self):
        self.epoch_calls += 1
        return EPOCH if self.epoch_calls == 1 else self.end_epoch

    def list_sessions(self, owner):
        self.list_calls += 1
        if self.fail_list:
            raise BusError("fixture")
        return self.rows if self.list_calls == 1 else self.second

    def properties(self, owner, path):
        value = self.props[path]
        if isinstance(value, Exception):
            raise value
        return value

    def wait_for_change(self, seconds):
        self.waited.append(seconds)
        return self.trigger


def capture(bus, **kwargs):
    return collect(bus, wire.Deadline(2), clock=lambda: 100, **kwargs)


class CollectionTests(unittest.TestCase):
    def test_all_login_types_multiple_users_sessions_and_states(self):
        rows = (listed("c1", seat="seat0"), listed("2"), listed("3"),
                listed("4", "alice", 1001, "seat1"), listed("5"), listed("6"))
        props = {r.path: properties(r) for r in rows}
        for row, updates in zip(rows, (
            {"Service": "gdm-password", "Type": "wayland", "Display": ":0", "State": "active"},
            {"Service": "sshd", "Type": "tty", "RemoteHost": "192.0.2.5", "State": "closing"},
            {"Service": "login", "Type": "tty", "State": "online", "IdleHint": True, "IdleSinceHint": 10},
            {"Service": "gdm-password", "Type": "x11", "Display": ":1"},
            {"Service": "xrdp-sesman", "Type": "x11", "State": "opening"},
            {"Service": "future-service", "Type": "future-type", "State": "future-state"},
        )):
            props[row.path].update(updates)
        inventory = capture(FakeBus(rows, props=props))
        self.assertTrue(inventory.complete)
        by_id = {row.session_id: row for row in inventory.observations}
        self.assertEqual(len(by_id), 6)
        self.assertEqual(by_id["2"].os_state, "closing")
        self.assertEqual(by_id["2"].remote_address, "192.0.2.5")
        self.assertEqual(by_id["3"].idle_since_us, 10)
        self.assertEqual(by_id["5"].login_service, "xrdp-sesman")
        self.assertEqual(by_id["6"].os_state, "future-state")
        self.assertEqual(by_id["4"].display, ":1")
        self.assertEqual(by_id["c1"].username, "dave")
        self.assertTrue(all(row.transition_us is None for row in by_id.values()))
        self.assertTrue(all(row.last_verified_us == row.state_observed_us == 100 for row in by_id.values()))
        # Every normalized row can be consumed by Phase 3/5 wire model.
        report = Report("fixture-host", "fixture-boot", Position(1, 1), "inventory",
                        inventory.observations, complete=True)
        report.validate(10000)

    def test_unknown_properties_remain_unknown_not_invented(self):
        row = listed("7")
        source = {"Id": "7", "Name": "dave", "User": (1000, "/user/fixture")}
        data = capture(FakeBus((row,), props={row.path: source}))
        self.assertTrue(data.complete)
        session, = data.observations
        self.assertIsNone(session.os_state)
        self.assertIsNone(session.started_us)
        self.assertIsNone(session.idle_hint)
        self.assertIsNone(session.remote_host)
        self.assertIsNone(session.login_service)

    def test_empty_vs_failed_partial_duplicate_or_race(self):
        self.assertEqual(capture(FakeBus()), Inventory(True, epoch=EPOCH))
        self.assertFalse(capture(FakeBus(fail_list=True)).complete)
        row, other = listed("1"), listed("2")
        partial = capture(FakeBus((row, other), props={row.path: properties(row), other.path: BusError("fixture")}))
        self.assertFalse(partial.complete)
        self.assertEqual(partial.failure, "property_failure")
        self.assertEqual(len(partial.sessions), 1)
        for bus in (FakeBus((row, row)), FakeBus((row,), second=()), FakeBus((), second=(row,)),
                    FakeBus((row,), signal=True), FakeBus((row,), end_epoch=OTHER_EPOCH)):
            result = capture(bus)
            self.assertFalse(result.complete)
            self.assertEqual(result.sessions, ())

    def test_identity_mismatch_and_malformed_properties_do_not_authorize_absence(self):
        row = listed("1")
        for overrides in ({"Name": "alice"}, {"Id": "9"}, {"User": (1001, "/user/fixture")},
                          {"IdleHint": "true"}, {"Timestamp": False}, {"State": "bad\nstate"}):
            result = capture(FakeBus((row,), props={row.path: properties(row, **overrides)}))
            self.assertFalse(result.complete)
            self.assertEqual(result.sessions, ())
        before = capture(FakeBus((row,)))
        self.assertFalse(changes_between(before, Inventory(False, failure="unavailable")).reliable)

    def test_event_hints_and_periodic_fallback(self):
        row = listed("1")
        bus = FakeBus((row,), trigger=True)
        self.assertTrue(capture(bus, wait=.1).triggered)
        self.assertEqual(bus.waited, [.1])
        prior = capture(FakeBus((row,)))
        changed = capture(FakeBus((row,), props={row.path: properties(row, State="closing")}))
        delta = changes_between(prior, changed)
        self.assertTrue(delta.reliable)
        self.assertEqual([(e.kind, e.session_id) for e in delta.events], [("changed", "1")])
        self.assertFalse(delta.events[0].verified_absence)
        # A missed SessionRemoved signal is repaired by the next complete observation.
        terminated = changes_between(changed, capture(FakeBus()))
        self.assertEqual(terminated.events[0].kind, "terminated")
        self.assertTrue(terminated.events[0].verified_absence)
        self.assertEqual(changes_between(capture(FakeBus()), prior).events[0].kind, "established")

    def test_changes_never_infer_absence_after_source_restart_gap_or_id_reuse(self):
        row = listed("1")
        prior = capture(FakeBus((row,)))
        for current in (Inventory(False, failure="deadline"), Inventory(True, epoch=OTHER_EPOCH),
                        capture(FakeBus((listed("1", "alice", 1000),))),
                        capture(FakeBus((row,), props={row.path: properties(row, Timestamp=99)}))):
            self.assertEqual(changes_between(prior, current), Changes())
        updated_observation = replace(prior.sessions[0].observation, state_observed_us=200, last_verified_us=200)
        updated = replace(prior, sessions=(replace(prior.sessions[0], observation=updated_observation),))
        self.assertTrue(changes_between(prior, updated).reliable)
        self.assertEqual(changes_between(prior, updated).events, ())

    def test_worker_timeout_failure_and_valid_empty(self):
        with patch("rollcall.client.discovery.subprocess.run",
                   side_effect=subprocess.TimeoutExpired(cmd="fixture", timeout=1)):
            self.assertEqual(discover(timeout=1).failure, "deadline")
        with patch("rollcall.client.discovery.subprocess.run", return_value=subprocess.CompletedProcess(
                [], 0, stdout=b"{}")):
            self.assertFalse(discover().complete)
        child = subprocess.CompletedProcess([], 0, stdout=wire.encode(asdict(Inventory(True, epoch=EPOCH))))
        with patch.dict(os.environ, {"DBUS_SYSTEM_BUS_ADDRESS": "fixture-substitution"}), patch(
                "rollcall.client.discovery.subprocess.run", return_value=child) as run:
            self.assertTrue(discover().complete)
            self.assertNotIn("DBUS_SYSTEM_BUS_ADDRESS", run.call_args.kwargs["env"])
            self.assertLessEqual(run.call_args.kwargs["timeout"], 5)

    def test_cli_default_does_not_output_sensitive_fields(self):
        row = listed("1", username="private-user")
        value = capture(FakeBus((row,)))
        with patch.object(discovery, "discover", return_value=value), redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(discovery.main([]), 0)
            data = json.loads(stdout.getvalue())
            self.assertEqual(data["observed_count"], 1)
            self.assertNotIn("private-user", stdout.getvalue())
            self.assertNotIn("host.example.test", stdout.getvalue())
            self.assertNotIn("sessions", data)
        with patch.object(discovery, "discover", return_value=Inventory(False, failure="unavailable")), redirect_stdout(io.StringIO()) as stdout:
            self.assertEqual(discovery.main([]), 2)
            self.assertFalse(json.loads(stdout.getvalue())["complete"])


class NativeMessageTests(unittest.TestCase):
    """Use real libsystemd objects on an unconnected private socketpair.

    No D-Bus daemon, system bus, root access, or host login is involved.
    """
    @contextmanager
    def message(self):
        try:
            n = Native()
        except BusError:
            self.skipTest("systemd-libs not installed on development runner")
        lib, p, i, s = n.lib, C.c_void_p, C.c_int, C.c_char_p

        def bind(name, restype, *args):
            func = getattr(lib, name)
            func.restype, func.argtypes = restype, args
            return func

        new = bind("sd_bus_new", i, C.POINTER(p))
        set_fd = bind("sd_bus_set_fd", i, p, i, i)
        start = bind("sd_bus_start", i, p)
        new_message = bind("sd_bus_message_new_signal", i, p, C.POINTER(p), s, s, s)
        open_container = bind("sd_bus_message_open_container", i, p, C.c_char, s)
        close_container = bind("sd_bus_message_close_container", i, p)
        seal = bind("sd_bus_message_seal", i, p, C.c_uint64, C.c_uint64)
        rewind = bind("sd_bus_message_rewind", i, p, i)
        bus, msg = p(), p()
        left, right = socket.socketpair()
        self.addCleanup(right.close)
        self.addCleanup(left.close)

        def ok(result):
            self.assertGreaterEqual(result, 0)

        try:
            ok(new(C.byref(bus)))
            fd = left.detach()
            result = set_fd(bus, fd, fd)
            if result < 0:
                os.close(fd)
            ok(result)
            ok(start(bus))
            ok(new_message(bus, C.byref(msg), b"/fixture", b"org.example.Test", b"Fixture"))

            def append(kind, value):
                if kind in ("s", "o"):
                    item = C.c_char_p(value.encode())
                    pointer = C.cast(item, p)
                else:
                    item = {"u": C.c_uint32, "t": C.c_uint64, "b": C.c_int}[kind](value)
                    pointer = C.byref(item)
                ok(n.message_append_basic(msg, kind.encode(), pointer))

            def begin(kind, signature):
                ok(open_container(msg, kind.encode(), signature.encode()))

            def close():
                ok(close_container(msg))

            def read():
                ok(seal(msg, 1, 0))
                ok(rewind(msg, 1))
                return Message(n, msg)

            yield append, begin, close, read
        finally:
            if msg.value:
                n.message_unref(msg)
            if bus.value:
                n.close(bus)
                n.unref(bus)

    def test_native_list_sessions_signature_and_duplicate_rejected(self):
        row = listed("c1", seat="seat0")
        for count in (0, 1, 2):
            with self.message() as (append, begin, close, read):
                begin("a", "(susso)")
                for _ in range(count):
                    begin("r", "susso")
                    for kind, value in zip("susso", (row.session_id, row.uid, row.username, row.seat, row.path)):
                        append(kind, value)
                    close()
                close()
                message = read()
                if count == 2:
                    with self.assertRaises(BusError):
                        decode_sessions(message)
                else:
                    self.assertEqual(decode_sessions(message), (row,) if count else ())

    def test_native_getall_typed_boolean_u64_user_tuple_and_unknown_variant(self):
        with self.message() as (append, begin, close, read):
            begin("a", "{sv}")
            for key, signature, value in (("Id", "s", "c1"), ("IdleHint", "b", True),
                                          ("Timestamp", "t", 2**40), ("User", "(uo)", (1000, "/user/fixture")),
                                          ("NewFutureProperty", "as", ["ignored", "also ignored"])):
                begin("e", "sv")
                append("s", key)
                begin("v", signature)
                if signature == "(uo)":
                    begin("r", "uo")
                    append("u", value[0])
                    append("o", value[1])
                    close()
                elif signature == "as":
                    begin("a", "s")
                    for item in value:
                        append("s", item)
                    close()
                else:
                    append(signature, value)
                close()
                close()
            close()
            self.assertEqual(decode_properties(read()), {"Id": "c1", "IdleHint": True,
                             "Timestamp": 2**40, "User": (1000, "/user/fixture")})

    def test_native_wrong_variant_type_rejected(self):
        with self.message() as (append, begin, close, read):
            begin("a", "{sv}")
            begin("e", "sv")
            append("s", "IdleHint")
            begin("v", "s")
            append("s", "yes")
            close()
            close()
            close()
            with self.assertRaises(BusError):
                decode_properties(read())


if __name__ == "__main__":
    unittest.main()
