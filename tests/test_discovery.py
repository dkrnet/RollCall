# SPDX-License-Identifier: AGPL-3.0-only
"""RT-SESSION-001 / RT-010–015: no live login manager or real account lookup."""
import ctypes as C
import io
import json
import os
import socket
import subprocess
import unittest
from contextlib import contextmanager, redirect_stdout, redirect_stderr
from dataclasses import asdict, replace
from unittest.mock import patch

from rollcall.client import discovery
from rollcall.client.diagnostic_privacy import DiagnosticAliases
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

    def test_collection_preserves_native_list_order_without_order_race(self):
        # Deliberately not lexical order; a different listing order on
        # recheck is not a session membership change.
        rows = (listed("20"), listed("3", "alice", 1001), listed("1"))
        inventory = capture(FakeBus(rows, second=tuple(reversed(rows))))
        self.assertTrue(inventory.complete)
        self.assertEqual([o.session_id for o in inventory.observations],
                         [row.session_id for row in rows])
        reordered = capture(FakeBus(tuple(reversed(rows))))
        delta = changes_between(inventory, reordered)
        self.assertTrue(delta.reliable)
        self.assertEqual(delta.events, ())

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

    def test_packaged_worker_preserves_python_isolation(self):
        from rollcall.common import worker
        child = subprocess.CompletedProcess([], 0, stdout=wire.encode(asdict(Inventory(True, epoch=EPOCH))))
        with patch("rollcall.client.discovery.subprocess.run", return_value=child) as run:
            for isolated, flag in ((1, "-I"), (0, "-s")):
                with patch.object(worker.sys, "flags", type("Flags", (), {"isolated": isolated})()):
                    self.assertTrue(discover().complete)
                    self.assertEqual(run.call_args.args[0][1:], [flag, "-m", "rollcall.client.discovery_worker"])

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


class DiagnosticPrivacyTests(unittest.TestCase):
    def fixture(self):
        # Same name, different UID; different name, same UID. Never collapse
        # either distinction. IDs, addresses and all custom strings are synthetic.
        rows = (listed("private-session-a", "private-user-a", 57891, "private-seat"),
                listed("private-session-b", "private-user-a", 57892),
                listed("private-session-c", "private-user-b", 57891))
        props = {
            rows[0].path: properties(rows[0], RemoteHost="192.0.2.89",
                                     TTY="private-tty", Display="private-display",
                                     Leader=984321, Timestamp=1234567890123456,
                                     IdleSinceHint=1234567890123457,
                                     Service="private-service", Type="private-type",
                                     State="private-state", Class="private-class"),
            rows[1].path: properties(rows[1], RemoteHost="2001:db8::89",
                                     State="closing"),
            rows[2].path: properties(rows[2], RemoteHost="private-host.example.test",
                                     IdleHint=None, Leader=0),
        }
        return capture(FakeBus(rows, props=props))

    def cli(self, inventory, *args):
        with patch.object(discovery, "discover", return_value=inventory), patch.object(
                discovery.os, "geteuid", return_value=0), redirect_stdout(io.StringIO()) as out:
            code = discovery.main(list(args))
        return code, json.loads(out.getvalue())

    def assert_private(self, output):
        encoded = json.dumps(output)
        for forbidden in ("private-", "192.0.2.89", "2001:db8::89", "57891", "57892",
                          "984321", "1234567890123456", "1234567890123457",
                          "pts/1", EPOCH[0], EPOCH[1]):
            self.assertNotIn(forbidden, encoded)

    def test_details_anonymize_every_identity_and_preserve_relationships(self):
        inventory = self.fixture()
        raw = asdict(inventory)
        code, output = self.cli(inventory, "--details")
        self.assertEqual(code, 0)
        self.assertTrue(output["anonymized"])
        self.assert_private(output)
        rows = output["sessions"]
        a, b, c = (row["observation"] for row in rows)
        self.assertEqual(set(a), set(raw["sessions"][0]["observation"]))
        self.assertEqual(set(rows[0]), set(raw["sessions"][0]))
        self.assertEqual(a["username"], b["username"])
        self.assertNotEqual(a["username"], c["username"])
        self.assertEqual(a["uid"], c["uid"])
        self.assertNotEqual(a["uid"], b["uid"])
        self.assertEqual(len({x["session_id"] for x in (a, b, c)}), 3)
        self.assertEqual(a["remote_host"], a["remote_address"])
        self.assertTrue(a["remote_address"].startswith("ipv4-"))
        self.assertEqual(b["remote_host"], b["remote_address"])
        self.assertTrue(b["remote_address"].startswith("ipv6-"))
        self.assertTrue(c["remote_host"].startswith("host-"))
        self.assertIsNone(c["remote_address"])
        self.assertEqual(a["last_verified_us"], a["state_observed_us"])
        self.assertEqual(a["last_verified_us"], b["last_verified_us"])
        self.assertNotEqual(a["started_us"], a["idle_since_us"])
        self.assertIsNone(a["transition_us"])
        self.assertFalse(a["idle_hint"])
        self.assertIsNone(c["idle_hint"])
        self.assertIsNone(c["idle_since_us"])
        self.assertIsNone(rows[2]["leader"])
        self.assertTrue(rows[0]["remote"])
        self.assertEqual(b["os_state"], "closing")
        self.assertEqual(b["login_service"], "sshd")
        self.assertEqual(b["session_type"], "tty")
        self.assertEqual(rows[1]["session_class"], "user")
        for value, prefix in ((a["username"], "user-"), (a["uid"], "uid-"),
                              (a["session_id"], "session-"), (a["terminal"], "tty-"),
                              (a["display"], "display-"), (a["started_us"], "time-"),
                              (rows[0]["seat"], "seat-"), (rows[0]["leader"], "pid-"),
                              (a["login_service"], "service-"), (a["session_type"], "type-"),
                              (a["os_state"], "state-"), (rows[0]["session_class"], "class-")):
            self.assertTrue(value.startswith(prefix))
        # Anonymization never mutates the authoritative capture.
        self.assertEqual(asdict(inventory), raw)

    def test_aggregate_masks_custom_labels_and_preserves_counts(self):
        code, output = self.cli(self.fixture())
        self.assertEqual(code, 0)
        self.assert_private(output)
        self.assertEqual(output["observed_count"], 3)
        self.assertEqual(sum(row["count"] for row in output["categories"]), 3)
        self.assertIn({"service": "sshd", "type": "tty", "state": "closing",
                       "class": "user", "count": 1}, output["categories"])
        self.assertIn({"service": "service-001", "type": "type-001",
                       "state": "state-001", "class": "class-001", "count": 1},
                      output["categories"])

    def test_watch_events_use_same_aliases_and_new_run_resets(self):
        before = self.fixture()
        a, b, c = before.sessions
        changed = replace(a, observation=replace(a.observation, os_state="closing"))
        new = replace(c, observation=replace(c.observation, session_id="private-session-new"))
        after = replace(before, sessions=(changed, c, new))
        now = [0.0]

        def clock():
            return now[0]

        def sleep(seconds):
            now[0] += seconds

        def discover_once(**kwargs):
            now[0] += 0.5
            return before if now[0] <= 0.5 else after

        with patch.object(discovery, "discover", side_effect=discover_once), patch.object(
                discovery.os, "geteuid", return_value=0), patch.object(
                discovery.time, "monotonic", side_effect=clock), patch.object(
                discovery.time, "sleep", side_effect=sleep), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(discovery.main(["--details", "--watch", "1"]), 0)
        initial, subsequent = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assert_private(initial)
        self.assert_private(subsequent)
        ids = [row["observation"]["session_id"] for row in initial["sessions"]]
        events = {event["kind"]: event for event in subsequent["events"]}
        self.assertTrue(subsequent["changes_reliable"])
        self.assertEqual(events["changed"]["session_id"], ids[0])
        self.assertEqual(events["changed"]["observation"], subsequent["sessions"][0]["observation"])
        self.assertEqual(events["terminated"]["session_id"], ids[1])
        self.assertIsNone(events["terminated"]["observation"])
        self.assertTrue(events["terminated"]["verified_absence"])
        self.assertEqual(events["established"]["observation"], subsequent["sessions"][2]["observation"])
        self.assertNotIn(events["established"]["session_id"], ids)
        self.assertEqual(events["established"]["observation"]["username"],
                         initial["sessions"][2]["observation"]["username"])
        # New command has independent aliases, not a persistent fingerprint.
        _, alone = self.cli(replace(before, sessions=(c,)), "--details")
        self.assertEqual(alone["sessions"][0]["observation"]["session_id"], ids[0])
        self.assertNotEqual(alone["sessions"][0]["observation"]["username"],
                            initial["sessions"][2]["observation"]["username"])

    def test_changes_only_keeps_events_signals_errors_and_resynchronization(self):
        before = self.fixture()
        a, b, c = before.sessions
        refreshed = replace(before, sessions=tuple(
            replace(row, observation=replace(row.observation, last_verified_us=200,
                                             state_observed_us=200)) for row in before.sessions))
        signaled = replace(refreshed, triggered=True, signals=("property_changed",))
        new = replace(c, observation=replace(c.observation, session_id="private-session-new"))
        after = replace(refreshed, sessions=refreshed.sessions + (new,))
        metadata_change = replace(after, sessions=(replace(after.sessions[0], seat="private-new-seat"),
                                                   *after.sessions[1:]))
        failed = Inventory(False, failure="deadline")
        terminated = replace(metadata_change, sessions=metadata_change.sessions[:-1])
        restarted = replace(terminated, epoch=OTHER_EPOCH)
        captures = (before, refreshed, signaled, after, after, metadata_change,
                    failed, failed, metadata_change, terminated, restarted, restarted)
        now = [0.0]
        calls = []

        def discover_once(**kwargs):
            capture_index = len(calls)
            calls.append(kwargs)
            now[0] = 30.0 if capture_index == len(captures) - 1 else now[0] + 0.5
            return captures[capture_index]

        with patch.object(discovery, "discover", side_effect=discover_once), patch.object(
                discovery.os, "geteuid", return_value=0), patch.object(
                discovery.time, "monotonic", side_effect=lambda: now[0]), patch.object(
                discovery.time, "sleep", side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)
                ), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(discovery.main(["--details", "--watch", "30", "--changes-only"]), 2)
        self.assertEqual(len(calls), len(captures))
        output = [json.loads(line) for line in out.getvalue().splitlines()]
        self.assertEqual(len(output), 9)
        for entry in output:
            self.assert_private(entry)
        initial, signal, login, metadata, failure1, failure2, recovery, logout, restart = output
        self.assertFalse(initial["changes_reliable"])
        self.assertEqual(signal["signal_hints"], ["property_changed"])
        self.assertEqual(login["event_counts"], {"established": 1})
        self.assertNotEqual(metadata["sessions"][0]["seat"], login["sessions"][0]["seat"])
        for failure in (failure1, failure2):
            self.assertFalse(failure["complete"])
            self.assertEqual(failure["failure"], "deadline")
        self.assertTrue(recovery["complete"])
        self.assertFalse(recovery["changes_reliable"])
        self.assertEqual(logout["event_counts"], {"terminated": 1})
        self.assertEqual(login["events"][0]["session_id"], logout["events"][0]["session_id"])
        self.assertTrue(logout["events"][0]["verified_absence"])
        self.assertFalse(restart["changes_reliable"])

    def test_changes_only_requires_watch(self):
        with patch("sys.stderr", new=io.StringIO()), patch.object(discovery, "discover") as discover_mock:
            with self.assertRaises(SystemExit) as error:
                discovery.main(["--changes-only"])
            self.assertEqual(error.exception.code, 2)
            discover_mock.assert_not_called()

    def test_short_final_watch_budget_prioritizes_collection(self):
        inventory = self.fixture()
        now = [0.0]
        calls = []

        def discover_once(**kwargs):
            calls.append(kwargs)
            now[0] = 4.0 if len(calls) == 1 else 6.0
            return inventory

        with patch.object(discovery, "discover", side_effect=discover_once), patch.object(
                discovery.time, "monotonic", side_effect=lambda: now[0]), redirect_stdout(io.StringIO()):
            self.assertEqual(discovery.main(["--watch", "6"]), 0)
        self.assertEqual(calls, [{"timeout": 5, "wait": 0}, {"timeout": 2, "wait": 0}])

    def table_cli(self, inventory, *args):
        with patch.object(discovery, "discover", return_value=inventory), patch.object(
                discovery.os, "geteuid", return_value=0), redirect_stdout(io.StringIO()) as out:
            code = discovery.main(["--table", *args])
        return code, out.getvalue()

    def test_table_details_readable_and_anonymized(self):
        inventory = self.fixture()
        code, output = self.table_cli(inventory, "--details")
        self.assertEqual(code, 0)
        self.assert_private(output)
        lines = output.splitlines()
        self.assertEqual(lines[0], "Anonymized | Complete | 3 sessions")
        self.assertEqual(lines[1], "Events: not comparable (initial, incomplete or resynchronizing capture)")
        self.assertEqual(lines[2].split(), ["SESSION", "UID", "USER", "SEAT", "TTY",
                                             "SERVICE", "TYPE", "STATE", "CLASS", "DISPLAY",
                                             "ORIGIN", "IDLE"])
        a, b, c = [line.split() for line in lines[3:]]
        self.assertEqual(a[2], b[2])
        self.assertNotEqual(a[1], b[1])
        self.assertEqual(a[1], c[1])
        self.assertNotEqual(a[2], c[2])
        self.assertTrue(lines[2].startswith("    SESSION      UID  USER"))
        self.assertEqual(a[10], "ipv4-001")
        self.assertEqual(b[10], "ipv6-001")
        self.assertEqual(c[10], "host-001")
        self.assertEqual(b[5:9], ["sshd", "tty", "closing", "user"])
        self.assertEqual(a[11], "no")
        self.assertEqual(c[11], "-")
        self.assertNotIn("time-", output)
        self.assertNotIn("pid-", output)

    def test_table_summary_and_empty_incomplete_distinction(self):
        code, output = self.table_cli(self.fixture())
        self.assertEqual(code, 0)
        self.assert_private(output)
        self.assertNotIn("session-001", output)
        self.assertIn("SERVICE", output)
        self.assertIn("COUNT", output)
        self.assertTrue(any(line.split() == ["sshd", "tty", "closing", "user", "1"]
                            for line in output.splitlines()))
        code, empty = self.table_cli(Inventory(True, epoch=EPOCH), "--details")
        self.assertEqual(code, 0)
        self.assertIn("Complete | 0 sessions", empty)
        self.assertIn("No sessions.", empty)
        code, failed = self.table_cli(Inventory(False, failure="deadline"), "--details")
        self.assertEqual(code, 2)
        self.assertIn("INCOMPLETE (deadline)", failed)
        self.assertIn("absence is not verified", failed)
        self.assertNotIn("No sessions.", failed)
        partial = Inventory(False, self.fixture().sessions[:1], "property_failure", EPOCH)
        code, partial_text = self.table_cli(partial, "--details")
        self.assertEqual(code, 2)
        self.assertIn("1 row observed (not an authoritative inventory)", partial_text)
        self.assertIn("session-001", partial_text)
        self.assert_private(partial_text)

    def test_table_watch_retains_signals_and_verified_event_aliases(self):
        before = self.fixture()
        after = replace(before, sessions=before.sessions[1:], triggered=True,
                        signals=("session_removed",))
        captures = (before, before, after, Inventory(False, failure="inconsistent"), after)
        now = [0.0]
        calls = []

        def discover_once(**kwargs):
            capture_index = len(calls)
            calls.append(kwargs)
            now[0] = 20.0 if capture_index == len(captures) - 1 else now[0] + 0.5
            return captures[capture_index]

        with patch.object(discovery, "discover", side_effect=discover_once), patch.object(
                discovery.os, "geteuid", return_value=0), patch.object(
                discovery.time, "monotonic", side_effect=lambda: now[0]), patch.object(
                discovery.time, "sleep", side_effect=lambda seconds: now.__setitem__(0, now[0] + seconds)
                ), redirect_stdout(io.StringIO()) as out:
            self.assertEqual(discovery.main(["--details", "--watch", "20", "--changes-only", "--table"]), 2)
        output = out.getvalue()
        self.assert_private(output)
        self.assertEqual(len(calls), 5)
        self.assertEqual(output.count("Anonymized |"), 4)
        self.assertIn("Events: 1 terminated", output)
        self.assertIn("Signals: session_removed", output)
        self.assertIn("terminated: session-001 (verified absence)", output)
        self.assertIn("INCOMPLETE (inconsistent)", output)
        self.assertEqual(output.count("Events: not comparable"), 3)

    def test_table_alias_exhaustion_safe_and_root_gate(self):
        with patch.object(discovery, "DiagnosticAliases", return_value=DiagnosticAliases(limit=1)):
            code, output = self.table_cli(self.fixture(), "--details")
        self.assertEqual(code, 2)
        self.assertEqual(output.strip(), "Anonymized | INCOMPLETE (diagnostic_privacy_limit) | No inventory available")
        with patch.object(discovery.os, "geteuid", return_value=1000), patch.object(
                discovery, "discover") as discover_mock, patch("sys.stderr", new=io.StringIO()):
            with self.assertRaises(SystemExit) as error:
                discovery.main(["--details", "--table"])
            self.assertEqual(error.exception.code, 2)
            discover_mock.assert_not_called()

    def raw_cli(self, inventory, *args):
        with patch.object(discovery, "discover", return_value=inventory), patch.object(
                discovery.os, "geteuid", return_value=0), redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            code = discovery.main(["--no-anonymize", *args])
        self.assertIn("WARNING: unredacted diagnostic", err.getvalue())
        return code, out.getvalue()

    def test_raw_opt_out_is_root_only_in_all_formats(self):
        for args in ([], ["--table"], ["--details"], ["--details", "--table", "--watch", "1"]):
            with self.subTest(args=args), patch.object(discovery.os, "geteuid", return_value=1000), patch.object(
                    discovery, "discover") as discover_mock, patch("sys.stderr", new=io.StringIO()) as err:
                with self.assertRaises(SystemExit) as error:
                    discovery.main(["--no-anonymize", *args])
                self.assertEqual(error.exception.code, 2)
                self.assertIn("--no-anonymize requires local root", err.getvalue())
                discover_mock.assert_not_called()

    def test_raw_json_values_are_exact_and_default_still_anonymized(self):
        inventory = self.fixture()
        original = asdict(inventory)
        code, output = self.raw_cli(inventory, "--details")
        data = json.loads(output)
        self.assertEqual(code, 0)
        self.assertIs(data["anonymized"], False)
        self.assertEqual(data["sessions"], list(original["sessions"]))
        self.assertIsInstance(data["sessions"][0]["observation"]["uid"], int)
        self.assertNotIn(EPOCH[0], output)
        self.assertNotIn(EPOCH[1], output)
        self.assertEqual(asdict(inventory), original)
        code, summary = self.raw_cli(inventory)
        self.assertEqual(code, 0)
        self.assertIs(json.loads(summary)["anonymized"], False)
        self.assertIn("private-service", summary)
        self.assertNotIn("private-user", summary)
        code, default = self.cli(inventory, "--details")
        self.assertEqual(code, 0)
        self.assertIs(default["anonymized"], True)
        self.assert_private(default)

    def test_raw_table_matches_local_columns_and_escapes_controls(self):
        inventory = self.fixture()
        first = inventory.sessions[0]
        transformed = replace(first, observation=replace(first.observation,
                              username="fixture\u202euser", os_state="state\u009b29m"))
        inventory = replace(inventory, sessions=(transformed, *inventory.sessions[1:]))
        code, output = self.raw_cli(inventory, "--details", "--table")
        self.assertEqual(code, 0)
        self.assertIn("UNREDACTED (sensitive; keep local) | Complete | 3 sessions", output)
        self.assertEqual(output.splitlines()[2].split()[:5], ["SESSION", "UID", "USER", "SEAT", "TTY"])
        self.assertIn("private-session-a", output)
        self.assertIn("57891", output)
        self.assertIn("192.0.2.89", output)
        self.assertIn("2001:db8::89", output)
        self.assertIn("private-seat", output)
        self.assertIn("private-tty", output)
        self.assertIn("private-display", output)
        self.assertIn("fixture\\u202euser", output)
        self.assertIn("state\\x9b29m", output)
        self.assertNotIn("\u202e", output)
        self.assertNotIn("\u009b", output)
        self.assertNotIn(EPOCH[0], output)
        self.assertNotIn("1234567890123456", output)
        code, failed = self.raw_cli(Inventory(False, failure="deadline"), "--table")
        self.assertEqual(code, 2)
        self.assertIn("UNREDACTED (sensitive; keep local) | INCOMPLETE (deadline)", failed)
        self.assertNotIn("No sessions.", failed)

    def test_raw_watch_events_retain_actual_ids(self):
        before = self.fixture()
        after = replace(before, sessions=before.sessions[1:], triggered=True,
                        signals=("session_removed",))
        captures = (before, before, after)
        now = [0.0]
        calls = []

        def discover_once(**kwargs):
            index = len(calls)
            calls.append(kwargs)
            now[0] = 10.0 if index == len(captures) - 1 else now[0] + 0.5
            return captures[index]

        with patch.object(discovery, "discover", side_effect=discover_once), patch.object(
                discovery.os, "geteuid", return_value=0), patch.object(discovery.time, "monotonic", side_effect=lambda: now[0]), redirect_stdout(io.StringIO()) as out, redirect_stderr(io.StringIO()) as err:
            self.assertEqual(discovery.main(["--details", "--table", "--no-anonymize",
                                             "--watch", "10", "--changes-only"]), 0)
        self.assertEqual(len(calls), 3)
        self.assertEqual(out.getvalue().count("UNREDACTED"), 2)
        self.assertIn("terminated: private-session-a (verified absence)", out.getvalue())
        self.assertIn("Signals: session_removed", out.getvalue())
        self.assertEqual(err.getvalue().count("WARNING"), 1)

    def test_alias_exhaustion_stops_without_raw_fallback(self):
        with patch.object(discovery, "DiagnosticAliases", return_value=DiagnosticAliases(limit=1)):
            code, output = self.cli(self.fixture(), "--details")
        self.assertEqual(code, 2)
        self.assertEqual(output, {"anonymized": True, "complete": False,
                                  "failure": "diagnostic_privacy_limit"})

    def test_details_still_require_root(self):
        with patch.object(discovery.os, "geteuid", return_value=1000), patch.object(
                discovery, "discover") as discover_mock:
            with patch("sys.stderr", new=io.StringIO()):
                with self.assertRaises(SystemExit) as error:
                    discovery.main(["--details"])
            self.assertEqual(error.exception.code, 2)
            discover_mock.assert_not_called()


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
