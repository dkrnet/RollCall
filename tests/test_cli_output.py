# SPDX-License-Identifier: AGPL-3.0-only
"""Idle duration presentation without live platform or cryptography dependencies."""
import io
import unittest
from dataclasses import asdict, replace

from rollcall.common.cli_output import idle, render_view
from rollcall.common.models import SessionKey, SessionRecord


class IdleDurationTests(unittest.TestCase):
    def setUp(self):
        self.row = SessionRecord(SessionKey("host-id", "boot-id", "1"), "user", 1000,
                                 300_000_000_000, 300_000_000_000,
                                 idle_hint=True, idle_since_us=0)

    def test_elapsed_format_boundaries(self):
        for seconds, expected in ((0, "00:00:00"), (59, "00:00:59"),
                                  (60, "00:01:00"), (3599, "00:59:59"),
                                  (3600, "01:00:00"), (86399, "23:59:59"),
                                  (86400, "1d 00:00:00"),
                                  (183845, "2d 03:04:05")):
            with self.subTest(seconds=seconds):
                row = replace(self.row, idle_since_us=self.row.last_verified_us
                              - seconds * 1_000_000)
                self.assertEqual(idle(row, self.row.last_verified_us + 900_000_000),
                                 f"yes ({expected})")

    def test_idle_unknown_and_invalid_preserved(self):
        for hint, since, expected in ((None, 0, "unknown"), (False, 0, "no"),
                                      (True, None, "yes"), (True, -1, "yes"),
                                      (True, self.row.last_verified_us + 1, "yes")):
            with self.subTest(hint=hint, since=since):
                self.assertEqual(idle(replace(self.row, idle_hint=hint, idle_since_us=since),
                                      self.row.last_verified_us), expected)

    def test_compact_verbose_and_raw_timestamps(self):
        row = replace(self.row, idle_since_us=self.row.last_verified_us - 3661_000_000)
        value = {"as_of_us": row.last_verified_us + 1_000_000, "scope": "own_visible_hosts",
                 "coverage": "limited", "hosts": [
                     {"host_id": row.key.host_id, "hostname": "host", "fqdn": None,
                      "boot_id": row.key.boot_id, "status": "stale",
                      "last_report_us": row.received_us, "last_complete_inventory_us": row.received_us,
                      "matched_sessions": 1}],
                 "sessions": [{"session": asdict(row), "freshness": "unverified"}]}
        for verbose in (False, True):
            out = io.StringIO()
            render_view(value, "list", verbose=verbose, out=out, width=200)
            self.assertIn("yes (01:01:01)", out.getvalue())
        self.assertEqual(value["sessions"][0]["session"]["idle_since_us"], row.idle_since_us)
