# SPDX-License-Identifier: AGPL-3.0-only
"""Phase 3: deterministic isolated SQLite reconciliation tests (RT-020–029, RT-ORDER, RT-REMOVE)."""

import itertools
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
from unittest.mock import patch

from rollcall.server import storage
from rollcall.server.reconciliation import (
    AuthorityError, AuthorizedLocalAdministrator, Reconciler, RemovalScope,
    Report, ReportError, ReporterScope, SessionObservation, VerifiedInstance,
)
from rollcall.server.storage import Repository, RepositoryTransaction
from rollcall.server.storage_models import HostReporting, Position, SessionKey, SessionOrder, SessionRecord
from rollcall.server.storage_schema import MIGRATIONS, SCHEMA_VERSION


class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repository = Repository(Path(self.tmp.name))
        self.repository.initialize()
        self.engine = Reconciler(self.repository)
        self.a, self.ga = self.enroll("alpha", "key-a")
        self.b, self.gb = self.enroll("beta", "key-b")
        self.admin = AuthorizedLocalAdministrator("operator", 1000)

    def enroll(self, hostname, credential):
        with self.repository.transaction(write=True) as tx:
            host = tx.create_host("duplicated-derived-id", hostname=hostname)
            tx.bind_credential(host.host_id, credential)
        scope = ReporterScope(host.host_id, "same-boot", credential)
        return scope, self.engine.open_generation(VerifiedInstance(scope), at_us=1)

    @staticmethod
    def obs(session_id="1", username="dave", uid=1000, **changes):
        return replace(SessionObservation(session_id, username, uid, 50, 49,
                                          os_state="active", idle_hint=False), **changes)

    @staticmethod
    def key(scope, session_id="1"):
        return SessionKey(scope.host_id, scope.boot_id, session_id)

    def report(self, scope, seq, kind="established", *, generation=None, sessions=(), **flags):
        if generation is None:
            generation = self.ga if scope == self.a else self.gb
        return Report(scope.host_id, scope.boot_id, Position(generation, seq), kind, sessions, **flags)

    def apply(self, scope, seq, kind="established", *, received_us=100, **kwargs):
        return self.engine.apply(scope, self.report(scope, seq, kind, **kwargs),
                                 received_us=received_us)

    def rows(self, scope):
        with self.repository.transaction() as tx:
            return list(tx.sessions(host_id=scope.host_id))

    def entries(self, scope):
        with self.repository.transaction() as tx:
            return list(tx.audit_entries(scope.host_id))

    def test_establish_duplicate_state_and_verified_termination(self):
        a = self.a
        original = self.report(a, 1, sessions=(self.obs(),))
        self.assertEqual(self.engine.apply(a, original, received_us=100).updated, 1)
        self.assertTrue(self.engine.apply(a, original, received_us=101).duplicate)
        with self.repository.transaction() as tx:
            self.assertEqual(tx.host_reporting(a.host_id), HostReporting(100, None))
        closing = self.obs(os_state="closing", transition_us=None,
                           state_observed_us=51, last_verified_us=52, idle_hint=None)
        self.apply(a, 2, "changed", sessions=(closing,), received_us=102)
        record, = self.rows(a)
        self.assertEqual((record.os_state, record.idle_hint, record.transition_us,
                          record.state_observed_us, record.last_verified_us, record.received_us),
                         ("closing", None, None, 51, 52, 102))
        with self.assertRaises(ReportError):
            self.apply(a, 3, "terminated", termination_id="1")  # unverified PAM logout
        self.assertEqual(len(self.rows(a)), 1)
        result = self.apply(a, 3, "terminated", termination_id="1",
                            verified_absence=True, received_us=103)
        self.assertEqual(result.removed, 1)
        self.assertEqual(self.rows(a), [])
        self.assertEqual(self.entries(a)[0].action, "termination")
        self.assertEqual(self.entries(a)[0].keys, (self.key(a),))
        with self.repository.transaction() as tx:
            self.assertEqual(tx.session_order(self.key(a)), SessionOrder(Position(self.ga, 3), "terminated"))

    def test_complete_empty_partial_and_scoped_inventory(self):
        self.apply(self.a, 1, sessions=(self.obs(),))
        self.apply(self.b, 1, sessions=(self.obs(),))
        self.apply(self.a, 2, "inventory", complete=False)
        self.assertEqual(len(self.rows(self.a)), 1)
        result = self.apply(self.a, 3, "inventory", complete=False,
                            sessions=(self.obs("2"),))
        self.assertEqual(result.updated, 1)
        self.assertEqual(len(self.rows(self.a)), 2)
        result = self.apply(self.a, 4, "inventory", complete=True,
                            sessions=(self.obs("2", os_state="future-state"), self.obs("3")))
        self.assertEqual((result.updated, result.removed, result.complete_boundary_advanced), (2, 1, True))
        self.assertEqual({r.key.session_id for r in self.rows(self.a)}, {"2", "3"})
        self.assertEqual(self.apply(self.a, 5, "inventory", complete=True).removed, 2)
        self.assertEqual(self.rows(self.a), [])
        self.assertEqual(len(self.rows(self.b)), 1)
        self.assertEqual([entry.action for entry in self.entries(self.a)],
                         ["inventory_absence", "inventory_absence"])

    def test_old_empty_and_old_termination_cannot_erase_newer_positive(self):
        self.apply(self.a, 5, sessions=(self.obs(),))
        self.apply(self.a, 3, "inventory", complete=True)
        self.apply(self.a, 4, "terminated", termination_id="1", verified_absence=True)
        self.assertEqual(len(self.rows(self.a)), 1)
        self.assertEqual(self.entries(self.a), [])
        # Older observations for unrelated IDs remain usable after the newer event.
        self.apply(self.a, 4 + 2, sessions=(self.obs("2"),))
        self.apply(self.a, 2, sessions=(self.obs("unknown-before-boundary"),))
        self.assertEqual({r.key.session_id for r in self.rows(self.a)}, {"1", "2"})

    def test_termination_before_establishment_and_unknown_absence_survive_reopen(self):
        self.apply(self.a, 5, "terminated", termination_id="1", verified_absence=True)
        self.apply(self.a, 7, "inventory", complete=True)
        self.engine = Reconciler(Repository(Path(self.tmp.name)))
        for sequence, sid in ((2, "1"), (6, "unknown")):
            self.assertEqual(self.apply(self.a, sequence, sessions=(self.obs(sid),)).ignored, 1)
        self.assertEqual(self.rows(self.a), [])
        self.apply(self.a, 8, sessions=(self.obs(),))
        self.assertEqual(len(self.rows(self.a)), 1)

    def test_older_nonconflicting_events_apply_and_newer_states_win(self):
        self.apply(self.a, 8, "changed", sessions=(self.obs(os_state="closing", idle_hint=None),))
        self.apply(self.a, 2, sessions=(self.obs("2"),))
        self.apply(self.a, 3, sessions=(self.obs(),))
        self.apply(self.a, 6, "inventory", complete=False, sessions=(self.obs("3"),))
        self.assertEqual({row.key.session_id: row.os_state for row in self.rows(self.a)},
                         {"1": "closing", "2": "active", "3": "active"})
        self.assertIsNone(self.rows(self.a)[0].idle_hint)
        # Conflicting owner cannot silently replace or partially mutate an active record.
        with self.assertRaises(ReportError):
            self.apply(self.a, 9, "inventory", complete=True,
                       sessions=(self.obs("4"), self.obs(uid=1001)))
        self.assertEqual(len(self.rows(self.a)), 3)
        with self.repository.transaction() as tx:
            self.assertIsNone(tx.report_digest(self.a.host_id, self.a.boot_id, Position(self.ga, 9)))
            self.assertIsNone(tx.inventory_boundary(self.a.host_id, self.a.boot_id))

    def test_permutations_of_event_snapshot_and_termination_converge(self):
        # Each independent stream observes the same history, delivered in all six orders.
        for i, order in enumerate(itertools.permutations((1, 2, 3))):
            scope, gen = self.enroll(f"perm-{i}", f"perm-key-{i}")
            reports = {
                1: self.report(scope, 1, generation=gen, sessions=(self.obs(),)),
                2: self.report(scope, 2, "inventory", generation=gen, complete=True,
                               sessions=(self.obs("2"),)),
                3: self.report(scope, 3, "terminated", generation=gen,
                               termination_id="2", verified_absence=True),
            }
            for sequence in order:
                self.engine.apply(scope, reports[sequence], received_us=100 + sequence)
            self.assertEqual(self.rows(scope), [], order)

    def test_duplicate_inventory_and_contradictory_reused_position(self):
        original = self.report(self.a, 1, "inventory", complete=True,
                               sessions=(self.obs(), self.obs("2")))
        self.engine.apply(self.a, original, received_us=100)
        self.assertTrue(self.engine.apply(self.a, replace(original, sessions=tuple(reversed(original.sessions))),
                                          received_us=120).duplicate)
        self.engine = Reconciler(self.repository)
        with self.assertRaises(ReportError):
            self.apply(self.a, 1, sessions=(self.obs("unrelated"),), received_us=130)
        with self.repository.transaction() as tx:
            self.assertEqual(tx.host_reporting(self.a.host_id), HostReporting(100, 100))
        self.assertEqual(len(self.rows(self.a)), 2)

    def test_reporting_metadata_valid_empty_never_and_stale_complete(self):
        self.apply(self.a, 3, "inventory", complete=True, received_us=100)
        self.apply(self.a, 5, "inventory", complete=False, received_us=110)
        self.apply(self.a, 2, "inventory", complete=True, received_us=120)
        with self.repository.transaction() as tx:
            self.assertEqual(tx.host_reporting(self.a.host_id), HostReporting(120, 100))
            self.assertIsNone(tx.host_reporting(self.b.host_id))
            self.assertEqual(tx.inventory_boundary(self.a.host_id, self.a.boot_id), Position(self.ga, 3))
        self.assertEqual(self.rows(self.a), self.rows(self.b))

    def test_generation_restart_fences_late_reports_and_receipts(self):
        self.apply(self.a, 9, sessions=(self.obs(),))
        new_gen = self.engine.open_generation(VerifiedInstance(self.a), at_us=110)
        self.assertGreater(new_gen, self.ga)
        with self.assertRaises(ReportError):
            self.apply(self.a, 1000, "inventory", complete=True)
        # No speculative deletion when opening a generation.
        self.assertEqual(len(self.rows(self.a)), 1)
        self.apply(self.a, 1, "inventory", complete=True, generation=new_gen)
        self.assertEqual(self.rows(self.a), [])
        self.engine = Reconciler(self.repository)
        with self.assertRaises(ReportError):
            self.apply(self.a, 999, sessions=(self.obs(),))
        with self.repository.transaction() as tx:
            self.assertEqual(tx.report_receipt_count(self.a.host_id, self.a.boot_id, self.ga), 0)
            self.assertEqual(tx.live_generation(self.a.host_id, self.a.boot_id), new_gen)

    def test_unknown_boot_and_cross_host_never_remove(self):
        self.apply(self.a, 1, sessions=(self.obs(),))
        self.apply(self.b, 1, sessions=(self.obs(),))
        fake = replace(self.a, boot_id="unverified")
        with self.assertRaises(AuthorityError):
            self.apply(fake, 2, "inventory", complete=True)
        with self.assertRaises(AuthorityError):
            self.engine.apply(self.a, self.report(self.b, 2, "inventory", complete=True), received_us=100)
        with self.assertRaises(AuthorityError):
            self.engine.open_generation(fake, at_us=100)
        with self.assertRaises(AuthorityError):
            self.engine.open_generation(VerifiedInstance(replace(self.a, credential_ref=self.b.credential_ref)),
                                        at_us=100)
        self.assertEqual((len(self.rows(self.a)), len(self.rows(self.b))), (1, 1))
        self.assertEqual(self.entries(self.a), [])

    def test_verified_reboot_is_scoped_audited_and_cannot_revert(self):
        self.apply(self.a, 1, sessions=(self.obs(),))
        self.apply(self.b, 1, sessions=(self.obs(),))
        rebooted = replace(self.a, boot_id="verified-new-boot")
        generation = self.engine.open_generation(VerifiedInstance(rebooted), at_us=200)
        self.assertEqual(self.rows(self.a), [])
        self.assertEqual(len(self.rows(self.b)), 1)
        with self.repository.transaction() as tx:
            self.assertIsNone(tx.instance_reporting(rebooted.host_id, rebooted.boot_id))
            self.assertEqual(tx.instance_reporting(self.a.host_id, self.a.boot_id),
                             HostReporting(100, None))
        self.apply(rebooted, 1, sessions=(self.obs(),), generation=generation)
        self.assertEqual(self.rows(self.a)[0].key, self.key(rebooted))
        self.assertEqual(self.entries(self.a)[0].action, "verified_boot")
        self.assertEqual(self.entries(self.a)[0].keys, (self.key(self.a),))
        self.assertEqual((self.entries(self.a)[0].boot_id, self.entries(self.a)[0].prior_boot_id),
                         (rebooted.boot_id, self.a.boot_id))
        with self.repository.transaction() as tx:
            self.assertEqual(tx.instance_reporting(rebooted.host_id, rebooted.boot_id),
                             HostReporting(100, None))
        with self.assertRaises(AuthorityError):
            self.apply(self.a, 99, sessions=(self.obs(),))
        with self.assertRaises(AuthorityError):
            self.engine.open_generation(VerifiedInstance(self.a), at_us=220)
        self.assertEqual(self.rows(self.a)[0].key, self.key(rebooted))

    def test_revoked_disabled_and_silent_hosts_preserve_sessions(self):
        self.apply(self.a, 1, sessions=(self.obs(),))
        self.apply(self.b, 1, sessions=(self.obs(),))
        with self.repository.transaction(write=True) as tx:
            tx.disable_credential(self.a.credential_ref)
            tx.set_host_enabled(self.b.host_id, False)
        for scope in (self.a, self.b):
            with self.assertRaises(AuthorityError):
                self.apply(scope, 2, "inventory", complete=True, received_us=10**15)
            with self.assertRaises(AuthorityError):
                self.engine.open_generation(VerifiedInstance(scope), at_us=10**15)
            self.assertEqual(len(self.rows(scope)), 1)
        self.engine = Reconciler(Repository(Path(self.tmp.name)))
        self.assertEqual((len(self.rows(self.a)), len(self.rows(self.b))), (1, 1))

    def test_admin_individual_fences_restores_and_audits(self):
        self.apply(self.a, 1, sessions=(self.obs(),))
        self.apply(self.a, 2, sessions=(self.obs("2"),))
        key = self.key(self.a)
        removed = self.engine.administrative_remove(self.admin, RemovalScope(self.a.host_id, key=key),
                                                    reason="operator correction", at_us=200)
        self.assertEqual(removed, (key,))
        self.assertEqual([r.key.session_id for r in self.rows(self.a)], ["2"])
        with self.repository.transaction() as tx:
            self.assertEqual(tx.session_order(key), SessionOrder(Position(self.ga, 1), "present"))
            self.assertIsNone(tx.live_generation(self.a.host_id, self.a.boot_id))
        entry, = self.entries(self.a)
        self.assertEqual((entry.action, entry.actor_username, entry.actor_uid, entry.reason,
                          entry.at_us, entry.keys),
                         ("admin_override", "operator", 1000, "operator correction", 200, (key,)))
        self.engine = Reconciler(self.repository)
        with self.assertRaises(ReportError):
            self.apply(self.a, 99, sessions=(self.obs(),))
        new_gen = self.engine.open_generation(VerifiedInstance(self.a), at_us=210)
        self.apply(self.a, 1, "inventory", complete=True, generation=new_gen,
                   sessions=(self.obs(), self.obs("2")))
        self.assertEqual(len(self.rows(self.a)), 2)

    def test_admin_removal_by_name_uses_canonical_scope_and_rejects_ambiguity(self):
        from rollcall.server.storage import HostSelectionError
        self.apply(self.a, 1, "inventory", complete=True, sessions=(self.obs(), self.obs("2")))
        self.apply(self.b, 1, sessions=(self.obs(),))
        with self.repository.transaction(write=True) as tx:
            tx.update_host_attributes(self.b.host_id, hostname="alpha", fqdn="beta.example",
                                      addresses=())
        with self.assertRaises(HostSelectionError):
            self.engine.administrative_remove(self.admin, RemovalScope("alpha"),
                                              reason="ambiguous", confirm_bulk=True, at_us=200)
        self.assertEqual(len(self.rows(self.a)), 2)
        self.assertEqual(len(self.rows(self.b)), 1)
        self.assertEqual(self.entries(self.a), [])
        self.assertEqual(self.entries(self.b), [])
        with self.repository.transaction(write=True) as tx:
            tx.update_host_attributes(self.a.host_id, hostname="alpha", fqdn="alpha.example",
                                      addresses=())
        key = self.key(self.a)
        removed = self.engine.administrative_remove(
            self.admin, RemovalScope("alpha.example", key=replace(key, host_id="alpha.example")),
            reason="individual", at_us=201)
        self.assertEqual(removed, (key,))
        self.assertEqual(self.entries(self.a)[-1].keys, (key,))
        removed = self.engine.administrative_remove(
            self.admin, RemovalScope("alpha.example", owner=("dave", 1000)),
            reason="owner", confirm_bulk=True, at_us=202)
        self.assertEqual(removed, (self.key(self.a, "2"),))
        self.assertEqual(len(self.rows(self.b)), 1)

    def test_admin_bulk_scopes_exact_pair_and_confirmation(self):
        for seq, observation in enumerate((self.obs(), self.obs("2", uid=1001),
                                           self.obs("3", username="DAVE")), 1):
            self.apply(self.a, seq, sessions=(observation,))
        self.apply(self.b, 1, sessions=(self.obs(),))
        scope = RemovalScope(self.a.host_id, owner=("dave", 1000))
        for actor, reason, confirmed in ((self.a, "reason", True), (self.admin, " ", True),
                                         (self.admin, "reason", False)):
            with self.assertRaises((ReportError, AuthorityError)):
                self.engine.administrative_remove(actor, scope, reason=reason,
                                                  confirm_bulk=confirmed, at_us=200)
        with self.assertRaises(ReportError):
            RemovalScope(self.a.host_id, key=self.key(self.b))
        self.assertEqual(len(self.rows(self.a)), 3)
        self.assertEqual(self.entries(self.a), [])
        removed = self.engine.administrative_remove(self.admin, scope, reason="owner correction",
                                                    confirm_bulk=True, at_us=201)
        self.assertEqual(removed, (self.key(self.a),))
        self.assertEqual({r.username for r in self.rows(self.a)}, {"dave", "DAVE"})
        self.assertEqual(len(self.rows(self.b)), 1)
        self.assertEqual(len(self.engine.administrative_remove(
            self.admin, RemovalScope(self.a.host_id), reason="host correction",
            confirm_bulk=True, at_us=202)), 2)
        self.assertEqual(self.rows(self.a), [])
        self.assertEqual(len(self.rows(self.b)), 1)

    def test_atomic_failure_in_audit_rolls_back_report_admin_and_boot(self):
        self.apply(self.a, 1, sessions=(self.obs(),))
        with patch.object(RepositoryTransaction, "audit_operation", side_effect=RuntimeError("injected")):
            with self.assertRaises(RuntimeError):
                self.apply(self.a, 2, "inventory", complete=True)
            with self.assertRaises(RuntimeError):
                self.engine.administrative_remove(self.admin, RemovalScope(self.a.host_id, key=self.key(self.a)),
                                                  reason="test", at_us=200)
            with self.assertRaises(RuntimeError):
                self.engine.open_generation(VerifiedInstance(replace(self.a, boot_id="new")), at_us=200)
        with self.repository.transaction() as tx:
            self.assertEqual(tx.live_generation(self.a.host_id, self.a.boot_id), self.ga)
            self.assertEqual(tx.host(self.a.host_id).current_boot_id, self.a.boot_id)
            self.assertIsNone(tx.inventory_boundary(self.a.host_id, self.a.boot_id))
            self.assertIsNone(tx.report_digest(self.a.host_id, self.a.boot_id, Position(self.ga, 2)))
            self.assertIsNotNone(tx.session(self.key(self.a)))
        self.assertEqual(self.entries(self.a), [])
        self.assertEqual(self.apply(self.a, 2, "inventory", complete=True).removed, 1)

    def test_concurrent_event_and_snapshot_order_not_arrival(self):
        barrier = Barrier(2)
        reports = (self.report(self.a, 2, "inventory", complete=True),
                   self.report(self.a, 3, sessions=(self.obs(),)))
        def send(report):
            barrier.wait(timeout=2)
            return Reconciler(Repository(Path(self.tmp.name))).apply(self.a, report, received_us=100)
        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(send, report) for report in reports]
            for future in futures:
                future.result(timeout=3)
        self.assertEqual(len(self.rows(self.a)), 1)
        with self.repository.transaction() as tx:
            self.assertEqual(tx.session_order(self.key(self.a)).position, Position(self.ga, 3))

    def test_replay_ledger_and_payload_limits(self):
        limited = Reconciler(self.repository, receipt_limit=1, max_sessions_per_report=1)
        first = self.report(self.a, 1, sessions=(self.obs(),))
        limited.apply(self.a, first, received_us=100)
        self.assertTrue(limited.apply(self.a, first, received_us=101).duplicate)
        with self.assertRaises(ReportError):
            limited.apply(self.a, self.report(self.a, 2, "inventory", complete=True), received_us=100)
        new_gen = limited.open_generation(VerifiedInstance(self.a), at_us=200)
        over = self.report(self.a, 1, "inventory", generation=new_gen, complete=True,
                           sessions=(self.obs(), self.obs("2")))
        with self.assertRaises(ReportError):
            limited.apply(self.a, over, received_us=100)
        self.assertEqual(len(self.rows(self.a)), 1)

    def test_backup_restore_preserves_audit_live_generation_and_replay(self):
        self.apply(self.a, 1, sessions=(self.obs(),))
        self.apply(self.a, 2, "terminated", termination_id="1", verified_absence=True)
        report = self.report(self.a, 3, "inventory", complete=True, sessions=(self.obs("2"),))
        self.engine.apply(self.a, report, received_us=110)
        backup = Path(self.tmp.name) / "snapshot.sqlite3"
        self.repository.backup_to(backup)
        fresh = Path(self.tmp.name) / "restored"
        fresh.mkdir(mode=0o700)
        restored = Repository.restore_into_new_directory(backup, fresh)
        restored_engine = Reconciler(restored)
        self.assertTrue(restored_engine.apply(self.a, report, received_us=999).duplicate)
        with self.assertRaises(ReportError):
            restored_engine.apply(self.a, replace(report, sessions=()), received_us=999)
        with restored.transaction() as tx:
            self.assertEqual(tx.live_generation(self.a.host_id, self.a.boot_id), self.ga)
            self.assertEqual(tx.instance_reporting(self.a.host_id, self.a.boot_id),
                             HostReporting(110, 110))
            self.assertEqual(tx.inventory_boundary(self.a.host_id, self.a.boot_id), Position(self.ga, 3))
            self.assertEqual(tx.session_order(self.key(self.a)).disposition, "terminated")
            self.assertEqual(list(tx.audit_entries(self.a.host_id)), self.entries(self.a))
            self.assertEqual([row.key.session_id for row in tx.sessions(host_id=self.a.host_id)], ["2"])

    def test_malformed_reports_rejected_without_mutation(self):
        self.apply(self.a, 1, sessions=(self.obs(),))
        valid = self.report(self.a, 2, "inventory", complete=True, sessions=(self.obs(),))
        for report in (replace(valid, complete=None), replace(valid, complete=1),
                       replace(valid, sessions=(self.obs(), self.obs())),
                       replace(valid, position=Position(self.ga, 0)),
                       replace(valid, verified_absence=True), replace(valid, kind="bogus"),
                       replace(valid, sessions=[self.obs()])):
            with self.assertRaises(ReportError):
                self.engine.apply(self.a, report, received_us=101)
        for kwargs in ({"username": ""}, {"uid": True}, {"last_verified_us": True},
                       {"os_state": "\x00bad"}, {"idle_hint": 1}):
            with self.assertRaises(ReportError):
                replace(self.obs(), **kwargs)
        self.assertEqual(len(self.rows(self.a)), 1)
        with self.repository.transaction() as tx:
            self.assertIsNone(tx.inventory_boundary(self.a.host_id, self.a.boot_id))
            self.assertEqual(tx.host_reporting(self.a.host_id), HostReporting(100, None))


class SchemaUpgradeTests(unittest.TestCase):
    def test_v1_backup_and_atomic_upgrade_preserve_state(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            repo = Repository(root)
            with patch.object(storage, "SCHEMA_VERSION", 1):
                repo.initialize()
                with repo.transaction(write=True) as tx:
                    host = tx.create_host("derived")
                    tx.record_instance(host.host_id, "boot", 1)
                    tx.set_current_boot_after_verification(host.host_id, "boot")
                    tx.bind_credential(host.host_id, "credential")
                    tx.register_generation(host.host_id, "boot", 3)
                    record = SessionRecord(SessionKey(host.host_id, "boot", "1"),
                                           "dave", 1000, 10, 11)
                    tx.persist_reconciled_session(record, Position(3, 7))
            backup = root / "before.sqlite3"
            repo.backup_to(backup)
            with patch.dict(MIGRATIONS, {2: ("CREATE TABLE partial_upgrade (x)", "BAD SQL")}):
                with self.assertRaises(sqlite3.OperationalError):
                    repo.initialize()
            with sqlite3.connect(repo.path) as db:
                self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 1)
                self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='partial_upgrade'").fetchone())
            repo.initialize()
            with repo.transaction() as tx:
                self.assertEqual(tx.session(record.key), record)
                self.assertEqual(tx.session_order(record.key).position, Position(3, 7))
                self.assertIsNone(tx.live_generation(host.host_id, "boot"))
            scope = ReporterScope(host.host_id, "boot", "credential")
            gen = Reconciler(repo).open_generation(VerifiedInstance(scope), at_us=20)
            self.assertEqual(gen, 4)
            destination = root / "restore"
            destination.mkdir(mode=0o700)
            restored = Repository.restore_into_new_directory(backup, destination)
            restored.initialize()
            with restored.transaction() as tx:
                self.assertEqual(tx.session(record.key), record)
                self.assertIsNone(tx.live_generation(host.host_id, "boot"))
            with sqlite3.connect(restored.path) as db:
                self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
