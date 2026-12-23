# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated real SQLite tests for RT-STORAGE-001/002 and repository building blocks."""

import os
import sqlite3
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from rollcall.server.storage import DATABASE_NAME, Repository, StorageError
from rollcall.server.storage_models import HostReporting, Position, SessionKey, SessionOrder, SessionRecord
from rollcall.server.storage_schema import APPLICATION_ID, MIGRATIONS, SCHEMA_VERSION


class StorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.directory = Path(self.tmp.name)
        self.repo = Repository(self.directory, busy_timeout=0.03)

    def populate(self):
        self.repo.initialize()
        with self.repo.transaction(write=True) as tx:
            first = tx.create_host("same-derived-machine", hostname="alpha")
            second = tx.create_host("same-derived-machine", hostname="beta")
            for host in (first, second):
                tx.record_instance(host.host_id, "boot", 100)
                tx.register_generation(host.host_id, "boot", 1)
                tx.set_current_boot_after_verification(host.host_id, "boot")
            a = SessionRecord(SessionKey(first.host_id, "boot", "1"), "dave", 1000,
                              200, 201, state_observed_us=199, transition_us=198,
                              started_us=190, os_state="closing", idle_hint=False)
            b = SessionRecord(SessionKey(second.host_id, "boot", "1"), "dave", 1000,
                              201, 202, os_state="future-state")
            c = replace(b, key=replace(b.key, session_id="2"), uid=1001)
            d = replace(b, key=replace(b.key, session_id="3"), username="DAVE")
            for record in (a, b, c, d):
                tx.persist_reconciled_session(record, Position(1, 1))
            tx.bind_credential(first.host_id, "opaque-key-ref")
        return first, second, a, b, c, d

    def test_human_session_order_and_host_name_resolution(self):
        from rollcall.common.auth_protocol import UserIdentity
        from rollcall.common.models import QuerySpec
        from rollcall.server.authorization import Permissions
        from rollcall.server.query_view import authorized_view
        from rollcall.server.storage import HostSelectionError

        self.repo.initialize()
        with self.repo.transaction(write=True) as tx:
            z = tx.create_host("z", hostname="Zebra")
            a = tx.create_host("a", hostname="alpha", fqdn="alpha.example")
            f = tx.create_host("f", fqdn="middle.example")
            for host in (z, a, f):
                tx.record_instance(host.host_id, "boot", 100)
                tx.register_generation(host.host_id, "boot", 1)
                tx.set_current_boot_after_verification(host.host_id, "boot")
            rows = ((a, "8", "dave", 80), (z, "7", "dave", 30),
                    (a, "9", "dave", 40), (a, "0", "dave", None),
                    (a, "5", "dave", 300), (z, "4", "alice", 40),
                    (a, "6", "zoe", 10), (f, "3", "dave", 20))
            for host, sid, name, start in rows:
                tx.persist_reconciled_session(
                    SessionRecord(SessionKey(host.host_id, "boot", sid), name,
                                  1000 if name == "dave" else 1001, 200, 200,
                                  started_us=start), Position(1, 1))
            self.assertEqual(tx.resolve_host_selector(a.host_id), a.host_id)
            self.assertEqual(tx.resolve_host_selector("alpha"), a.host_id)
            self.assertEqual(tx.resolve_host_selector("alpha.example"), a.host_id)
            # Matching both name fields on one host is not an ambiguity.
            tx.update_host_attributes(a.host_id, hostname="alpha", fqdn="alpha", addresses=())
            self.assertEqual(tx.resolve_host_selector("alpha"), a.host_id)
            # A disabled duplicate is still a distinct enrolled host.
            duplicate = tx.create_host("duplicate", hostname="duplicate", fqdn="alpha")
            tx.set_host_enabled(duplicate.host_id, False)
            with self.assertRaises(HostSelectionError) as exc:
                tx.resolve_host_selector("alpha")
            self.assertTrue(exc.exception.ambiguous)
            with self.assertRaises(HostSelectionError) as exc:
                tx.resolve_host_selector("missing")
            self.assertFalse(exc.exception.ambiguous)

        def ids(view):
            return [item["session"]["key"]["session_id"] for item in view["sessions"]]

        with self.repo.transaction() as tx:
            own = Permissions(UserIdentity("dave", 1000))
            view = authorized_view(tx, own, QuerySpec(view="list"), now=250, stale_seconds=180)
            self.assertEqual(ids(view), ["9", "8", "0", "5", "3", "7"])
            all_read = Permissions(UserIdentity("dave", 1000), read_all=True)
            view = authorized_view(tx, all_read, QuerySpec(view="list", all_sessions=True),
                                   now=250, stale_seconds=180)
            self.assertEqual(ids(view), ["4", "9", "8", "0", "5", "3", "7", "6"])
            # Filtering still precedes ordering; duplicate host names are legal read filters.
            view = authorized_view(tx, all_read, QuerySpec(view="list", all_sessions=True,
                                                           host_name="alpha"),
                                   now=250, stale_seconds=180)
            self.assertEqual(ids(view), ["9", "8", "0", "5", "6"])

    def test_initialization_and_configurable_directory(self):
        self.assertEqual(Repository().path, Path("/var/lib/rollcall") / DATABASE_NAME)
        self.assertEqual(self.repo.path.parent, self.directory)
        self.repo.initialize()
        self.repo.initialize()
        self.assertEqual(self.repo.path.stat().st_mode & 0o777, 0o600)
        with sqlite3.connect(self.repo.path) as db:
            self.assertEqual(db.execute("PRAGMA application_id").fetchone()[0], APPLICATION_ID)
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            self.assertEqual(db.execute("PRAGMA journal_mode").fetchone()[0], "delete")
        with self.repo.transaction() as tx:
            self.assertEqual(list(tx.sessions()), [])

    def test_refuses_foreign_database_and_newer_version(self):
        with sqlite3.connect(self.repo.path) as db:
            db.execute("CREATE TABLE sqlitefoo (x)")
            db.execute("INSERT INTO sqlitefoo VALUES (42)")
        self.repo.path.chmod(0o600)
        with self.assertRaises(StorageError):
            self.repo.initialize()
        with sqlite3.connect(self.repo.path) as db:
            self.assertEqual(db.execute("SELECT x FROM sqlitefoo").fetchone()[0], 42)
            db.execute(f"PRAGMA application_id={APPLICATION_ID}")
            db.execute(f"PRAGMA user_version={SCHEMA_VERSION + 1}")
        with self.assertRaises(StorageError):
            self.repo.initialize()
        with self.assertRaises(StorageError):
            with self.repo.transaction():
                pass

    def test_migration_is_atomic_and_retryable(self):
        with patch.dict(MIGRATIONS, {1: ("CREATE TABLE partial (x)", "BAD STATEMENT")}):
            with self.assertRaises(sqlite3.OperationalError):
                self.repo.initialize()
        with sqlite3.connect(self.repo.path) as db:
            self.assertEqual(db.execute("PRAGMA application_id").fetchone()[0], 0)
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT name FROM sqlite_master").fetchall(), [])
        self.repo.initialize()

    def test_identity_keys_and_exact_owner_survive_restart(self):
        first, second, a, b, c, d = self.populate()
        repo = Repository(self.directory)
        with repo.transaction(write=True) as tx:
            self.assertNotEqual(first.host_id, second.host_id)
            self.assertEqual({h.host_id for h in tx.hosts_for_derived_machine("same-derived-machine")},
                             {first.host_id, second.host_id})
            self.assertEqual(set(tx.sessions(owner=("dave", 1000))), {a, b})
            self.assertEqual(list(tx.sessions(owner=("dave", 1001))), [c])
            self.assertEqual(list(tx.sessions(owner=("DAVE", 1000))), [d])
            self.assertEqual(tx.session(a.key), a)
            self.assertEqual(tx.session(b.key), b)
            self.assertIsNone(b.idle_hint)
            tx.update_host_attributes(first.host_id, hostname="renamed", fqdn="renamed.example",
                                      addresses=[("ip", "192.0.2.1"), ("mac", "02:00:00:00:00:01")])
            tx.record_instance(first.host_id, "new-boot", 250)
            self.assertEqual(tx.host(first.host_id).current_boot_id, "boot")
            tx.register_generation(first.host_id, "new-boot", 1)
            new = replace(a, key=replace(a.key, boot_id="new-boot"))
            tx.persist_reconciled_session(new, Position(1, 1))
            tx.set_current_boot_after_verification(first.host_id, "new-boot")
            tx.set_host_enabled(first.host_id, False)
            tx.disable_credential("opaque-key-ref")
        with repo.transaction() as tx:
            host = tx.host(first.host_id)
            self.assertEqual((host.hostname, host.current_boot_id, host.enabled),
                             ("renamed", "new-boot", False))
            self.assertEqual(tx.credential_binding("opaque-key-ref"), (first.host_id, False))
            self.assertEqual(set(tx.sessions(host_id=first.host_id)), {a, new})
            self.assertEqual(len(list(tx.host_addresses(first.host_id))), 2)

    def test_conflicting_credential_and_unverified_boot_rejected_by_constraints(self):
        first, second, a, *_ = self.populate()
        with self.repo.transaction(write=True) as tx:
            with self.assertRaises(sqlite3.IntegrityError):
                tx.bind_credential(second.host_id, "opaque-key-ref")
            with self.assertRaises(sqlite3.IntegrityError):
                tx.set_current_boot_after_verification(first.host_id, "unobserved-boot")
            self.assertEqual(tx.credential_binding("opaque-key-ref"), (first.host_id, True))
            self.assertEqual(tx.host(first.host_id).current_boot_id, "boot")
            self.assertEqual(tx.session(a.key), a)

    def test_order_and_absence_markers_survive_restart(self):
        first, second, a, b, *_ = self.populate()
        with self.repo.transaction(write=True) as tx:
            tx.register_generation(first.host_id, "boot", 2)
            tx.persist_reconciled_session(a, Position(2, 1))
            with self.assertRaises(StorageError):
                tx.persist_reconciled_session(replace(a, uid=1001), Position(2, 2))
            with self.assertRaises(StorageError):
                tx.persist_reconciled_session(a, Position(1, 99))
            tx.persist_authoritative_absence(a.key, Position(2, 2), disposition="terminated")
            tx.persist_complete_boundary(first.host_id, "boot", Position(2, 3))
        with Repository(self.directory).transaction(write=True) as tx:
            self.assertIsNone(tx.session(a.key))
            self.assertEqual(tx.session_order(a.key), SessionOrder(Position(2, 2), "terminated"))
            self.assertEqual(tx.session(b.key), b)
            self.assertEqual(tx.inventory_boundary(first.host_id, "boot"), Position(2, 3))
            for position in (Position(1, 99), Position(2, 2)):
                with self.assertRaises(StorageError):
                    tx.persist_reconciled_session(a, position)
            with self.assertRaises(StorageError):
                tx.persist_complete_boundary(first.host_id, "boot", Position(2, 1))
            # A boundary alone stores metadata; reconciliation must decide removals.
            tx.persist_complete_boundary(second.host_id, "boot", Position(1, 5))
            self.assertEqual(tx.session(b.key), b)

    def test_reporting_metadata_distinguishes_never_partial_and_complete(self):
        first, second, *_ = self.populate()
        with self.repo.transaction(write=True) as tx:
            self.assertIsNone(tx.host_reporting(first.host_id))
            tx.record_accepted_report(first.host_id, 20)
            self.assertEqual(tx.host_reporting(first.host_id), HostReporting(20, None))
            tx.record_accepted_report(first.host_id, 30, complete_inventory=True)
            tx.record_accepted_report(first.host_id, 40)
            tx.record_accepted_report(first.host_id, 25, complete_inventory=True)
            self.assertEqual(tx.host_reporting(first.host_id), HostReporting(40, 30))
            self.assertIsNone(tx.host_reporting(second.host_id))

    def test_transaction_and_savepoint_rollback(self):
        first, _, a, *_ = self.populate()
        with self.repo.transaction(write=True) as tx:
            tx.update_host_attributes(first.host_id, hostname="alpha", fqdn=None,
                                      addresses=[("ip", "192.0.2.1")])
            with self.assertRaises(sqlite3.IntegrityError):
                tx.update_host_attributes(first.host_id, hostname="wrong", fqdn=None,
                                          addresses=[("ip", "192.0.2.2"), ("bad-kind", "x")])
            self.assertEqual(tx.host(first.host_id).hostname, "alpha")
            self.assertEqual(list(tx.host_addresses(first.host_id)), [("ip", "192.0.2.1")])
        with self.assertRaises(RuntimeError):
            with self.repo.transaction(write=True) as tx:
                tx.persist_authoritative_absence(a.key, Position(1, 2), disposition="inventory_absent")
                tx.record_accepted_report(first.host_id, 100)
                raise RuntimeError("simulated interruption")
        with self.repo.transaction() as tx:
            self.assertEqual(tx.session(a.key), a)
            self.assertEqual(tx.session_order(a.key), SessionOrder(Position(1, 1), "present"))
            self.assertIsNone(tx.host_reporting(first.host_id))
            with self.assertRaises(sqlite3.OperationalError):
                tx.create_host("not-writable")

    def test_concurrent_writer_retries_without_partial_changes(self):
        self.repo.initialize()
        competing = Repository(self.directory, busy_timeout=0.03)
        with self.repo.transaction(write=True) as tx:
            host = tx.create_host("one")
            with self.assertRaises(sqlite3.OperationalError):
                with competing.transaction(write=True):
                    self.fail("competing writer should not acquire the write lock")
        with competing.transaction(write=True) as tx:
            self.assertEqual(tx.host(host.host_id), host)
            tx.create_host("two")

    def test_backup_restore_preserves_all_metadata_without_overwriting(self):
        first, _, a, b, *_ = self.populate()
        with self.repo.transaction(write=True) as tx:
            tx.persist_authoritative_absence(a.key, Position(1, 2), disposition="inventory_absent")
            tx.persist_complete_boundary(first.host_id, "boot", Position(1, 2))
            tx.record_accepted_report(first.host_id, 250, complete_inventory=True)
        backup = self.directory / "backup.sqlite3"
        self.repo.backup_to(backup)
        self.assertEqual(backup.stat().st_mode & 0o777, 0o600)
        with self.assertRaises(StorageError):
            self.repo.backup_to(backup)
        # Changes after the snapshot must not appear in the restored copy.
        with self.repo.transaction(write=True) as tx:
            tx.set_host_enabled(first.host_id, False)
        restore = self.directory / "restore"
        restore.mkdir(mode=0o700)
        recovered = Repository.restore_into_new_directory(backup, restore)
        with recovered.transaction() as tx:
            self.assertTrue(tx.host(first.host_id).enabled)
            self.assertEqual(tx.credential_binding("opaque-key-ref"), (first.host_id, True))
            self.assertEqual(tx.session(b.key), b)
            self.assertIsNone(tx.session(a.key))
            self.assertEqual(tx.session_order(a.key), SessionOrder(Position(1, 2), "inventory_absent"))
            self.assertEqual(tx.inventory_boundary(first.host_id, "boot"), Position(1, 2))
            self.assertEqual(tx.host_reporting(first.host_id), HostReporting(250, 250))
        with self.assertRaises(StorageError):
            Repository.restore_into_new_directory(backup, restore)
        self.assertEqual(list(self.directory.glob(".rollcall-copy-*")), [])

    def test_permissions_and_links_fail_closed(self):
        self.directory.chmod(0o755)
        try:
            with self.assertRaises(StorageError):
                self.repo.initialize()
        finally:
            self.directory.chmod(0o700)
        self.repo.initialize()
        self.repo.path.chmod(0o644)
        try:
            with self.assertRaises(StorageError):
                with self.repo.transaction():
                    pass
        finally:
            self.repo.path.chmod(0o600)
        original = self.directory / "original"
        self.repo.path.rename(original)
        self.repo.path.symlink_to(original)
        with self.assertRaises(StorageError):
            self.repo.initialize()
        self.repo.path.unlink()
        os.link(original, self.repo.path)
        with self.assertRaises(StorageError):
            self.repo.initialize()
        self.repo.path.unlink()
        original.rename(self.repo.path)
        with self.repo.transaction():
            pass

    def test_invalid_position_uid_and_timeout(self):
        for invalid in (-1, True, 1.5, 2**63):
            with self.assertRaises(ValueError):
                Position(invalid, 0)
        for invalid in (-1, True, 2**32 - 1):
            with self.assertRaises(ValueError):
                SessionRecord(SessionKey("h", "b", "s"), "dave", invalid, 1, 2)
        for invalid in (0, -1, True, float("inf"), float("nan")):
            with self.assertRaises(ValueError):
                Repository(self.directory, busy_timeout=invalid)
