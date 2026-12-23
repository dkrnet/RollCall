# SPDX-License-Identifier: AGPL-3.0-only
"""Central-service-only persistence. Authorization and reconciliation are caller duties."""

import math
import os
import sqlite3
import stat
import tempfile
import time
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from pathlib import Path
from typing import Iterable, Iterator, Optional, Tuple

from rollcall.common.auth_protocol import AuthenticationError, identifier, uuid_id
from rollcall.common.config import DATA_DIRECTORY
from rollcall.server.storage_models import (
    AuditEntry, BootApproval, EnrollmentAuditEntry, HostRecord, HostReporting, IdentityHold,
    Position, SessionKey, SessionOrder, SessionRecord, TrustedKey,
)
from rollcall.server.storage_schema import APPLICATION_ID, MIGRATIONS, SCHEMA_VERSION

REQUEST_DEADLINE = ContextVar("repository_request_deadline", default=None)


DATABASE_NAME = "rollcall.sqlite3"
SQLITE_MINIMUM = (3, 24, 0)


class HostSelectionError(ValueError):
    """A hostname selector matched no host or more than one host."""

    def __init__(self, *, ambiguous=False):
        self.ambiguous = ambiguous
        super().__init__("Ambiguous host name" if ambiguous else "Unknown host name")


class StorageError(RuntimeError):
    """Repository operation could not safely proceed."""


def _private_directory(directory: Path) -> None:
    try:
        info = directory.lstat()
    except OSError:
        raise StorageError("Repository directory must already exist") from None
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise StorageError("Repository directory must be private and owned by the service identity")


def _private_file(path: Path) -> None:
    _private_directory(path.parent)
    try:
        info = path.lstat()
    except OSError:
        raise StorageError("Repository file is missing or inaccessible") from None
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) & 0o077):
        raise StorageError("Repository file must be a private regular file owned by the service identity")


def _connect(path: Path, busy_timeout: float, *, readonly: bool = False) -> sqlite3.Connection:
    if sqlite3.sqlite_version_info < SQLITE_MINIMUM:
        raise StorageError("The Python SQLite library must be version 3.24 or later")
    _private_file(path)
    mode = "ro" if readonly else "rw"
    deadline = REQUEST_DEADLINE.get()
    if deadline is not None:
        busy_timeout = min(busy_timeout, deadline.remaining())
    connection = sqlite3.connect(
        path.as_uri() + "?mode=" + mode,
        uri=True, timeout=busy_timeout, isolation_level=None,
    )
    try:
        if deadline is not None:
            connection.set_progress_handler(lambda: int(time.monotonic() >= deadline.end), 1000)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        if connection.execute("PRAGMA foreign_keys").fetchone()[0] != 1:
            raise StorageError("SQLite foreign-key enforcement is unavailable")
        connection.execute("PRAGMA synchronous = FULL")
        if connection.execute("PRAGMA journal_mode").fetchone()[0].lower() != "delete":
            raise StorageError("Unexpected SQLite journal mode; maintenance review required")
        if readonly:
            connection.execute("PRAGMA query_only = ON")
        return connection
    except BaseException:
        connection.close()
        raise


def _version(connection: sqlite3.Connection) -> Tuple[int, int]:
    return (
        connection.execute("PRAGMA application_id").fetchone()[0],
        connection.execute("PRAGMA user_version").fetchone()[0],
    )


def _require_schema(connection: sqlite3.Connection) -> None:
    if _version(connection) != (APPLICATION_ID, SCHEMA_VERSION):
        raise StorageError("Repository application ID or schema version is not supported")


@contextmanager
def _transaction(connection: sqlite3.Connection, *, write: bool) -> Iterator[None]:
    connection.execute("BEGIN IMMEDIATE" if write else "BEGIN")
    try:
        yield
        deadline = REQUEST_DEADLINE.get()
        if deadline is not None:
            deadline.remaining()
        connection.commit()
    except BaseException:
        connection.rollback()
        raise


def _migrate(connection: sqlite3.Connection) -> None:
    """All migrations and the version update are one atomic transaction."""
    with _transaction(connection, write=True):
        application_id, version = _version(connection)
        if version < 0 or version > SCHEMA_VERSION:
            raise StorageError("Repository schema version is not supported")
        if version == 0:
            existing = connection.execute(
                "SELECT 1 FROM sqlite_master LIMIT 1"
            ).fetchone()
            if application_id != 0 or existing is not None:
                raise StorageError("Refusing to initialize an unrecognized existing database")
            connection.execute(f"PRAGMA application_id = {APPLICATION_ID}")
        elif application_id != APPLICATION_ID:
            raise StorageError("Database does not belong to RollCall")
        for next_version in range(version + 1, SCHEMA_VERSION + 1):
            for statement in MIGRATIONS[next_version]:
                connection.execute(statement)
            connection.execute(f"PRAGMA user_version = {next_version}")
        _require_schema(connection)


def _positive_timeout(value: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or value <= 0:
        raise ValueError("Timeout must be finite and positive")
    return float(value)


def _copy_database(source: Path, target: Path, busy_timeout: float, timeout: float) -> None:
    """Publish a checked SQLite backup atomically, without replacing any file."""
    timeout = _positive_timeout(timeout)
    _private_file(source)
    _private_directory(target.parent)
    if target.exists() or target.is_symlink():
        raise StorageError("Backup/restore target must not already exist")
    deadline = time.monotonic() + timeout

    def ensure_time(*_args) -> None:
        if time.monotonic() >= deadline:
            raise StorageError("Database backup deadline exceeded")

    def sqlite_progress() -> int:
        return int(time.monotonic() >= deadline)

    fd, temporary_name = tempfile.mkstemp(prefix=".rollcall-copy-", dir=target.parent)
    os.close(fd)
    temporary = Path(temporary_name)
    try:
        source_db = _connect(source, min(busy_timeout, timeout), readonly=True)
        try:
            source_version = _version(source_db)
            if source_version[0] != APPLICATION_ID or not 1 <= source_version[1] <= SCHEMA_VERSION:
                raise StorageError("Backup source is not a supported RollCall database")
            target_db = _connect(temporary, min(busy_timeout, timeout))
            try:
                source_db.backup(target_db, pages=128, progress=ensure_time, sleep=0.025)
                ensure_time()
                target_db.set_progress_handler(sqlite_progress, 1000)
                if _version(target_db) != source_version:
                    raise StorageError("Copied database schema does not match source")
                result = target_db.execute("PRAGMA quick_check").fetchall()
                if len(result) != 1 or result[0][0] != "ok":
                    raise StorageError("Copied database failed integrity check")
                if target_db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                    raise StorageError("Copied database failed foreign-key check")
                ensure_time()
            finally:
                target_db.close()
        finally:
            source_db.close()
        with temporary.open("rb") as file:
            os.fsync(file.fileno())
        ensure_time()
        # REGRESSION GUARD: link fails rather than replacing a pre-existing target.
        os.link(temporary, target, follow_symlinks=False)
        temporary.unlink()
        directory_fd = os.open(target.parent, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        if temporary.exists():
            temporary.unlink()


class Repository:
    """Explicit storage lifecycle in an already-private, service-owned directory."""

    def __init__(self, data_directory: Path = DATA_DIRECTORY, *, busy_timeout: float = 1.0):
        self.path = Path(data_directory).absolute() / DATABASE_NAME
        self.busy_timeout = _positive_timeout(busy_timeout)

    def initialize(self) -> None:
        _private_directory(self.path.parent)
        try:
            descriptor = os.open(
                self.path, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600,
            )
        except FileExistsError:
            pass
        else:
            os.close(descriptor)
        connection = _connect(self.path, self.busy_timeout)
        try:
            _migrate(connection)
        finally:
            connection.close()

    @contextmanager
    def transaction(self, *, write: bool = False) -> Iterator["RepositoryTransaction"]:
        connection = _connect(self.path, self.busy_timeout, readonly=not write)
        try:
            with _transaction(connection, write=write):
                _require_schema(connection)
                yield RepositoryTransaction(connection)
        finally:
            connection.close()

    def backup_to(self, destination: Path, *, timeout: float = 30.0) -> None:
        _copy_database(self.path, Path(destination).absolute(), self.busy_timeout, timeout)

    @classmethod
    def restore_into_new_directory(
        cls, backup_path: Path, data_directory: Path, *, timeout: float = 30.0,
        busy_timeout: float = 1.0,
    ) -> "Repository":
        """Offline recovery only. Never replace existing live repository files."""
        repository = cls(data_directory, busy_timeout=busy_timeout)
        _copy_database(
            Path(backup_path).absolute(), repository.path, repository.busy_timeout, timeout,
        )
        return repository


def _key(key: SessionKey) -> Tuple[str, str, str]:
    return key.host_id, key.boot_id, key.session_id


_SESSION_FIELDS = (
    "username", "uid", "last_verified_us", "received_us", "state_observed_us",
    "transition_us", "started_us", "session_type", "login_service", "remote_host",
    "remote_address", "terminal", "display", "os_state", "idle_hint", "idle_since_us",
)


def _session(row: sqlite3.Row) -> SessionRecord:
    fields = {name: row[name] for name in _SESSION_FIELDS}
    if fields["idle_hint"] is not None:
        fields["idle_hint"] = bool(fields["idle_hint"])
    return SessionRecord(SessionKey(row["host_id"], row["boot_id"], row["session_id"]), **fields)


def _host(row: sqlite3.Row) -> HostRecord:
    return HostRecord(
        row["host_id"], row["derived_machine_id"], row["hostname"], row["fqdn"],
        bool(row["enabled"]), row["current_boot_id"],
    )


class RepositoryTransaction:
    """Internal transaction-scoped adapter; no request/authorization interface."""

    def __init__(self, connection: sqlite3.Connection):
        self._db = connection

    @contextmanager
    def _atomic_operation(self) -> Iterator[None]:
        self._db.execute("SAVEPOINT rollcall_storage_operation")
        try:
            yield
        except BaseException:
            self._db.execute("ROLLBACK TO rollcall_storage_operation")
            self._db.execute("RELEASE rollcall_storage_operation")
            raise
        else:
            self._db.execute("RELEASE rollcall_storage_operation")

    def create_host(self, derived_machine_id: str, *, hostname: Optional[str] = None,
                    fqdn: Optional[str] = None) -> HostRecord:
        """An authorized enrollment decision must precede this insertion."""
        if not isinstance(derived_machine_id, str) or not derived_machine_id:
            raise ValueError("Derived machine identifier is required")
        host = HostRecord(str(uuid.uuid4()), derived_machine_id, hostname, fqdn)
        self._db.execute(
            "INSERT INTO hosts(host_id, derived_machine_id, hostname, fqdn) VALUES (?, ?, ?, ?)",
            (host.host_id, derived_machine_id, hostname, fqdn),
        )
        return host

    def host(self, host_id: str) -> Optional[HostRecord]:
        row = self._db.execute("SELECT * FROM hosts WHERE host_id = ?", (host_id,)).fetchone()
        return _host(row) if row is not None else None

    def hosts(self, *, host_id=None, host_name=None):
        clauses, args = [], []
        if host_id is not None:
            clauses.append("host_id = ?")
            args.append(host_id)
        if host_name is not None:
            clauses.append("(hostname = ? OR fqdn = ?)")
            args.extend((host_name, host_name))
        query = "SELECT * FROM hosts"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        for row in self._db.execute(query + " ORDER BY host_id", args):
            yield _host(row)

    def resolve_host_selector(self, selector: str) -> str:
        """Resolve a repository-local administrative selector in the caller's transaction."""
        identifier(selector, maximum=256)
        try:
            return uuid_id(selector)
        except AuthenticationError:
            pass
        matches = self.hosts(host_name=selector)
        first = next(matches, None)
        if first is None:
            raise HostSelectionError()
        if next(matches, None) is not None:
            raise HostSelectionError(ambiguous=True)
        return first.host_id

    def hosts_for_derived_machine(self, derived_machine_id: str) -> Iterator[HostRecord]:
        rows = self._db.execute(
            "SELECT * FROM hosts WHERE derived_machine_id = ? ORDER BY host_id",
            (derived_machine_id,),
        )
        for row in rows:
            yield _host(row)

    def set_host_enabled(self, host_id: str, enabled: bool) -> None:
        if type(enabled) is not bool:
            raise ValueError("Host enabled status must be boolean")
        cursor = self._db.execute("UPDATE hosts SET enabled = ? WHERE host_id = ?", (enabled, host_id))
        if cursor.rowcount != 1:
            raise StorageError("Unknown host")

    def update_host_attributes(self, host_id: str, *, hostname: Optional[str],
                               fqdn: Optional[str], addresses: Iterable[Tuple[str, str]]) -> None:
        """Replace only corroborating attributes, never the identity or sessions."""
        with self._atomic_operation():
            cursor = self._db.execute(
                "UPDATE hosts SET hostname = ?, fqdn = ? WHERE host_id = ?", (hostname, fqdn, host_id),
            )
            if cursor.rowcount != 1:
                raise StorageError("Unknown host")
            self._db.execute("DELETE FROM host_addresses WHERE host_id = ?", (host_id,))
            self._db.executemany(
                """INSERT INTO host_addresses(host_id, kind, value) VALUES (?, ?, ?)
                   ON CONFLICT(host_id, kind, value) DO NOTHING""",
                ((host_id, kind, value) for kind, value in addresses),
            )

    def host_addresses(self, host_id: str) -> Iterator[Tuple[str, str]]:
        for row in self._db.execute(
            "SELECT kind, value FROM host_addresses WHERE host_id = ? ORDER BY kind, value", (host_id,),
        ):
            yield row["kind"], row["value"]

    def bind_credential(self, host_id: str, credential_ref: str) -> None:
        """Store an approved opaque credential reference; never authenticate with it here."""
        self._db.execute(
            "INSERT INTO credential_bindings(host_id, credential_ref) VALUES (?, ?)",
            (host_id, credential_ref),
        )

    def credential_binding(self, credential_ref: str) -> Optional[Tuple[str, bool]]:
        row = self._db.execute(
            "SELECT host_id, enabled FROM credential_bindings WHERE credential_ref = ?", (credential_ref,),
        ).fetchone()
        return (row["host_id"], bool(row["enabled"])) if row is not None else None

    def disable_credential(self, credential_ref: str) -> None:
        cursor = self._db.execute(
            "UPDATE credential_bindings SET enabled = 0 WHERE credential_ref = ?", (credential_ref,),
        )
        if cursor.rowcount != 1:
            raise StorageError("Unknown credential reference")

    def record_instance(self, host_id: str, boot_id: str, observed_us: int) -> None:
        """An observed boot ID does not verify a reboot or change current boot."""
        self._db.execute(
            """INSERT INTO host_instances(host_id, boot_id, first_observed_us) VALUES (?, ?, ?)
               ON CONFLICT(host_id, boot_id) DO NOTHING""",
            (host_id, boot_id, observed_us),
        )

    def set_current_boot_after_verification(self, host_id: str, boot_id: str) -> None:
        """Persist a verified decision from the reconciler; perform no deletion."""
        cursor = self._db.execute(
            "UPDATE hosts SET current_boot_id = ? WHERE host_id = ?", (boot_id, host_id),
        )
        if cursor.rowcount != 1:
            raise StorageError("Unknown host")

    def register_generation(self, host_id: str, boot_id: str, generation: int) -> None:
        Position(generation, 0)
        self._db.execute(
            """INSERT INTO report_generations(host_id, boot_id, generation) VALUES (?, ?, ?)
               ON CONFLICT(host_id, boot_id, generation) DO NOTHING""",
            (host_id, boot_id, generation),
        )

    def session_order(self, key: SessionKey) -> Optional[SessionOrder]:
        row = self._db.execute(
            "SELECT * FROM session_order WHERE host_id=? AND boot_id=? AND session_id=?", _key(key),
        ).fetchone()
        return SessionOrder(Position(row["generation"], row["sequence"]), row["disposition"]) if row else None

    def _persist_order(self, key: SessionKey, position: Position, disposition: str) -> None:
        existing = self.session_order(key)
        if existing is not None and (
            position < existing.position or
            (position == existing.position and disposition != existing.disposition)
        ):
            raise StorageError("Refusing to regress or contradict a persisted observation")
        self._db.execute(
            """INSERT INTO session_order VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(host_id, boot_id, session_id) DO UPDATE SET
                 generation=excluded.generation, sequence=excluded.sequence, disposition=excluded.disposition""",
            (*_key(key), position.generation, position.sequence, disposition),
        )

    def session(self, key: SessionKey) -> Optional[SessionRecord]:
        row = self._db.execute(
            "SELECT * FROM sessions WHERE host_id=? AND boot_id=? AND session_id=?", _key(key),
        ).fetchone()
        return _session(row) if row else None

    def sessions(
        self, *, host_id: Optional[str] = None, owner: Optional[Tuple[str, int]] = None,
        username: Optional[str] = None, numeric_uid: Optional[int] = None,
        host_name: Optional[str] = None, started_at_or_before_us: Optional[int] = None,
    ) -> Iterator[SessionRecord]:
        """Stream an already-authorized inventory within the transaction."""
        clauses, arguments = [], []
        if host_id is not None:
            clauses.append("host_id = ?")
            arguments.append(host_id)
        if host_name is not None:
            clauses.append("host_id IN (SELECT host_id FROM hosts WHERE hostname = ? OR fqdn = ?)")
            arguments.extend((host_name, host_name))
        if owner is not None:
            clauses.extend(("username = ?", "uid = ?"))
            arguments.extend(owner)
        if username is not None:
            clauses.append("username = ?")
            arguments.append(username)
        if numeric_uid is not None:
            clauses.append("uid = ?")
            arguments.append(numeric_uid)
        if started_at_or_before_us is not None:
            # SQL comparisons exclude NULL; require a meaningful OS start timestamp.
            clauses.append("started_us >= 0 AND started_us <= last_verified_us AND started_us <= ?")
            arguments.append(started_at_or_before_us)
        query = "SELECT * FROM sessions"
        if clauses:
            query += " WHERE " + " AND ".join(clauses)
        query += " ORDER BY host_id, boot_id, session_id"
        for row in self._db.execute(query, arguments):
            yield _session(row)

    def persist_reconciled_session(self, record: SessionRecord, position: Position) -> None:
        """Persist an already-reconciled record; this does not accept raw reports."""
        with self._atomic_operation():
            previous = self.session(record.key)
            if previous is not None and (previous.username, previous.uid) != (record.username, record.uid):
                raise StorageError("Cannot silently reassign a known session owner")
            self._persist_order(record.key, position, "present")
            # Column names come exclusively from the internal constant, not inputs.
            names = ", ".join(("host_id", "boot_id", "session_id", *_SESSION_FIELDS))
            placeholders = ", ".join("?" for _ in range(3 + len(_SESSION_FIELDS)))
            updates = ", ".join(f"{name}=excluded.{name}" for name in _SESSION_FIELDS)
            self._db.execute(
                f"INSERT INTO sessions({names}) VALUES ({placeholders}) "
                f"ON CONFLICT(host_id, boot_id, session_id) DO UPDATE SET {updates}",
                (*_key(record.key), *(getattr(record, name) for name in _SESSION_FIELDS)),
            )

    def persist_authoritative_absence(self, key: SessionKey, position: Position, *, disposition: str) -> None:
        """Persist the reconciler's verified termination or complete-inventory absence."""
        if disposition not in ("terminated", "inventory_absent"):
            raise ValueError("An authoritative report absence disposition is required")
        with self._atomic_operation():
            self._persist_order(key, position, disposition)
            self._db.execute("DELETE FROM sessions WHERE host_id=? AND boot_id=? AND session_id=?", _key(key))

    def inventory_boundary(self, host_id: str, boot_id: str) -> Optional[Position]:
        row = self._db.execute(
            "SELECT generation, sequence FROM inventory_boundaries WHERE host_id=? AND boot_id=?",
            (host_id, boot_id),
        ).fetchone()
        return Position(row["generation"], row["sequence"]) if row else None

    def persist_complete_boundary(self, host_id: str, boot_id: str, position: Position) -> None:
        """Store the selected authoritative complete-inventory boundary; never delete here."""
        previous = self.inventory_boundary(host_id, boot_id)
        if previous is not None and position < previous:
            raise StorageError("Refusing to regress a complete inventory boundary")
        self._db.execute(
            """INSERT INTO inventory_boundaries VALUES (?, ?, ?, ?)
               ON CONFLICT(host_id, boot_id) DO UPDATE SET
                  generation=excluded.generation, sequence=excluded.sequence""",
            (host_id, boot_id, position.generation, position.sequence),
        )

    def record_accepted_report(self, host_id: str, received_us: int, *, complete_inventory: bool = False) -> None:
        if type(received_us) is not int or type(complete_inventory) is not bool:
            raise ValueError("Report receipt must use integer microseconds and boolean completeness")
        self._db.execute(
            """INSERT INTO host_reporting VALUES (?, ?, ?)
               ON CONFLICT(host_id) DO UPDATE SET
                 last_report_us=MAX(last_report_us, excluded.last_report_us),
                 last_complete_inventory_us=CASE
                   WHEN excluded.last_complete_inventory_us IS NULL THEN last_complete_inventory_us
                   WHEN last_complete_inventory_us IS NULL THEN excluded.last_complete_inventory_us
                   ELSE MAX(last_complete_inventory_us, excluded.last_complete_inventory_us) END""",
            (host_id, received_us, received_us if complete_inventory else None),
        )

    def host_reporting(self, host_id: str) -> Optional[HostReporting]:
        row = self._db.execute("SELECT * FROM host_reporting WHERE host_id=?", (host_id,)).fetchone()
        return HostReporting(row["last_report_us"], row["last_complete_inventory_us"]) if row else None

    def instance_exists(self, host_id: str, boot_id: str) -> bool:
        return self._db.execute(
            "SELECT 1 FROM host_instances WHERE host_id=? AND boot_id=?",
            (host_id, boot_id),
        ).fetchone() is not None

    def live_generation(self, host_id: str, boot_id: str) -> Optional[int]:
        row = self._db.execute(
            "SELECT generation FROM live_generations WHERE host_id=? AND boot_id=?",
            (host_id, boot_id),
        ).fetchone()
        return row[0] if row is not None else None

    def fence_generation(self, host_id: str, boot_id: str) -> None:
        """Fence the stream and discard only now-unusable replay receipts."""
        with self._atomic_operation():
            self._db.execute("DELETE FROM live_generations WHERE host_id=? AND boot_id=?",
                             (host_id, boot_id))
            self._db.execute("DELETE FROM report_receipts WHERE host_id=? AND boot_id=?",
                             (host_id, boot_id))

    def open_generation(self, host_id: str, boot_id: str) -> int:
        """Allocate a fresh generation after the caller verifies its authority."""
        host = self.host(host_id)
        if host is None or not host.enabled or host.current_boot_id != boot_id:
            raise StorageError("Cannot open a generation for an inactive operating instance")
        with self._atomic_operation():
            last = self._db.execute(
                "SELECT MAX(generation) FROM report_generations WHERE host_id=? AND boot_id=?",
                (host_id, boot_id),
            ).fetchone()[0]
            generation = 1 if last is None else last + 1
            Position(generation, 0)
            self.fence_generation(host_id, boot_id)
            self.register_generation(host_id, boot_id, generation)
            self._db.execute("INSERT INTO live_generations VALUES (?, ?, ?)",
                             (host_id, boot_id, generation))
        return generation

    def report_digest(self, host_id: str, boot_id: str, position: Position) -> Optional[str]:
        row = self._db.execute(
            "SELECT digest FROM report_receipts WHERE host_id=? AND boot_id=? AND generation=? AND sequence=?",
            (host_id, boot_id, position.generation, position.sequence),
        ).fetchone()
        return row[0] if row is not None else None

    def report_receipt_count(self, host_id: str, boot_id: str, generation: int) -> int:
        return self._db.execute(
            "SELECT COUNT(*) FROM report_receipts WHERE host_id=? AND boot_id=? AND generation=?",
            (host_id, boot_id, generation),
        ).fetchone()[0]

    def persist_report_digest(self, host_id: str, boot_id: str, position: Position, digest: str) -> None:
        if self.live_generation(host_id, boot_id) != position.generation:
            raise StorageError("Cannot persist a receipt for a fenced generation")
        self._db.execute("INSERT INTO report_receipts VALUES (?, ?, ?, ?, ?)",
                         (host_id, boot_id, position.generation, position.sequence, digest))

    def discard_after_fence(self, key: SessionKey) -> None:
        """Inventory override/verified reboot, distinct from an OS termination marker."""
        if self.live_generation(key.host_id, key.boot_id) is not None:
            raise StorageError("Fence the affected generation before discarding a record")
        self._db.execute("DELETE FROM sessions WHERE host_id=? AND boot_id=? AND session_id=?", _key(key))

    def record_instance_report(self, host_id: str, boot_id: str, received_us: int,
                               *, complete_inventory: bool = False) -> None:
        """Keep current-boot reporting status distinct from host-wide historical receipt."""
        self._db.execute(
            """INSERT INTO instance_reporting VALUES (?, ?, ?, ?)
               ON CONFLICT(host_id, boot_id) DO UPDATE SET
                 last_report_us=MAX(last_report_us, excluded.last_report_us),
                 last_complete_inventory_us=CASE
                   WHEN excluded.last_complete_inventory_us IS NULL THEN last_complete_inventory_us
                   WHEN last_complete_inventory_us IS NULL THEN excluded.last_complete_inventory_us
                   ELSE MAX(last_complete_inventory_us, excluded.last_complete_inventory_us) END""",
            (host_id, boot_id, received_us, received_us if complete_inventory else None),
        )

    def instance_reporting(self, host_id: str, boot_id: str) -> Optional[HostReporting]:
        row = self._db.execute(
            "SELECT * FROM instance_reporting WHERE host_id=? AND boot_id=?", (host_id, boot_id),
        ).fetchone()
        return HostReporting(row["last_report_us"], row["last_complete_inventory_us"]) if row else None

    def audit_operation(self, host_id: str, action: str, at_us: int, keys: Iterable[SessionKey],
                        *, actor: Optional[Tuple[str, int]] = None, reason: Optional[str] = None,
                        boot_id: Optional[str] = None, prior_boot_id: Optional[str] = None) -> None:
        with self._atomic_operation():
            username, uid = actor if actor is not None else (None, None)
            cursor = self._db.execute(
                """INSERT INTO audit_operations(host_id, action, at_us, actor_username, actor_uid, reason,
                                                  boot_id, prior_boot_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (host_id, action, at_us, username, uid, reason, boot_id, prior_boot_id),
            )
            for key in keys:
                if key.host_id != host_id:
                    raise StorageError("Audit scope does not match affected key")
                self._db.execute("INSERT INTO audit_sessions VALUES (?, ?, ?)",
                                 (cursor.lastrowid, key.boot_id, key.session_id))

    def audit_entries(self, host_id: str) -> Iterator[AuditEntry]:
        """Internal maintenance/test access; no user-facing audit query."""
        for row in self._db.execute(
            "SELECT * FROM audit_operations WHERE host_id=? ORDER BY operation_id", (host_id,),
        ):
            keys = tuple(SessionKey(host_id, item["boot_id"], item["session_id"])
                         for item in self._db.execute(
                             "SELECT boot_id, session_id FROM audit_sessions WHERE operation_id=? "
                             "ORDER BY boot_id, session_id", (row["operation_id"],)))
            yield AuditEntry(row["action"], row["at_us"], row["actor_username"],
                             row["actor_uid"], row["reason"], keys, row["boot_id"], row["prior_boot_id"])

    def trusted_key(self, credential_ref: str) -> Optional[TrustedKey]:
        row = self._db.execute(
            "SELECT * FROM trusted_public_keys WHERE credential_ref=?", (credential_ref,),
        ).fetchone()
        return TrustedKey(row["credential_ref"], row["public_key"], row["algorithm"], row["kind"]) if row else None

    def register_trusted_key(self, host_id: str, key: TrustedKey) -> None:
        with self._atomic_operation():
            self.bind_credential(host_id, key.credential_ref)
            self._db.execute("INSERT INTO trusted_public_keys VALUES (?, ?, ?, ?)",
                             (key.credential_ref, key.public_key, key.algorithm, key.kind))

    def credential_refs(self, host_id: str) -> Iterator[Tuple[str, bool]]:
        for row in self._db.execute("SELECT credential_ref, enabled FROM credential_bindings WHERE host_id=?",
                                    (host_id,)):
            yield row["credential_ref"], bool(row["enabled"])

    def boot_known_elsewhere(self, host_id: str, boot_id: str) -> bool:
        return self._db.execute(
            "SELECT 1 FROM host_instances WHERE boot_id=? AND host_id!=? LIMIT 1",
            (boot_id, host_id),
        ).fetchone() is not None

    def identity_hold(self, host_id: str) -> Optional[IdentityHold]:
        row = self._db.execute("SELECT * FROM identity_holds WHERE host_id=?", (host_id,)).fetchone()
        if row is None:
            return None
        return IdentityHold(row["credential_ref"], row["candidate_boot_id"], row["candidate_machine_id"],
                            row["observed_us"], row["reason"])

    def persist_identity_hold(self, host_id: str, hold: IdentityHold) -> None:
        self._db.execute(
            """INSERT INTO identity_holds VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(host_id) DO UPDATE SET credential_ref=excluded.credential_ref,
                   candidate_boot_id=excluded.candidate_boot_id,
                   candidate_machine_id=excluded.candidate_machine_id,
                   observed_us=excluded.observed_us, reason=excluded.reason""",
            (host_id, hold.credential_ref, hold.candidate_boot_id, hold.candidate_machine_id,
             hold.observed_us, hold.reason),
        )

    def clear_identity_hold(self, host_id: str) -> None:
        self._db.execute("DELETE FROM identity_holds WHERE host_id=?", (host_id,))

    def boot_approval(self, host_id: str) -> Optional[BootApproval]:
        row = self._db.execute("SELECT * FROM boot_approvals WHERE host_id=?", (host_id,)).fetchone()
        if row is None:
            return None
        return BootApproval(row["credential_ref"], row["boot_id"], row["prior_boot_id"],
                            row["approved_us"], row["expires_us"])

    def persist_boot_approval(self, host_id: str, approval: BootApproval) -> None:
        self._db.execute(
            """INSERT INTO boot_approvals VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT(host_id) DO UPDATE SET credential_ref=excluded.credential_ref,
                boot_id=excluded.boot_id, prior_boot_id=excluded.prior_boot_id,
                approved_us=excluded.approved_us, expires_us=excluded.expires_us""",
            (host_id, approval.credential_ref, approval.boot_id, approval.prior_boot_id,
             approval.approved_us, approval.expires_us),
        )

    def clear_boot_approval(self, host_id: str) -> None:
        self._db.execute("DELETE FROM boot_approvals WHERE host_id=?", (host_id,))

    def enrollment_audit(self, host_id: str, action: str, at_us: int, reason: str,
                         *, actor: Optional[Tuple[str, int]] = None,
                         credential_ref: Optional[str] = None, boot_id: Optional[str] = None) -> None:
        username, uid = actor if actor is not None else (None, None)
        self._db.execute(
            """INSERT INTO enrollment_audit(host_id, action, at_us, actor_username, actor_uid,
                                            credential_ref, boot_id, reason)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (host_id, action, at_us, username, uid, credential_ref, boot_id, reason),
        )

    def enrollment_audit_entries(self, host_id: str) -> Iterator[EnrollmentAuditEntry]:
        for row in self._db.execute("SELECT * FROM enrollment_audit WHERE host_id=? ORDER BY operation_id",
                                    (host_id,)):
            yield EnrollmentAuditEntry(row["action"], row["at_us"], row["actor_username"],
                                       row["actor_uid"], row["credential_ref"], row["boot_id"], row["reason"])


    def authority_revision(self, host_id: str) -> int:
        row = self._db.execute("SELECT revision FROM host_authority_versions WHERE host_id=?",
                               (host_id,)).fetchone()
        return row[0] if row else 0

    def bump_authority_revision(self, host_id: str) -> None:
        self._db.execute(
            """INSERT INTO host_authority_versions VALUES (?, 1)
               ON CONFLICT(host_id) DO UPDATE SET revision=revision+1""", (host_id,),
        )
