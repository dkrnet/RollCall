# SPDX-License-Identifier: AGPL-3.0-only
"""Internal reconciliation engine; identity/OS proof must be established by trusted callers.

No JSON, network, PAM, NSS, credential verification, or repository-local IPC is exposed here.
"""

import hashlib
import json
from dataclasses import asdict, dataclass
from typing import Optional, Tuple

from rollcall.server.storage import Repository, RepositoryTransaction
from rollcall.server.storage_models import Position, SessionKey, SessionRecord


class ReportError(ValueError):
    """Malformed, contradictory or fenced report; no changes committed."""


class AuthorityError(PermissionError):
    """The supplied trusted context is absent, inactive or out of scope."""


def _text(value, *, limit=1024, optional=False, nonempty=True):
    if value is None and optional:
        return
    if not isinstance(value, str) or (nonempty and not value.strip()):
        raise ReportError("Invalid text field")
    try:
        valid = len(value.encode("utf-8")) <= limit
    except UnicodeError:
        valid = False
    if not valid or any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ReportError("Invalid text field")


def _timestamp(value, *, optional=False):
    if value is None and optional:
        return
    if type(value) is not int or not -(2**63) <= value <= 2**63 - 1:
        raise ReportError("Invalid timestamp")


def _uid(value):
    if type(value) is not int or not 0 <= value <= 4294967294:
        raise ReportError("Invalid UID")


@dataclass(frozen=True)
class ReporterScope:
    """INTERNAL: construct only from a centrally authenticated reporter identity."""

    host_id: str
    boot_id: str
    credential_ref: str

    def __post_init__(self):
        _text(self.host_id)
        _text(self.boot_id)
        _text(self.credential_ref)


@dataclass(frozen=True)
class VerifiedInstance:
    """INTERNAL: freshly verified instance/grant, not a wire-format assertion.

    Phase 4/5 must establish instance continuity/conflict resolution and prevent
    grant replay before constructing this value. A report cannot construct it.
    """

    reporter: ReporterScope


@dataclass(frozen=True)
class AuthorizedLocalAdministrator:
    """INTERNAL: kernel-verified repository-local session-administration authority."""

    username: str
    uid: int

    def __post_init__(self):
        _text(self.username, limit=256)
        _uid(self.uid)


@dataclass(frozen=True)
class SessionObservation:
    session_id: str
    username: str
    uid: int
    last_verified_us: int
    state_observed_us: int
    transition_us: Optional[int] = None
    started_us: Optional[int] = None
    session_type: Optional[str] = None
    login_service: Optional[str] = None
    remote_host: Optional[str] = None
    remote_address: Optional[str] = None
    terminal: Optional[str] = None
    display: Optional[str] = None
    os_state: Optional[str] = None
    idle_hint: Optional[bool] = None
    idle_since_us: Optional[int] = None

    def __post_init__(self):
        _text(self.session_id, limit=256)
        _text(self.username, limit=256)
        _uid(self.uid)
        _timestamp(self.last_verified_us)
        _timestamp(self.state_observed_us)
        for value in (self.transition_us, self.started_us, self.idle_since_us):
            _timestamp(value, optional=True)
        for value in (self.session_type, self.login_service, self.remote_host,
                      self.remote_address, self.terminal, self.display, self.os_state):
            _text(value, optional=True, nonempty=False)
        if self.idle_hint is not None and type(self.idle_hint) is not bool:
            raise ReportError("Invalid idle hint")

    def to_record(self, host_id: str, boot_id: str, received_us: int) -> SessionRecord:
        fields = asdict(self)
        fields.pop("session_id")
        return SessionRecord(SessionKey(host_id, boot_id, self.session_id),
                             received_us=received_us, **fields)


@dataclass(frozen=True)
class Report:
    """Normalized internal full observations, following the Phase 3 report contract."""

    host_id: str
    boot_id: str
    position: Position
    kind: str
    sessions: Tuple[SessionObservation, ...] = ()
    complete: Optional[bool] = None
    termination_id: Optional[str] = None
    verified_absence: bool = False

    def validate(self, max_sessions: int) -> None:
        _text(self.host_id)
        _text(self.boot_id)
        if type(self.position) is not Position or self.position.sequence < 1 or self.position.generation < 1:
            raise ReportError("Invalid reporting position")
        if (type(self.sessions) is not tuple or len(self.sessions) > max_sessions
                or any(type(item) is not SessionObservation for item in self.sessions)):
            raise ReportError("Invalid or oversized session collection")
        if len({item.session_id for item in self.sessions}) != len(self.sessions):
            raise ReportError("Duplicate session IDs in one report")
        if type(self.verified_absence) is not bool:
            raise ReportError("Invalid absence flag")
        if self.kind in ("established", "changed"):
            if (len(self.sessions) != 1 or self.complete is not None
                    or self.termination_id is not None or self.verified_absence):
                raise ReportError("Invalid positive event")
        elif self.kind == "terminated":
            _text(self.termination_id, limit=256)
            if self.sessions or self.complete is not None or not self.verified_absence:
                raise ReportError("Termination requires verified OS absence")
        elif self.kind == "inventory":
            if (type(self.complete) is not bool or self.termination_id is not None
                    or self.verified_absence):
                raise ReportError("Inventory must explicitly indicate completeness")
        else:
            raise ReportError("Unknown report kind")

    def digest(self) -> str:
        content = asdict(self)
        # Inventory order is not meaningful; retries may serialize the same set differently.
        content["sessions"] = sorted(content["sessions"], key=lambda row: row["session_id"])
        return hashlib.sha256(json.dumps(content, sort_keys=True, separators=(",", ":"),
                                         ensure_ascii=True).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class ReportResult:
    updated: int = 0
    removed: int = 0
    ignored: int = 0
    duplicate: bool = False
    complete_boundary_advanced: bool = False


@dataclass(frozen=True)
class RemovalScope:
    host_id: str
    key: Optional[SessionKey] = None
    owner: Optional[Tuple[str, int]] = None

    def __post_init__(self):
        _text(self.host_id)
        if self.key is not None:
            if type(self.key) is not SessionKey or self.key.host_id != self.host_id or self.owner is not None:
                raise ReportError("Invalid individual removal scope")
            _text(self.key.boot_id)
            _text(self.key.session_id, limit=256)
        if self.owner is not None:
            if type(self.owner) is not tuple or len(self.owner) != 2:
                raise ReportError("Invalid owner removal scope")
            _text(self.owner[0], limit=256)
            _uid(self.owner[1])


def superseded(position: Position, session_position: Optional[Position],
               boundary: Optional[Position]) -> bool:
    """Pure precedence rule for an incoming observation within an authorized stream."""
    return ((session_position is not None and position <= session_position)
            or (boundary is not None and position <= boundary))


class Reconciler:
    """One SQLite write transaction per accepted report, generation grant or admin operation."""

    def __init__(self, repository: Repository, *, receipt_limit: int = 10000,
                 max_sessions_per_report: int = 10000):
        for bound in (receipt_limit, max_sessions_per_report):
            if type(bound) is not int or bound <= 0:
                raise ValueError("Reconciliation limits must be positive integers")
        self.repository = repository
        self.receipt_limit = receipt_limit
        self.max_sessions_per_report = max_sessions_per_report

    @staticmethod
    def _authorized_host(tx: RepositoryTransaction, scope: ReporterScope):
        if type(scope) is not ReporterScope:
            raise AuthorityError("Authenticated reporter context required")
        host = tx.host(scope.host_id)
        if (host is None or not host.enabled
                or tx.credential_binding(scope.credential_ref) != (scope.host_id, True)):
            raise AuthorityError("Reporter identity is not active")
        return host

    def open_generation(self, verified: VerifiedInstance, *, at_us: int) -> int:
        """Issue a fresh generation only after independent verified-instance/grant decision."""
        with self.repository.transaction(write=True) as tx:
            return self.open_generation_in_transaction(tx, verified, at_us=at_us)

    def open_generation_in_transaction(self, tx: RepositoryTransaction, verified: VerifiedInstance,
                                       *, at_us: int) -> int:
        """Internal transaction composition with verified central authorization."""
        _timestamp(at_us)
        if type(verified) is not VerifiedInstance:
            raise AuthorityError("Fresh verified operating-instance decision required")
        scope = verified.reporter
        host = self._authorized_host(tx, scope)
        if host.current_boot_id != scope.boot_id:
            if host.current_boot_id is not None:
                # REGRESSION GUARD: a delayed or reused prior boot cannot become current again.
                if tx.instance_exists(host.host_id, scope.boot_id):
                    raise AuthorityError("Previously observed boot requires identity conflict resolution")
                old_boot = host.current_boot_id
                tx.fence_generation(host.host_id, old_boot)
                affected = tuple(record.key for record in tx.sessions(host_id=host.host_id)
                                 if record.key.boot_id == old_boot)
                for key in affected:
                    tx.discard_after_fence(key)
                tx.record_instance(host.host_id, scope.boot_id, at_us)
                tx.audit_operation(host.host_id, "verified_boot", at_us, affected,
                                   boot_id=scope.boot_id, prior_boot_id=old_boot)
            else:
                tx.record_instance(host.host_id, scope.boot_id, at_us)
            tx.set_current_boot_after_verification(host.host_id, scope.boot_id)
        return tx.open_generation(host.host_id, scope.boot_id)

    @staticmethod
    def _superseded(tx: RepositoryTransaction, key: SessionKey, position: Position,
                    boundary: Optional[Position]) -> bool:
        previous = tx.session_order(key)
        return superseded(position, previous.position if previous is not None else None, boundary)

    def apply(self, scope: ReporterScope, report: Report, *, received_us: int) -> ReportResult:
        with self.repository.transaction(write=True) as tx:
            return self.apply_in_transaction(tx, scope, report, received_us=received_us)

    def apply_in_transaction(self, tx: RepositoryTransaction, scope: ReporterScope,
                             report: Report, *, received_us: int) -> ReportResult:
        """Internal transaction composition with verified central authorization."""
        _timestamp(received_us)
        if type(report) is not Report:
            raise ReportError("Normalized report required")
        report.validate(self.max_sessions_per_report)
        digest = report.digest()
        host = self._authorized_host(tx, scope)
        if (report.host_id != scope.host_id or report.boot_id != scope.boot_id
                or host.current_boot_id != scope.boot_id):
            raise AuthorityError("Report is outside the verified current instance")
        position = report.position
        host_id, boot_id = scope.host_id, scope.boot_id
        if tx.live_generation(host_id, boot_id) != position.generation:
            raise ReportError("Reporting generation is fenced or unknown")
        receipt = tx.report_digest(host_id, boot_id, position)
        if receipt is not None:
            if receipt != digest:
                raise ReportError("Contradictory content at an existing report position")
            # REGRESSION GUARD: retransmission cannot refresh verification or reporting time.
            return ReportResult(duplicate=True)
        if tx.report_receipt_count(host_id, boot_id, position.generation) >= self.receipt_limit:
            raise ReportError("Reporting generation receipt limit reached; fresh generation required")

        boundary = tx.inventory_boundary(host_id, boot_id)
        updated = ignored = 0
        removed = []
        for item in report.sessions:
            key = SessionKey(host_id, boot_id, item.session_id)
            if self._superseded(tx, key, position, boundary):
                ignored += 1
                continue
            previous = tx.session(key)
            if previous is not None and (previous.username, previous.uid) != (item.username, item.uid):
                raise ReportError("Conflicting owner for an existing session")
            tx.persist_reconciled_session(item.to_record(host_id, boot_id, received_us), position)
            updated += 1

        if report.kind == "terminated":
            key = SessionKey(host_id, boot_id, report.termination_id)
            if self._superseded(tx, key, position, boundary):
                ignored += 1
            else:
                if tx.session(key) is not None:
                    removed.append(key)
                tx.persist_authoritative_absence(key, position, disposition="terminated")
                if removed:
                    tx.audit_operation(host_id, "termination", received_us, removed, boot_id=boot_id)

        advanced = (report.kind == "inventory" and report.complete
                    and (boundary is None or position > boundary))
        if advanced:
            # Only a newer complete inventory is evidence of absence. Never delete
            # another boot or a session whose existence was observed later.
            included = {item.session_id for item in report.sessions}
            for record in list(tx.sessions(host_id=host_id)):
                if (record.key.boot_id != boot_id or record.key.session_id in included
                        or self._superseded(tx, record.key, position, boundary)):
                    continue
                tx.persist_authoritative_absence(record.key, position, disposition="inventory_absent")
                removed.append(record.key)
            tx.persist_complete_boundary(host_id, boot_id, position)
            if removed:
                tx.audit_operation(host_id, "inventory_absence", received_us, removed, boot_id=boot_id)

        tx.persist_report_digest(host_id, boot_id, position, digest)
        tx.record_accepted_report(host_id, received_us, complete_inventory=advanced)
        tx.record_instance_report(host_id, boot_id, received_us, complete_inventory=advanced)
        return ReportResult(updated, len(removed), ignored, complete_boundary_advanced=advanced)

    def administrative_remove(self, actor: AuthorizedLocalAdministrator, scope: RemovalScope,
                              *, reason: str, at_us: int, confirm_bulk: bool = False) -> Tuple[SessionKey, ...]:
        """Apply a previously authorized repository-local inventory-only override."""
        if type(actor) is not AuthorizedLocalAdministrator:
            raise AuthorityError("Authorized repository-local administrator required")
        if type(scope) is not RemovalScope:
            raise ReportError("Invalid removal scope")
        _text(reason)
        _timestamp(at_us)
        if type(confirm_bulk) is not bool or (scope.key is None and not confirm_bulk):
            raise ReportError("Bulk removal requires explicit confirmation")
        with self.repository.transaction(write=True) as tx:
            host = tx.host(scope.host_id)
            if host is None:
                raise ReportError("Unknown host")
            affected = tuple(record.key for record in tx.sessions(host_id=scope.host_id, owner=scope.owner)
                             if scope.key is None or record.key == scope.key)
            if affected:
                boots = {key.boot_id for key in affected}
                if host.current_boot_id is not None:
                    boots.add(host.current_boot_id)
                for boot_id in boots:
                    tx.fence_generation(scope.host_id, boot_id)
                tx.bump_authority_revision(scope.host_id)
                for key in affected:
                    tx.discard_after_fence(key)
            tx.audit_operation(scope.host_id, "admin_override", at_us, affected,
                               actor=(actor.username, actor.uid), reason=reason)
            return affected
