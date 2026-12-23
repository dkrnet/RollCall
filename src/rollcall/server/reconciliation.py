# SPDX-License-Identifier: AGPL-3.0-only
"""Internal reconciliation engine; identity/OS proof must be established by trusted callers.

No JSON, network, PAM, NSS, credential verification, or repository-local IPC is exposed here.
"""

from dataclasses import asdict, dataclass, replace
from typing import Optional, Tuple

from rollcall.common.models import Report, ReportError, SessionObservation, _text, _timestamp, _uid
from rollcall.server.storage import Repository, RepositoryTransaction
from rollcall.server.storage_models import Position, SessionKey, SessionRecord


class AuthorityError(PermissionError):
    """The supplied trusted context is absent, inactive or out of scope."""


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
            # REGRESSION GUARD: resolve a name and apply the override under
            # the same write transaction; all persisted/audited keys use UUIDs.
            host_id = tx.resolve_host_selector(scope.host_id)
            if scope.key is not None:
                scope = replace(scope, host_id=host_id, key=replace(scope.key, host_id=host_id))
            else:
                scope = replace(scope, host_id=host_id)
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
