# SPDX-License-Identifier: AGPL-3.0-only
"""Central authenticated-operation facade (transport and protected IPC are Phase 5).

Only this facade should be called by future request handlers; no handler should construct
reconciler authority contexts from untrusted fields or operate the storage adapter directly.
"""

import logging
import math
import secrets
import threading
import time
from typing import Callable, Optional

from rollcall.common import wire
from rollcall.common.auth_protocol import (
    AuthenticationError, Challenge, GENERATION_DIGEST, RequestClaim,
    fingerprint, hex_digest, identifier, payload_digest, uuid_id,
)
from rollcall.common.host_keys import CryptoPolicy, parse_public_key, verify_signature
from rollcall.common.models import HostAttributes
from rollcall.server.authorization import AttestedQuery, Authorizer, EnrollmentGroupRequired, QuerySpec
from rollcall.server.query_view import authorized_view
from rollcall.server.config import ServerConfig
from rollcall.server.reconciliation import (
    Reconciler, RemovalScope, Report, ReporterScope, VerifiedInstance,
)
from rollcall.server.storage import Repository, RepositoryTransaction
from rollcall.server.storage_models import BootApproval, IdentityHold, TrustedKey


LOG = logging.getLogger(__name__)


class EnrollmentConflict(AuthenticationError):
    """A fixed-category conflict with an existing repository binding."""

    CATEGORIES = ("credential revoked or inactive", "host disabled",
                  "credential binding conflict; resolve locally",
                  "duplicate machine identity requires explicit local resolution")

    def __init__(self, category):
        self.category = category if category in self.CATEGORIES else "credential binding conflict; resolve locally"
        super().__init__(self.category)


def _time_us(value):
    if type(value) is not int or not 0 <= value <= 2**63 - 1:
        raise AuthenticationError("Invalid central decision time")


class ChallengeLedger:
    """Bounded single-use challenges with monotonic expiration and a process epoch."""

    def __init__(self, audience: str, *, ttl: float = 30.0, limit: int = 4096,
                 per_host_limit: int = 16, clock: Callable[[], float] = time.monotonic):
        identifier(audience, maximum=512)
        if (isinstance(ttl, bool) or not isinstance(ttl, (int, float))
                or not math.isfinite(ttl) or ttl <= 0
                or type(limit) is not int or limit <= 0
                or type(per_host_limit) is not int or not 0 < per_host_limit <= limit):
            raise ValueError("Invalid challenge bounds")
        self.audience = audience
        self.epoch = secrets.token_hex(32)
        self.ttl = ttl
        self.limit = limit
        self.per_host_limit = per_host_limit
        self._clock = clock
        self._lock = threading.Lock()
        self._pending = {}

    def issue(self, claim: RequestClaim, context=()) -> Challenge:
        if type(claim) is not RequestClaim:
            raise AuthenticationError("Invalid host request")
        with self._lock:
            now = self._clock()
            self._pending = {nonce: entry for nonce, entry in self._pending.items() if entry[1] > now}
            if (len(self._pending) >= self.limit
                    or sum(entry[0].claim.host_id == claim.host_id for entry in self._pending.values())
                    >= self.per_host_limit):
                raise AuthenticationError("Host authentication unavailable")
            nonce = secrets.token_hex(32)
            while nonce in self._pending:
                nonce = secrets.token_hex(32)
            challenge = Challenge(self.audience, self.epoch, nonce, claim)
            self._pending[nonce] = (challenge, now + self.ttl, context)
            return challenge

    def consume(self, nonce: str):
        hex_digest(nonce)
        with self._lock:
            entry = self._pending.pop(nonce, None)
            if entry is None or entry[1] <= self._clock():
                raise AuthenticationError("Invalid or expired host proof")
            return entry[0], entry[2]


class CentralAuthority:
    """One authenticated proof per request; live binding, scope and mutation share a transaction."""

    BOOT_APPROVAL_US = 600_000_000

    def __init__(self, repository: Repository, audience: str, *, authorizer=None, crypto_policy=None,
                 challenges=None, reconciler=None, enrollment_authenticator=None):
        self.repository = repository
        self.authorizer = authorizer if authorizer is not None else Authorizer()
        self.enrollment_authenticator = enrollment_authenticator
        self._enrollment_log_lock = threading.Lock()
        self._enrollment_log_times = {}
        self.crypto_policy = crypto_policy if crypto_policy is not None else CryptoPolicy.system()
        self.challenges = challenges if challenges is not None else ChallengeLedger(audience)
        if self.challenges.audience != audience:
            raise ValueError("Challenge audience does not match repository")
        self.reconciler = reconciler if reconciler is not None else Reconciler(repository)
        if self.reconciler.repository.path != repository.path:
            raise ValueError("Reconciler repository does not match the central authority")

    @staticmethod
    def _active(tx: RepositoryTransaction, claim: RequestClaim):
        host = tx.host(claim.host_id)
        key = tx.trusted_key(claim.credential_ref)
        if (host is None or not host.enabled or key is None
                or tx.credential_binding(claim.credential_ref) != (claim.host_id, True)):
            raise AuthenticationError("Invalid or inactive host proof")
        return host, key

    @staticmethod
    def _context(tx, host):
        live = (tx.live_generation(host.host_id, host.current_boot_id)
                if host.current_boot_id is not None else None)
        return host.current_boot_id, live, tx.authority_revision(host.host_id)

    def issue_challenge(self, claim: RequestClaim) -> Challenge:
        if type(claim) is not RequestClaim:
            raise AuthenticationError("Invalid host request")
        with self.repository.transaction() as tx:
            host, _ = self._active(tx, claim)
            context = self._context(tx, host)
        return self.challenges.issue(claim, context)

    def _proof(self, tx, proof, signature, purpose, digest):
        challenge, issued_context = proof
        claim = challenge.claim
        if claim.purpose != purpose or claim.body_digest != digest:
            raise AuthenticationError("Host proof does not match request")
        host, key = self._active(tx, claim)
        verify_signature(key.public_key, challenge, signature, self.crypto_policy)
        # REGRESSION GUARD: never let a previously issued grant cross a generation,
        # local approval, credential/host state or boot transition. Rechallenge.
        if self._context(tx, host) != issued_context:
            raise AuthenticationError("Host authority changed; obtain a fresh challenge")
        return host, claim

    @staticmethod
    def _scope(claim):
        return ReporterScope(claim.host_id, claim.boot_id, claim.credential_ref)

    @staticmethod
    def _fence_host(tx, host):
        if host.current_boot_id is not None:
            tx.fence_generation(host.host_id, host.current_boot_id)

    def _hold(self, tx, host, claim, at_us, reason):
        """Authenticated conflict: persist hold/fence, not a session removal."""
        previous = tx.identity_hold(host.host_id)
        if previous is None:
            tx.enrollment_audit(host.host_id, "identity_hold", at_us, reason,
                                credential_ref=claim.credential_ref, boot_id=claim.boot_id)
        if (previous is None or previous.credential_ref != claim.credential_ref
                or previous.candidate_boot_id != claim.boot_id
                or previous.candidate_machine_id != claim.derived_machine_id
                or previous.reason != reason):
            tx.persist_identity_hold(host.host_id,
                IdentityHold(claim.credential_ref, claim.boot_id, claim.derived_machine_id, at_us, reason))
        self._fence_host(tx, host)
        tx.clear_boot_approval(host.host_id)
        tx.bump_authority_revision(host.host_id)

    def _approved(self, tx, host, claim, at_us):
        approval = tx.boot_approval(host.host_id)
        return (approval is not None and approval.credential_ref == claim.credential_ref
                and approval.boot_id == claim.boot_id and approval.prior_boot_id == host.current_boot_id
                and approval.approved_us <= at_us < approval.expires_us)

    def _instance(self, tx, host, claim, at_us, *, generation=False):
        """Return (allowed, approval_used). A denied authenticated conflict may commit a hold."""
        if host.derived_machine_id != claim.derived_machine_id:
            self._hold(tx, host, claim, at_us, "signed machine identity mismatch")
            return False, False
        held = tx.identity_hold(host.host_id)
        approval = tx.boot_approval(host.host_id)
        approved = self._approved(tx, host, claim, at_us)
        if generation and approved:
            if host.current_boot_id != claim.boot_id and tx.instance_exists(host.host_id, claim.boot_id):
                self._hold(tx, host, claim, at_us, "previously observed noncurrent boot")
                return False, False
            return True, True
        if held is not None:
            # A contradictory fresh signed claim during pending approval is new conflict
            # evidence; cancel approval rather than risk deleting an ambiguous instance.
            if approval is not None and not approved:
                self._hold(tx, host, claim, at_us, "conflict with pending instance approval")
            return False, False
        if host.current_boot_id == claim.boot_id:
            return True, False
        if generation and host.current_boot_id is None:
            duplicate_machine = any(candidate.host_id != host.host_id for candidate in
                                    tx.hosts_for_derived_machine(host.derived_machine_id))
            if not duplicate_machine and not tx.boot_known_elsewhere(host.host_id, claim.boot_id):
                return True, False
            self._hold(tx, host, claim, at_us, "duplicate registered machine or operating instance")
        elif host.current_boot_id is not None:
            self._hold(tx, host, claim, at_us, "unverified changed operating instance")
        return False, False

    def open_generation(self, nonce: str, signature: bytes, *, at_us: int) -> int:
        challenge = self.challenges.consume(nonce)
        _time_us(at_us)
        generation = None
        with self.repository.transaction(write=True) as tx:
            host, claim = self._proof(tx, challenge, signature, "generation", GENERATION_DIGEST)
            allowed, approved = self._instance(tx, host, claim, at_us, generation=True)
            if allowed:
                generation = self.reconciler.open_generation_in_transaction(
                    tx, VerifiedInstance(self._scope(claim)), at_us=at_us)
                if approved:
                    tx.clear_boot_approval(host.host_id)
                    tx.clear_identity_hold(host.host_id)
                    tx.bump_authority_revision(host.host_id)
                    tx.enrollment_audit(host.host_id, "consume_approval", at_us, "verified signed generation",
                                        credential_ref=claim.credential_ref, boot_id=claim.boot_id)
        if generation is None:
            raise AuthenticationError("Operating instance requires independent verification")
        return generation

    def apply_report(self, nonce: str, signature: bytes, report: Report, *, received_us: int):
        challenge = self.challenges.consume(nonce)
        _time_us(received_us)
        if type(report) is not Report:
            raise AuthenticationError("Invalid normalized report")
        report.validate(self.reconciler.max_sessions_per_report)
        result = None
        with self.repository.transaction(write=True) as tx:
            host, claim = self._proof(tx, challenge, signature, "report", report.digest())
            if (report.host_id, report.boot_id) != (claim.host_id, claim.boot_id):
                raise AuthenticationError("Report outside authenticated scope")
            allowed, _ = self._instance(tx, host, claim, received_us)
            if allowed:
                result = self.reconciler.apply_in_transaction(tx, self._scope(claim), report,
                                                               received_us=received_us)
        if result is None:
            raise AuthenticationError("Operating instance requires independent verification")
        return result

    def remote_query(self, nonce: str, signature: bytes, query: AttestedQuery, *, at_us: int):
        challenge = self.challenges.consume(nonce)
        _time_us(at_us)
        if type(query) is not AttestedQuery:
            raise AuthenticationError("Invalid attested user query")
        result = None
        with self.repository.transaction(write=True) as tx:
            host, claim = self._proof(tx, challenge, signature, "read", query.digest())
            allowed, _ = self._instance(tx, host, claim, at_us)
            if allowed:
                permissions = self.authorizer.attested_read(query.identity)
                result = authorized_view(tx, permissions, query.query, now=at_us,
                                         stale_seconds=getattr(self.authorizer, "config", ServerConfig()).stale_host_seconds)
        if result is None:
            raise AuthenticationError("Operating instance requires independent verification")
        return result

    def update_attributes(self, nonce: str, signature: bytes, attributes: HostAttributes, *, at_us: int):
        challenge = self.challenges.consume(nonce)
        _time_us(at_us)
        if type(attributes) is not HostAttributes:
            raise AuthenticationError("Invalid observed host attributes")
        accepted = False
        with self.repository.transaction(write=True) as tx:
            host, claim = self._proof(tx, challenge, signature, "attributes", attributes.digest())
            allowed, _ = self._instance(tx, host, claim, at_us)
            if allowed:
                tx.update_host_attributes(host.host_id, hostname=attributes.hostname, fqdn=attributes.fqdn,
                                          addresses=attributes.addresses)
                accepted = True
        if not accepted:
            raise AuthenticationError("Operating instance requires independent verification")

    def local_query(self, connection, query: QuerySpec, *, at_us=None):
        permissions = self.authorizer.local(connection)
        with self.repository.transaction() as tx:
            return authorized_view(tx, permissions, query, now=at_us if at_us is not None else time.time_ns() // 1000,
                                   stale_seconds=getattr(self.authorizer, "config", ServerConfig()).stale_host_seconds)

    def local_remove(self, connection, scope: RemovalScope, *, reason: str, at_us: int, confirm_bulk=False):
        _time_us(at_us)
        actor = self.authorizer.local(connection).session_administrator()
        return self.reconciler.administrative_remove(actor, scope, reason=reason, at_us=at_us,
                                                      confirm_bulk=confirm_bulk)

    def _new_key(self, public_key, kind):
        if kind not in ("ssh_host", "dedicated"):
            raise AuthenticationError("Unknown signing key purpose")
        info = parse_public_key(public_key, self.crypto_policy)
        return TrustedKey(info.credential_ref, info.canonical_key, info.algorithm, kind)

    def enroll(self, connection, *, derived_machine_id: str, public_key: str, at_us: int,
               reason: str, kind="ssh_host", attributes: HostAttributes = HostAttributes(),
               confirm_duplicate_machine=False):
        actor = self.authorizer.local(connection).enrollment_actor()
        return self._enroll(actor, derived_machine_id=derived_machine_id, public_key=public_key,
                            at_us=at_us, reason=reason, kind=kind, attributes=attributes,
                            confirm_duplicate_machine=confirm_duplicate_machine)

    def _enrollment_denied(self, category):
        # Fixed internal categories only, at most one message per category per
        # minute (including rejected requests outside the password budget).
        with self._enrollment_log_lock:
            now = time.monotonic()
            if now - self._enrollment_log_times.get(category, float("-inf")) < 60:
                return
            self._enrollment_log_times[category] = now
        LOG.warning("HTTPS enrollment denied: %s", category)

    def remote_enroll(self, *, username, password, derived_machine_id, public_key, kind, attributes, at_us):
        """Only this routine enrollment operation is remotely exposed; never local provenance."""
        if self.enrollment_authenticator is None:
            self._enrollment_denied("API enrollment disabled")
            raise AuthenticationError("REST enrollment disabled")
        try:
            identity = self.enrollment_authenticator(username, password)
        except AuthenticationError:
            self._enrollment_denied("invalid enrollment credentials or authentication failure")
            raise
        except wire.RemoteError as exc:
            self._enrollment_denied({403: "PAM authentication or account denied",
                                     429: "authentication rate limit or busy"}.get(
                                         exc.status, "authentication helper unavailable"))
            raise
        except (OSError, RuntimeError, ValueError):
            self._enrollment_denied("authentication helper unavailable")
            raise
        try:
            actor = self.authorizer.enrollment_identity(identity)
        except EnrollmentGroupRequired:
            self._enrollment_denied("required enrollment group missing")
            raise
        except AuthenticationError:
            self._enrollment_denied("canonical identity or NSS authorization lookup failed")
            raise
        try:
            return self._enroll(actor, derived_machine_id=derived_machine_id, public_key=public_key,
                                at_us=at_us, reason="HTTPS host enrollment", kind=kind, attributes=attributes,
                                confirm_duplicate_machine=False)
        except EnrollmentConflict as exc:
            self._enrollment_denied(exc.category)
            raise
        except AuthenticationError:
            self._enrollment_denied("invalid host identity or public signing key")
            raise

    def _enroll(self, actor, *, derived_machine_id, public_key, at_us, reason, kind, attributes,
                confirm_duplicate_machine):
        hex_digest(derived_machine_id)
        identifier(reason)
        _time_us(at_us)
        if type(attributes) is not HostAttributes or type(confirm_duplicate_machine) is not bool:
            raise AuthenticationError("Invalid enrollment")
        key = self._new_key(public_key, kind)
        with self.repository.transaction(write=True) as tx:
            binding = tx.credential_binding(key.credential_ref)
            if binding is not None:
                host = tx.host(binding[0])
                # BUGFIX: a clean client reinstall can lose its assigned UUID
                # while retaining its original host key and machine identity.
                # Return the existing identity only; this is not rotation,
                # reactivation, instance approval, or a change of attributes.
                if (not confirm_duplicate_machine and binding[1]
                        and host is not None and host.enabled
                        and host.derived_machine_id == derived_machine_id
                        and tx.trusted_key(key.credential_ref) == key):
                    return host.host_id, key.credential_ref
                if not binding[1]:
                    raise EnrollmentConflict("credential revoked or inactive")
                if host is not None and not host.enabled:
                    raise EnrollmentConflict("host disabled")
                raise EnrollmentConflict("credential binding conflict; resolve locally")
            duplicate = any(tx.hosts_for_derived_machine(derived_machine_id))
            if duplicate and not confirm_duplicate_machine:
                raise EnrollmentConflict("duplicate machine identity requires explicit local resolution")
            host = tx.create_host(derived_machine_id, hostname=attributes.hostname, fqdn=attributes.fqdn)
            tx.register_trusted_key(host.host_id, key)
            tx.bump_authority_revision(host.host_id)
            tx.update_host_attributes(host.host_id, hostname=attributes.hostname, fqdn=attributes.fqdn,
                                      addresses=attributes.addresses)
            note = ("confirmed separate machine identity: " if duplicate else "") + reason
            tx.enrollment_audit(host.host_id, "enroll", at_us, note, actor=actor,
                                credential_ref=key.credential_ref)
            return host.host_id, key.credential_ref

    def rotate(self, connection, host_id: str, *, public_key: str, at_us: int, reason: str, kind="ssh_host"):
        actor = self.authorizer.local(connection).enrollment_actor()
        _time_us(at_us)
        identifier(reason)
        key = self._new_key(public_key, kind)
        with self.repository.transaction(write=True) as tx:
            host_id = tx.resolve_host_selector(host_id)
            host = tx.host(host_id)
            if host is None or tx.credential_binding(key.credential_ref) is not None:
                raise AuthenticationError("Unknown host or credential already registered")
            for old_ref, enabled in list(tx.credential_refs(host_id)):
                if enabled:
                    tx.disable_credential(old_ref)
                    tx.enrollment_audit(host_id, "revoke", at_us, "rotation: " + reason, actor=actor,
                                        credential_ref=old_ref)
            self._fence_host(tx, host)
            tx.clear_boot_approval(host_id)
            tx.register_trusted_key(host_id, key)
            tx.bump_authority_revision(host_id)
            tx.enrollment_audit(host_id, "rotate", at_us, reason, actor=actor,
                                credential_ref=key.credential_ref)
            return key.credential_ref

    def revoke(self, connection, host_id: str, credential_ref: str, *, at_us: int, reason: str):
        actor = self.authorizer.local(connection).enrollment_actor()
        fingerprint(credential_ref)
        _time_us(at_us)
        identifier(reason)
        with self.repository.transaction(write=True) as tx:
            host_id = tx.resolve_host_selector(host_id)
            host = tx.host(host_id)
            binding = tx.credential_binding(credential_ref)
            if host is None or binding != (host_id, True):
                raise AuthenticationError("Unknown or inactive credential")
            tx.disable_credential(credential_ref)
            self._fence_host(tx, host)
            tx.clear_boot_approval(host_id)
            tx.bump_authority_revision(host_id)
            tx.enrollment_audit(host_id, "revoke", at_us, reason, actor=actor, credential_ref=credential_ref)

    def set_host_enabled(self, connection, host_id: str, enabled: bool, *, at_us: int, reason: str):
        actor = self.authorizer.local(connection).enrollment_actor()
        _time_us(at_us)
        identifier(reason)
        if type(enabled) is not bool:
            raise AuthenticationError("Invalid enabled status")
        with self.repository.transaction(write=True) as tx:
            host_id = tx.resolve_host_selector(host_id)
            host = tx.host(host_id)
            if host is None:
                raise AuthenticationError("Unknown host")
            tx.set_host_enabled(host_id, enabled)
            self._fence_host(tx, host)
            tx.clear_boot_approval(host_id)
            tx.bump_authority_revision(host_id)
            tx.enrollment_audit(host_id, "enable" if enabled else "disable", at_us, reason, actor=actor)

    def approve_instance(self, connection, host_id: str, credential_ref: str, boot_id: str,
                         *, expected_prior_boot: Optional[str], at_us: int, reason: str):
        """Local authorized confirmation based on independently verified instance evidence.

        The operator/provisioning process must verify continuity outside mere host-key
        possession; authorization alone does not establish the underlying evidence.
        """
        actor = self.authorizer.local(connection).enrollment_actor()
        fingerprint(credential_ref)
        uuid_id(boot_id)
        if expected_prior_boot is not None:
            uuid_id(expected_prior_boot)
        _time_us(at_us)
        _time_us(at_us + self.BOOT_APPROVAL_US)
        identifier(reason)
        with self.repository.transaction(write=True) as tx:
            host_id = tx.resolve_host_selector(host_id)
            host = tx.host(host_id)
            if (host is None or not host.enabled or host.current_boot_id != expected_prior_boot
                    or tx.credential_binding(credential_ref) != (host_id, True)
                    or tx.trusted_key(credential_ref) is None):
                raise AuthenticationError("Instance approval does not match current enrollment")
            if host.current_boot_id != boot_id and tx.instance_exists(host_id, boot_id):
                raise AuthenticationError("Previously observed boot requires separate identity resolution")
            self._fence_host(tx, host)
            tx.persist_identity_hold(host_id, IdentityHold(credential_ref, boot_id, host.derived_machine_id,
                                                          at_us, "independently approved; awaiting proof"))
            tx.persist_boot_approval(host_id, BootApproval(credential_ref, boot_id, host.current_boot_id,
                                                           at_us, at_us + self.BOOT_APPROVAL_US))
            tx.bump_authority_revision(host_id)
            tx.enrollment_audit(host_id, "approve_instance", at_us, reason, actor=actor,
                                credential_ref=credential_ref, boot_id=boot_id)

    def enrollment_status(self, connection, host_id: str):
        """Protected local host/hold inspection; enrollment-only role receives no session records."""
        self.authorizer.local(connection).enrollment_actor()
        with self.repository.transaction() as tx:
            host_id = tx.resolve_host_selector(host_id)
            host = tx.host(host_id)
            if host is None:
                raise AuthenticationError("Unknown host")
            return host, tuple(tx.credential_refs(host_id)), tx.identity_hold(host_id), tx.boot_approval(host_id)
