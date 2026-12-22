# SPDX-License-Identifier: AGPL-3.0-only
"""Repository authorization; only a connected local Unix socket grants local provenance."""

from dataclasses import asdict, dataclass
from typing import Optional

from rollcall.common.auth_protocol import AuthenticationError, UserIdentity, identifier, payload_digest, uid, uuid_id
from rollcall.common.local_identity import SystemNSS, matched_account, peer_credentials
from rollcall.common.models import AttestedQuery, QuerySpec
from rollcall.common.wire import MAX_BODY, MAX_SESSIONS, LimitExceeded, encode
from rollcall.server.config import ServerConfig
from rollcall.server.reconciliation import AuthorizedLocalAdministrator
from rollcall.server.storage import RepositoryTransaction


@dataclass(frozen=True)
class Permissions:
    owner: Optional[UserIdentity]
    read_all: bool = False
    admin_sessions: bool = False
    enrollment: bool = False
    # Audit attribution comes from kernel peers or authenticated PAM enrollment.
    # Remote host attestations never supply these.
    actor_username: Optional[str] = None
    actor_uid: Optional[int] = None

    def session_administrator(self) -> AuthorizedLocalAdministrator:
        if not self.admin_sessions or self.actor_username is None or self.actor_uid is None:
            raise AuthenticationError("Repository-local session administrator required")
        return AuthorizedLocalAdministrator(self.actor_username, self.actor_uid)

    def enrollment_actor(self):
        if not self.enrollment or self.actor_username is None or self.actor_uid is None:
            raise AuthenticationError("Repository-local enrollment administrator required")
        return self.actor_username, self.actor_uid


class EnrollmentGroupRequired(AuthenticationError):
    """Canonical NSS identity lacks the configured enrollment role."""


class Authorizer:
    def __init__(self, config: ServerConfig = ServerConfig(), *, nss=None):
        self.config = config
        self.nss = nss if nss is not None else SystemNSS()

    def _groups(self, identity: UserIdentity, *, strict=False):
        try:
            account = matched_account(self.nss, identity)
            gids = set(self.nss.groups_for_user(identity.username, account.pw_gid))
            gids.add(account.pw_gid)
            for gid in gids:
                uid(gid)
            memberships = set()
            for group in (self.config.auditors_group, self.config.admins_group, self.config.enrollment_group):
                try:
                    named = self.nss.group_by_name(group)
                except KeyError:
                    continue  # An unconfigured/missing role does not confer authority.
                reverse = self.nss.group_by_gid(named.gr_gid)
                if named.gr_name != group or reverse.gr_name != group or reverse.gr_gid != named.gr_gid:
                    raise AuthenticationError("Ambiguous group resolution")
                if named.gr_gid in gids:
                    memberships.add(group)
            return memberships
        except (KeyError, OSError, ValueError, TypeError, AuthenticationError):
            # Failed or ambiguous elevated lookup must not compromise valid own-read.
            if strict:
                raise AuthenticationError("Enrollment NSS lookup failed") from None
            return set()

    def attested_read(self, identity: UserIdentity) -> Permissions:
        """Internal policy step only after one-shot signed read proof has been verified."""
        if type(identity) is not UserIdentity:
            raise AuthenticationError("Attested OS user identity required")
        groups = self._groups(identity)
        return Permissions(identity, read_all=(self.config.auditors_group in groups
                                              or self.config.admins_group in groups))

    def enrollment_identity(self, identity):
        """Only call with a canonical identity verified by the dedicated PAM helper."""
        if type(identity) is not UserIdentity:
            raise AuthenticationError("Invalid enrollment identity")
        if self.config.enrollment_group not in self._groups(identity, strict=True):
            raise EnrollmentGroupRequired("Enrollment group required")
        return identity.username, identity.uid

    def local(self, connection) -> Permissions:
        return self._local_uid(peer_credentials(connection).uid)

    def _local_uid(self, peer_uid):
        """Internal, only after kernel peer verification (including the NSS worker)."""
        try:
            account = self.nss.user_by_uid(peer_uid)
            identity = UserIdentity(account.pw_name, peer_uid)
            matched_account(self.nss, identity)
        except (KeyError, OSError, ValueError, TypeError, AuthenticationError):
            identity = None
        if peer_uid == 0:
            # Root retains session administration, never implicit enrollment.
            enrollment = identity is not None and self.config.enrollment_group in self._groups(identity)
            return Permissions(identity, True, True, enrollment,
                               identity.username if identity else "uid:0", 0)
        if identity is None:
            raise AuthenticationError("Cannot resolve repository-local user")
        groups = self._groups(identity)
        admin = self.config.admins_group in groups
        return Permissions(identity, admin or self.config.auditors_group in groups,
                           admin, self.config.enrollment_group in groups, identity.username, peer_uid)


def authorized_sessions(tx: RepositoryTransaction, permissions: Permissions, query: QuerySpec, *, now):
    """Enforce scope centrally, before applying caller filters."""
    if type(query) is not QuerySpec:
        raise AuthenticationError("Invalid query")
    if query.all_sessions:
        if not permissions.read_all:
            raise AuthenticationError("All-session read is not authorized")
        owner = None
    else:
        if permissions.owner is None:
            raise AuthenticationError("Canonical own-session identity is unavailable")
        owner = (permissions.owner.username, permissions.owner.uid)
    cutoff = None if query.min_age_seconds is None else now - query.min_age_seconds * 1_000_000
    result = []
    size = 1024  # success envelope and list delimiters
    for record in tx.sessions(host_id=query.host_id, owner=owner,
                              username=query.username, numeric_uid=query.uid, host_name=query.host_name,
                              started_at_or_before_us=cutoff):
        size += len(encode(asdict(record))) + 1
        if len(result) >= MAX_SESSIONS or size > MAX_BODY:
            raise LimitExceeded("Query result exceeds wire limits; narrow filters")
        result.append(record)
    return tuple(result)
