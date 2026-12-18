# SPDX-License-Identifier: AGPL-3.0-only
"""Repository authorization; only a connected local Unix socket grants local provenance."""

from dataclasses import asdict, dataclass
from typing import Optional

from rollcall.common.auth_protocol import AuthenticationError, UserIdentity, identifier, payload_digest, uid, uuid_id
from rollcall.common.local_identity import SystemNSS, matched_account, peer_credentials
from rollcall.server.config import ServerConfig
from rollcall.server.reconciliation import AuthorizedLocalAdministrator
from rollcall.server.storage import RepositoryTransaction


@dataclass(frozen=True)
class Permissions:
    owner: Optional[UserIdentity]
    read_all: bool = False
    admin_sessions: bool = False
    enrollment: bool = False
    # Local-only audit attribution; a remote attestation never supplies these.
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


class Authorizer:
    def __init__(self, config: ServerConfig = ServerConfig(), *, nss=None):
        self.config = config
        self.nss = nss if nss is not None else SystemNSS()

    def _groups(self, identity: UserIdentity):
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
            return set()

    def attested_read(self, identity: UserIdentity) -> Permissions:
        """Internal policy step only after one-shot signed read proof has been verified."""
        if type(identity) is not UserIdentity:
            raise AuthenticationError("Attested OS user identity required")
        groups = self._groups(identity)
        return Permissions(identity, read_all=(self.config.auditors_group in groups
                                              or self.config.admins_group in groups))

    def local(self, connection) -> Permissions:
        peer = peer_credentials(connection)
        try:
            account = self.nss.user_by_uid(peer.uid)
            identity = UserIdentity(account.pw_name, peer.uid)
            matched_account(self.nss, identity)
        except (KeyError, OSError, ValueError, TypeError, AuthenticationError):
            identity = None
        if peer.uid == 0:
            # Only SO_PEERCRED UID 0 is implicit root, independent of group resolution.
            return Permissions(identity, True, True, True,
                               identity.username if identity else "uid:0", 0)
        if identity is None:
            raise AuthenticationError("Cannot resolve repository-local user")
        groups = self._groups(identity)
        admin = self.config.admins_group in groups
        return Permissions(identity, admin or self.config.auditors_group in groups,
                           admin, self.config.enrollment_group in groups, identity.username, peer.uid)


@dataclass(frozen=True)
class QuerySpec:
    all_sessions: bool = False
    host_id: Optional[str] = None
    username: Optional[str] = None
    uid: Optional[int] = None

    def __post_init__(self):
        if type(self.all_sessions) is not bool:
            raise AuthenticationError("Invalid query scope")
        if self.host_id is not None:
            uuid_id(self.host_id)
        if self.username is not None:
            identifier(self.username, maximum=256)
        if self.uid is not None:
            uid(self.uid)


@dataclass(frozen=True)
class AttestedQuery:
    identity: UserIdentity
    query: QuerySpec = QuerySpec()

    def __post_init__(self):
        if type(self.identity) is not UserIdentity or type(self.query) is not QuerySpec:
            raise AuthenticationError("Invalid attested query")

    def digest(self):
        return payload_digest(asdict(self))


def authorized_sessions(tx: RepositoryTransaction, permissions: Permissions, query: QuerySpec):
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
    return tuple(record for record in tx.sessions(host_id=query.host_id, owner=owner)
                 if (query.username is None or record.username == query.username)
                 and (query.uid is None or record.uid == query.uid))
