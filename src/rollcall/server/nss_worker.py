# SPDX-License-Identifier: AGPL-3.0-only
"""Bound potentially blocking repository NSS in a short-lived process."""
import subprocess
import sys
from dataclasses import asdict

from rollcall.common import wire
from rollcall.common.worker import worker_command
from rollcall.common.auth_protocol import AuthenticationError, UserIdentity, uid
from rollcall.common.local_identity import peer_credentials
from rollcall.server.authorization import Authorizer, EnrollmentGroupRequired, Permissions
from rollcall.server.config import ServerConfig
from rollcall.server.storage import REQUEST_DEADLINE


class BoundedAuthorizer:
    """One NSS operation in a child per protected read or local authorization.

    No user values enter argv or a shell. A remote lookup timeout preserves only
    the authenticated own-read; a nonroot local lookup failure fails closed.
    """
    def __init__(self, config, *, timeout=1.0):
        self.config = config
        self.timeout = timeout

    def _resolve(self, request):
        request["groups"] = [self.config.auditors_group, self.config.admins_group, self.config.enrollment_group]
        try:
            deadline = REQUEST_DEADLINE.get()
            timeout = min(self.timeout, deadline.remaining()) if deadline is not None else self.timeout
            process = subprocess.run(worker_command("rollcall.server.nss_worker"),
                                     input=wire.encode(request), stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, timeout=timeout, check=True)
            data = wire.decode(process.stdout, maximum=4096)
            if data["owner"] is not None:
                data["owner"] = wire.construct(UserIdentity, data["owner"])
            result = wire.construct(Permissions, data)
            if any(type(flag) is not bool for flag in (result.read_all, result.admin_sessions, result.enrollment)):
                return None
            return result
        except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError, AuthenticationError):
            return None

    def attested_read(self, identity):
        if type(identity) is not UserIdentity:
            raise AuthenticationError("Invalid attested identity")
        result = self._resolve({"identity": asdict(identity)})
        # Never grant local provenance from an attested request.
        return Permissions(identity, read_all=result is not None and result.read_all is True
                           and result.owner == identity)

    def enrollment_identity(self, identity):
        if type(identity) is not UserIdentity:
            raise AuthenticationError("Invalid enrollment identity")
        result = self._resolve({"enrollment_identity": asdict(identity)})
        if (result is None or result.owner != identity or result.actor_uid != identity.uid
                or result.actor_username != identity.username
                or result.read_all or result.admin_sessions):
            raise AuthenticationError("Enrollment NSS lookup failed")
        if not result.enrollment:
            raise EnrollmentGroupRequired("Enrollment group required")
        return result.enrollment_actor()

    def local(self, connection):
        peer_uid = peer_credentials(connection).uid
        result = self._resolve({"uid": peer_uid})
        if peer_uid == 0:
            # NSS failure preserves local session administration, not enrollment.
            owner = result.owner if result is not None and result.owner is not None and result.owner.uid == 0 else None
            enrollment = bool(owner is not None and result.enrollment
                              and result.actor_uid == 0 and result.actor_username == owner.username)
            return Permissions(owner, True, True, enrollment, owner.username if owner else "uid:0", 0)
        if (result is None or type(result.owner) is not UserIdentity or result.owner.uid != peer_uid
                or result.actor_uid != peer_uid or result.actor_username != result.owner.username):
            raise AuthenticationError("Cannot resolve repository-local identity")
        return result


def main():
    request = wire.decode(sys.stdin.buffer.read(4097), maximum=4096)
    groups = request.pop("groups")
    if type(groups) is not list or len(groups) != 3:
        raise ValueError("Invalid group configuration")
    authorizer = Authorizer(ServerConfig(auditors_group=groups[0], admins_group=groups[1], enrollment_group=groups[2]))
    if set(request) == {"identity"}:
        result = authorizer.attested_read(wire.construct(UserIdentity, request["identity"]))
    elif set(request) == {"enrollment_identity"}:
        identity = wire.construct(UserIdentity, request["enrollment_identity"])
        try:
            name, number = authorizer.enrollment_identity(identity)
            result = Permissions(identity, enrollment=True, actor_username=name, actor_uid=number)
        except EnrollmentGroupRequired:
            result = Permissions(identity, actor_username=identity.username, actor_uid=identity.uid)
    else:
        wire.object_fields(request, ("uid",))
        result = authorizer._local_uid(uid(request["uid"]))
    sys.stdout.buffer.write(wire.encode(asdict(result), maximum=4096))


if __name__ == "__main__":
    main()
