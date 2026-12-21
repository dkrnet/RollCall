# SPDX-License-Identifier: AGPL-3.0-only
"""Small bounded NSS subprocess shared by PAM and the ordinary query helper."""
import subprocess
import sys
from dataclasses import dataclass

from rollcall.common import wire
from rollcall.common.worker import worker_command
from rollcall.common.auth_protocol import AuthenticationError, UserIdentity, identifier, uid
from rollcall.common.local_identity import SystemNSS, matched_account

MAX_REQUEST = 4096


@dataclass(frozen=True)
class ResolvedName:
    requested: str
    owner: UserIdentity


def canonical_name(name, nss):
    """Trust only an NSS-confirmed mapping of the authenticated PAM name."""
    identifier(name, maximum=256)
    account = nss.user_by_name(name)
    owner = UserIdentity(account.pw_name, account.pw_uid)
    canonical = matched_account(nss, owner)
    if account.pw_gid != canonical.pw_gid:
        raise AuthenticationError("Ambiguous PAM identity")
    return ResolvedName(name, owner)


def _resolve(request, deadline, *, worker_timeout=1):
    try:
        child = subprocess.run(worker_command("rollcall.client.identity_worker"),
                               input=wire.encode(request, maximum=MAX_REQUEST),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=min(worker_timeout, deadline.remaining()), check=True)
        return wire.decode(child.stdout, maximum=MAX_REQUEST)
    except (TimeoutError, subprocess.TimeoutExpired):
        raise wire.DeadlineExceeded("NSS worker deadline") from None
    except (OSError, ValueError, subprocess.SubprocessError):
        raise AuthenticationError("Cannot verify local identity") from None


def resolve_name(name, deadline):
    identifier(name, maximum=256)
    response = wire.object_fields(_resolve({"username": name}, deadline), ("requested", "owner"))
    if response["requested"] != name:
        raise AuthenticationError("PAM request mismatch")
    return ResolvedName(name, wire.construct(UserIdentity, response["owner"]))


def resolve_uid(user, deadline, *, worker_timeout=1):
    response = wire.construct(UserIdentity, _resolve({"uid": user}, deadline, worker_timeout=worker_timeout))
    if response.uid != user:
        raise AuthenticationError("Local identity mismatch")
    return response


def _worker():
    request = wire.decode(sys.stdin.buffer.read(MAX_REQUEST+1), maximum=MAX_REQUEST)
    nss = SystemNSS()
    if type(request) is dict and set(request) == {"username"}:
        result = canonical_name(request["username"], nss)
        response = {"requested": result.requested, "owner": wire.normalized(result.owner)}
    else:
        request = wire.object_fields(request, ("uid",))
        user = uid(request["uid"])
        owner = UserIdentity(nss.user_by_uid(user).pw_name, user)
        matched_account(nss, owner)
        response = wire.normalized(owner)
    sys.stdout.buffer.write(wire.encode(response))


if __name__ == "__main__":
    _worker()
