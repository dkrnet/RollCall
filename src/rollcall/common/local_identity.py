# SPDX-License-Identifier: AGPL-3.0-only
"""Shared kernel Unix-peer credentials and NSS identity for trusted local components."""

import grp
import os
import pwd
import socket
import struct
from dataclasses import dataclass

from rollcall.common.auth_protocol import AuthenticationError, UserIdentity, uid

@dataclass(frozen=True)
class PeerCredentials:
    pid: int
    uid: int
    gid: int


def peer_credentials(connection: socket.socket) -> PeerCredentials:
    """Read kernel credentials, not fields from a local or network request."""
    if not isinstance(connection, socket.socket) or connection.family != socket.AF_UNIX:
        raise AuthenticationError("Repository-local Unix stream peer required")
    try:
        if connection.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_STREAM:
            raise AuthenticationError("Repository-local Unix stream peer required")
        connection.getpeername()  # reject sockets that are not connected
        raw = connection.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("=iII"))
        pid, user, group = struct.unpack("=iII", raw)
    except (OSError, struct.error):
        raise AuthenticationError("Cannot establish local peer credentials") from None
    uid(user)
    uid(group)
    if pid <= 0:
        raise AuthenticationError("Invalid local peer credentials")
    return PeerCredentials(pid, user, group)


class SystemNSS:
    """No cache, no client group claims; system adapters replaceable in isolated tests."""

    user_by_name = staticmethod(pwd.getpwnam)
    user_by_uid = staticmethod(pwd.getpwuid)
    group_by_name = staticmethod(grp.getgrnam)
    group_by_gid = staticmethod(grp.getgrgid)
    groups_for_user = staticmethod(os.getgrouplist)


def matched_account(nss, identity: UserIdentity):
    named = nss.user_by_name(identity.username)
    reverse = nss.user_by_uid(identity.uid)
    if (named.pw_name != identity.username or reverse.pw_name != identity.username
            or named.pw_uid != identity.uid or reverse.pw_uid != identity.uid
            or named.pw_gid != reverse.pw_gid):
        raise AuthenticationError("Ambiguous local account identity")
    uid(named.pw_gid)
    return named


def local_user_identity(connection: socket.socket, nss=None) -> UserIdentity:
    """The host helper can attest this exact OS identity; never accept a caller-supplied pair."""
    nss = nss if nss is not None else SystemNSS()
    peer = peer_credentials(connection)
    try:
        account = nss.user_by_uid(peer.uid)
        identity = UserIdentity(account.pw_name, peer.uid)
        matched_account(nss, identity)
        return identity
    except (KeyError, OSError, ValueError, TypeError, AuthenticationError):
        raise AuthenticationError("Cannot resolve trusted local user identity") from None
