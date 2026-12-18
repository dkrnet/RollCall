# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded Unix client transport; use an independently configured listener creator UID."""
import socket

from rollcall.common import wire
from rollcall.common.auth_protocol import AuthenticationError, uid
from rollcall.common.local_identity import peer_credentials


def exchange(path, request, *, listener_uid, deadline):
    uid(listener_uid)
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
        connection.settimeout(deadline.remaining())
        try:
            connection.connect(str(path))
        except socket.timeout:
            raise wire.DeadlineExceeded("Unix connection deadline") from None
        # REGRESSION GUARD: never send sensitive data to a substituted socket.
        if peer_credentials(connection).uid != listener_uid:
            raise AuthenticationError("Unexpected local listener identity")
        wire.send_frame(connection, request, deadline)
        return wire.unpack_response(wire.receive_frame(connection, deadline))


def local_call(path, operation, body, *, listener_uid, timeout=5):
    status, response = exchange(path, {"version": 1, "operation": operation, "body": body},
                                listener_uid=listener_uid, deadline=wire.Deadline(timeout))
    return wire.result_of({"status": status, "body": response})
