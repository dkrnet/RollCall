# SPDX-License-Identifier: AGPL-3.0-only
"""Enrollment-only authentication adapter. No session or storage access."""
import threading
import time
from collections import deque
from pathlib import Path

from rollcall.common import wire
from rollcall.common.auth_protocol import AuthenticationError, UserIdentity, identifier
from rollcall.common.ipc import exchange
from rollcall.server.storage import REQUEST_DEADLINE

SOCKET = "enrollment-auth.sock"


def credentials(username, password):
    identifier(username, maximum=256)
    if (type(password) is not str or not password or "\x00" in password
            or len(password.encode("utf-8")) > 1024):
        raise AuthenticationError("Invalid enrollment credentials")
    return username, password


class EnrollmentAuthenticator:
    """Bounded global authentication budget, independent of caller-claimed identity.

    One active authentication (no waiting queue); at most five attempts per
    minute across accounts, so aliases and distributed sources cannot bypass
    the budget. PAM's own account/lockout policy remains authoritative.
    """
    def __init__(self, runtime_directory, *, clock=time.monotonic, call=exchange):
        self.path = Path(runtime_directory) / SOCKET
        self.clock, self.call = clock, call
        self.attempts = deque()
        self.lock = threading.Lock()
        self.active = False

    def __call__(self, username, password):
        credentials(username, password)
        with self.lock:
            now = self.clock()
            while self.attempts and self.attempts[0] <= now - 60:
                self.attempts.popleft()
            if self.active or len(self.attempts) >= 5:
                raise wire.RemoteError(429)
            self.attempts.append(now)
            self.active = True
        try:
            deadline = REQUEST_DEADLINE.get() or wire.Deadline(5)
            status, body = self.call(self.path, {"username": username, "password": password},
                                     listener_uid=0, deadline=deadline)
            result = wire.result_of({"status": status, "body": body})
            return wire.construct(UserIdentity, result)
        finally:
            with self.lock:
                self.active = False
