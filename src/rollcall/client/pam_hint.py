# SPDX-License-Identifier: AGPL-3.0-only
"""Authenticated, best-effort PAM wake hints; never session evidence."""
import array
import logging
import os
import socket
import stat
import struct
import threading

LOG = logging.getLogger(__name__)
PAM_HINT_SOCKET = "pam-hint.sock"
_CRED = struct.Struct("=iII")
_HINTS = (b"O", b"C")


def receive_hint(connection, wake):
    """Consume exactly one datagram. Only root's kernel credentials may wake.

    Reject extraneous ancillary data and close any received descriptors, even
    on truncated/malformed messages. There is no payload or response path
    for identity, session data, or privileged operations.
    """
    message, controls, flags, _ = connection.recvmsg(
        1, socket.CMSG_SPACE(_CRED.size), socket.MSG_CMSG_CLOEXEC,
    )
    credentials = []
    unexpected = False
    for level, kind, data in controls:
        if level == socket.SOL_SOCKET and kind == socket.SCM_CREDENTIALS:
            if len(data) == _CRED.size:
                credentials.append(_CRED.unpack(data))
            else:
                unexpected = True
        else:
            unexpected = True
            if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                fds = array.array("i")
                fds.frombytes(data[:len(data) - len(data) % fds.itemsize])
                for fd in fds:
                    os.close(fd)
    if (unexpected or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
            or message not in _HINTS or len(credentials) != 1):
        return False
    pid, user, _ = credentials[0]
    if pid <= 0 or user != 0:
        return False
    wake()
    return True


class PamHintListener:
    """One datagram intake thread; no workers, per-user state or job queue.

    The main reporter validates the root-owned runtime directory and holds
    the exclusive reporter lock before constructing the listener. Failure
    here cannot prevent normal periodic reporting or ordinary CLI reads.
    """
    def __init__(self, runtime_directory, wake):
        self.path = runtime_directory / PAM_HINT_SOCKET
        self.wake = wake
        self.listener = None
        self.bound = False
        self.thread = None
        self.stop = threading.Event()

    def __enter__(self):
        try:
            try:
                info = self.path.lstat()
            except FileNotFoundError:
                pass
            else:
                if (info.st_uid != 0 or not stat.S_ISSOCK(info.st_mode)
                        or info.st_mode & 0o077):
                    raise OSError("Unexpected PAM hint path")
                self.path.unlink()
            self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            self.listener.bind(str(self.path))
            self.bound = True
            os.chmod(self.path, 0o600)
            self.listener.settimeout(.2)
            thread = threading.Thread(target=self._receive, name="rollcall-pam-hints")
            thread.start()
            self.thread = thread
        except (OSError, RuntimeError):
            LOG.warning("PAM lifecycle hint listener unavailable")
            self.__exit__(None, None, None)
        return self

    def _receive(self):
        while not self.stop.is_set():
            try:
                receive_hint(self.listener, self.wake)
            except socket.timeout:
                continue
            except OSError:
                if not self.stop.is_set():
                    LOG.warning("PAM lifecycle hint intake unavailable")
                return

    def __exit__(self, *_):
        self.stop.set()
        if self.thread is not None:
            self.thread.join()
            self.thread = None
        if self.listener is not None:
            self.listener.close()
            self.listener = None
        if self.bound:
            try:
                self.path.unlink(missing_ok=True)
            except OSError:
                # A local SELinux/path failure must not disable reporting.
                LOG.warning("PAM lifecycle hint socket cleanup unavailable")
            self.bound = False
