# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded, read-only privileged host query intake within the reporter process."""
import logging
import os
import socket
import stat
import subprocess
import sys
import threading
from concurrent.futures import ThreadPoolExecutor

from rollcall.client.https import authenticated_call
from rollcall.common import wire
from rollcall.common.auth_protocol import AuthenticationError, UserIdentity, uid
from rollcall.common.local_identity import peer_credentials, SystemNSS, matched_account
from rollcall.common.models import AttestedQuery

QUERY_SOCKET = "query.sock"
REQUEST_MAX = 4096
WORKERS = 2
LOG = logging.getLogger(__name__)


def resolve_uid(user, deadline):
    try:
        child = subprocess.run([sys.executable, "-m", "rollcall.client.query_helper"],
                               input=wire.encode({"uid": user}, maximum=REQUEST_MAX),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=min(1, deadline.remaining()), check=True)
        result = wire.construct(UserIdentity, wire.decode(child.stdout, maximum=REQUEST_MAX))
        if result.uid != user:
            raise AuthenticationError("Local identity mismatch")
        return result
    except (OSError, ValueError, subprocess.SubprocessError):
        raise AuthenticationError("Cannot establish local identity") from None


def _worker():
    request = wire.object_fields(wire.decode(sys.stdin.buffer.read(REQUEST_MAX+1),
                                            maximum=REQUEST_MAX), ("uid",))
    user = uid(request["uid"])
    nss = SystemNSS()
    identity = UserIdentity(nss.user_by_uid(user).pw_name, user)
    matched_account(nss, identity)
    sys.stdout.buffer.write(wire.encode({"username": identity.username, "uid": identity.uid}))


def serve_query(connection, config, identity, deadline, *, resolve=resolve_uid, call=authenticated_call):
    """Accept only a query filter, never an identity or a general signing request."""
    with connection:
        try:
            request = wire.object_fields(wire.receive_frame(connection, deadline, maximum=REQUEST_MAX),
                                         ("version", "operation", "body"))
            if type(request["version"]) is not int or request["version"] != 1 or request["operation"] != "query":
                raise wire.WireError("Invalid local read operation")
            query = wire.query(request["body"])
            user = peer_credentials(connection).uid
            owner = resolve(user, deadline)
            if type(owner) is not UserIdentity or owner.uid != user:
                raise AuthenticationError("Cannot establish local identity")
            remaining = deadline.remaining()
            if remaining < .001:
                raise wire.DeadlineExceeded("Query deadline")
            result = call(origin=config.repository_origin, key_path=config.key_path,
                          ca_file=config.ca_file, host_id=identity.host_id, boot_id=identity.boot_id,
                          machine_derivative=identity.machine_derivative, purpose="read",
                          body=wire.normalized(AttestedQuery(owner, query)), timeout=remaining,
                          connection_timeout=min(config.connection_timeout_seconds, remaining))
            response = {"status": 200, "body": wire.success(result)}
        except wire.RemoteError as exc:
            status = exc.status if exc.status in wire.ERRORS else 503
            response = {"status": status, "body": wire.error(status)}
        except wire.LimitExceeded:
            response = {"status": 413, "body": wire.error(413)}
        except AuthenticationError:
            response = {"status": 403, "body": wire.error(403)}
        except (ValueError, TypeError):
            response = {"status": 400, "body": wire.error(400)}
        except (TimeoutError, OSError, RuntimeError):
            response = {"status": 503, "body": wire.error(503)}
        try:
            wire.send_frame(connection, response, deadline)
        except (OSError, ValueError):
            pass


class QueryListener:
    """Root-owned local listener, finite accepted work, independent of report loop.

    Main reporter holds the exclusive runtime lock and verifies the root-owned
    parent path before this listener is created.
    """
    def __init__(self, config, identity):
        self.config, self.identity = config, identity
        self.path = config.runtime_directory / QUERY_SOCKET
        self.listener = None
        self.pool = None
        self.thread = None
        self.stop = threading.Event()
        self.slots = threading.BoundedSemaphore(WORKERS)
        self.bound = False
        self.socket_mode = 0o666
        self.thread_name = "rollcall-query-intake"

    def __enter__(self):
        try:
            try:
                info = self.path.lstat()
            except FileNotFoundError:
                pass
            else:
                if info.st_uid != 0 or not stat.S_ISSOCK(info.st_mode):
                    raise AuthenticationError("Unexpected query socket")
                self.path.unlink()
            self.listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            self.listener.bind(str(self.path))
            self.bound = True
            os.chmod(self.path, self.socket_mode)
            self.listener.listen(4)
            self.listener.settimeout(.2)
            self.pool = ThreadPoolExecutor(max_workers=WORKERS)
            thread = threading.Thread(target=self._accept, name=self.thread_name)
            thread.start()
            self.thread = thread
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def request_deadline(self):
        return wire.Deadline(self.config.report_timeout_seconds)

    def serve(self, connection, deadline):
        serve_query(connection, self.config, self.identity, deadline)

    def _dispatch(self, connection):
        if not self.slots.acquire(blocking=False):
            connection.close()
            return False
        deadline = self.request_deadline()
        def run():
            try:
                self.serve(connection, deadline)
            finally:
                self.slots.release()
        try:
            self.pool.submit(run)
        except RuntimeError:
            self.slots.release()
            connection.close()
            return False
        return True

    def _accept(self):
        while not self.stop.is_set():
            try:
                connection, _ = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if not self.stop.is_set():
                    LOG.warning("Local query listener unavailable")
                return
            self._dispatch(connection)

    def __exit__(self, *_):
        self.stop.set()
        if self.thread is not None:
            self.thread.join()
            self.thread = None
        if self.listener is not None:
            self.listener.close()
            self.listener = None
        if self.pool is not None:
            self.pool.shutdown(wait=True)
            self.pool = None
        if self.bound:
            self.path.unlink(missing_ok=True)
            self.bound = False


if __name__ == "__main__":
    _worker()
