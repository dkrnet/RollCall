# SPDX-License-Identifier: AGPL-3.0-only
"""Single authority service, two systemd-activated Unix listeners; no TCP listener."""
import argparse
import logging
import os
import selectors
import socket
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from rollcall.common import wire
from rollcall.common.auth_protocol import AuthenticationError, uid
from rollcall.common.local_identity import peer_credentials
from rollcall.server.api import API, _error
from rollcall.server.authentication import CentralAuthority
from rollcall.server.config import load_server_config
from rollcall.server.enrollment_auth import EnrollmentAuthenticator
from rollcall.server.nss_worker import BoundedAuthorizer
from rollcall.server.storage import REQUEST_DEADLINE, Repository

LOG = logging.getLogger(__name__)
PROXY_SOCKET = "https-proxy.sock"
LOCAL_SOCKET = "admin.sock"


def serve_connection(api, connection, *, local, proxy_uid, deadline):
    """Handle exactly one bounded frame; provenance is selected at accept, not by JSON."""
    with connection:
        try:
            if not local and peer_credentials(connection).uid != proxy_uid:
                return  # not the configured proxy process
            request = wire.receive_frame(connection, deadline)
            deadline.remaining()
            token = REQUEST_DEADLINE.set(deadline)
            try:
                response = api.local(connection, request) if local else api.network(request)
            finally:
                REQUEST_DEADLINE.reset(token)
            wire.send_frame(connection, response, deadline)
        except (wire.WireError, AuthenticationError) as exc:
            status = 413 if isinstance(exc, wire.LimitExceeded) else (
                403 if isinstance(exc, AuthenticationError) else 400)
            try:
                wire.send_frame(connection, _error(status), deadline)
            except (OSError, wire.WireError):
                pass
        except (TimeoutError, OSError):
            # No partial success, no automatic retries; a committed report may be retried
            # with a new proof and the exact same generation, sequence and body.
            pass


class Service:
    def __init__(self, api, proxy_uid, *, remote_workers=8, local_workers=2, timeout=5):
        uid(proxy_uid)
        if any(type(n) is not int or not 1 <= n <= 64 for n in (remote_workers, local_workers)):
            raise ValueError("Invalid service worker limits")
        wire.Deadline(timeout)
        self.api, self.proxy_uid, self.timeout = api, proxy_uid, timeout
        self.pools = {
            False: (ThreadPoolExecutor(max_workers=remote_workers), threading.BoundedSemaphore(remote_workers)),
            True: (ThreadPoolExecutor(max_workers=local_workers), threading.BoundedSemaphore(local_workers)),
        }

    def _dispatch(self, connection, local):
        executor, slots = self.pools[local]
        if not slots.acquire(blocking=False):
            # No executor queue growth or blocking accept loop. Caller sees unavailable.
            connection.close()
            return False
        deadline = wire.Deadline(self.timeout)

        def run():
            try:
                serve_connection(self.api, connection, local=local, proxy_uid=self.proxy_uid, deadline=deadline)
            finally:
                slots.release()

        try:
            executor.submit(run)
        except RuntimeError:
            slots.release()
            connection.close()
            return False
        return True

    def serve(self, proxy, local):
        with selectors.DefaultSelector() as selector:
            for listener, is_local in ((proxy, False), (local, True)):
                listener.setblocking(False)
                selector.register(listener, selectors.EVENT_READ, is_local)
            while True:
                for key, _ in selector.select():
                    try:
                        connection, _ = key.fileobj.accept()
                    except BlockingIOError:
                        continue
                    self._dispatch(connection, key.data)

    def close(self):
        for executor, _ in self.pools.values():
            executor.shutdown(wait=True)


def activated_listeners(runtime_directory):
    """Accept only two named systemd sockets, with exact configured paths."""
    expected = {"proxy": str(Path(runtime_directory) / PROXY_SOCKET),
                "local": str(Path(runtime_directory) / LOCAL_SOCKET)}
    if (os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "2"):
        raise RuntimeError("Two systemd-activated RollCall sockets required")
    names = os.environ.get("LISTEN_FDNAMES", "").split(":")
    if len(names) != 2 or set(names) != set(expected):
        raise RuntimeError("Named socket activation required")
    listeners = {}
    try:
        for index, name in enumerate(names, 3):
            listener = socket.socket(fileno=index)
            listeners[name] = listener
            if (listener.family != socket.AF_UNIX or listener.type != socket.SOCK_STREAM
                    or listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN) != 1
                    or listener.getsockname() != expected[name]):
                raise RuntimeError("Unexpected activated listener")
            os.set_inheritable(index, False)
        for name in ("LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"):
            os.environ.pop(name, None)
        return listeners["proxy"], listeners["local"]
    except BaseException:
        for listener in listeners.values():
            listener.close()
        raise


def main():
    parser = argparse.ArgumentParser(description="RollCall repository service (systemd socket activated)")
    parser.add_argument("--config", default="/etc/rollcall/server.conf")
    parser.add_argument("--audience", required=True)
    parser.add_argument("--proxy-uid", required=True, type=int)
    args = parser.parse_args()
    wire.https_origin(args.audience)
    uid(args.proxy_uid)
    config = load_server_config(args.config)
    logging.basicConfig(level=config.log_level)
    if os.geteuid() == 0 or args.proxy_uid in (0, os.geteuid()):
        raise RuntimeError("Separate unprivileged service and proxy identities required")
    proxy, local = activated_listeners(config.runtime_directory)
    with proxy, local:
        repository = Repository(config.data_directory)
        repository.initialize()
        authority = CentralAuthority(repository, args.audience,
                                     authorizer=BoundedAuthorizer(config, timeout=config.nss_timeout_seconds),
                                     enrollment_authenticator=EnrollmentAuthenticator(config.runtime_directory)
                                     if config.api_enrollment else None)
        service = Service(API(authority), args.proxy_uid, remote_workers=config.remote_workers,
                          local_workers=config.local_workers, timeout=config.request_timeout_seconds)
        service.serve(proxy, local)


if __name__ == "__main__":
    main()
