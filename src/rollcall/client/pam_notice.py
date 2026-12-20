# SPDX-License-Identifier: AGPL-3.0-only
"""Separate PAM-only login query and identity-bound, one-use notice delivery."""
import logging
from collections import Counter
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time

from rollcall.client.https import authenticated_call
from rollcall.client.graphical_session import verify_session
from rollcall.client.query_helper import QueryListener, resolve_uid
from rollcall.common import wire
from rollcall.common.auth_protocol import AuthenticationError, UserIdentity, identifier
from rollcall.common.cli_output import validate_view, safe, idle, timestamp
from rollcall.common.local_identity import peer_credentials, SystemNSS, matched_account
from rollcall.common.models import AttestedQuery, QuerySpec

LOG = logging.getLogger(__name__)
LOGIN_SOCKET = "pam-login.sock"
NOTICE_SOCKET = "pam-notice.sock"
TOKEN_ENV = "ROLLCALL_LOGIN_TOKEN"
GRAPHICAL_ENV = "ROLLCALL_GRAPHICAL_TOKEN"
GRAPHICAL_FLAG = 0x8000
UNAVAILABLE = "RollCall: session information unavailable."
TOKEN_BYTES = 32
NOTICE_TTL = 60
MAX_NOTICES = 128
MAX_ROWS = 20
HEADER = struct.Struct("!HI")
CLAIM_TIMEOUT = .5


def valid_token(token):
    return (type(token) is str and len(token) == TOKEN_BYTES * 2
            and all(c in "0123456789abcdef" for c in token))


def resolve_name(name, deadline):
    identifier(name, maximum=256)
    try:
        child = subprocess.run([sys.executable, "-m", "rollcall.client.pam_notice"],
                               input=wire.encode({"username": name}, maximum=4096),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=min(1, deadline.remaining()), check=True)
        owner = wire.construct(UserIdentity, wire.decode(child.stdout, maximum=4096))
        if owner.username != name:
            raise AuthenticationError("PAM name mismatch")
        return owner
    except (OSError, ValueError, subprocess.SubprocessError):
        raise AuthenticationError("Cannot verify PAM identity") from None


def _worker():
    request = wire.object_fields(wire.decode(sys.stdin.buffer.read(4097), maximum=4096),
                                 ("username",))
    name = identifier(request["username"], maximum=256)
    nss = SystemNSS()
    owner = UserIdentity(name, nss.user_by_name(name).pw_uid)
    matched_account(nss, owner)
    sys.stdout.buffer.write(wire.encode(wire.normalized(owner)))


class NoticeStore:
    """Bounded ephemeral memory; tokens are not identity or network credentials."""
    def __init__(self, clock=time.monotonic):
        self.clock = clock
        self.lock = threading.Lock()
        self.items = {}

    def _purge(self, now):
        for token in list(self.items):
            if self.items[token][0] <= now:
                del self.items[token]

    def issue(self, owner, text, *, graphical_session=None, modal=False):
        with self.lock:
            now = self.clock()
            self._purge(now)
            if len(self.items) >= MAX_NOTICES:
                return None
            token = secrets.token_hex(TOKEN_BYTES)
            if token in self.items:
                return None
            self.items[token] = (now + NOTICE_TTL, owner, text, graphical_session, modal)
            return token

    def claim(self, token, owner, *, graphical_session=None):
        with self.lock:
            self._purge(self.clock())
            item = self.items.get(token)
            if item is None or item[1] != owner or item[3] != graphical_session:
                return None
            del self.items[token]
            return item[2] if graphical_session is None else {"text": item[2], "dialog_modal": item[4]}


def render_notice(result, owner):
    hosts, sessions = validate_view(result)
    if (result["scope"] != "own_visible_hosts"
            or any((row.username, row.uid) != (owner.username, owner.uid)
                   for row, _ in sessions)):
        raise AuthenticationError("Unexpected login query scope")
    lines = [f"RollCall: your known sessions (coverage limited; as of {timestamp(result['as_of_us'])})."]
    if not sessions:
        lines.append("No known matching sessions.")
    else:
        # Retain the current session unless reliably identified; no guessed
        # exclusion based on tty, username or untrusted session variables.
        labels = Counter(h["hostname"] or h["fqdn"] or h["host_id"] for h in hosts.values())
        ids = Counter((row.key.host_id, row.key.session_id) for row, _ in sessions)
        for row, freshness in sessions[:MAX_ROWS]:
            host = hosts[row.key.host_id]
            raw_label = host["hostname"] or host["fqdn"] or row.key.host_id
            label = safe(raw_label)[:80]
            if labels[raw_label] > 1:
                label += " [" + safe(row.key.host_id) + "]"
            sid = safe(row.key.session_id)[:80]
            if ids[row.key.host_id, row.key.session_id] > 1:
                sid += " [" + safe(row.key.boot_id) + "]"
            fields = [label, sid, safe(row.login_service),
                      safe(row.os_state), "idle=" + idle(row, result["as_of_us"]),
                      freshness, safe(row.remote_host or row.remote_address or row.terminal or row.display)]
            lines.append(" | ".join(field[:128] for field in fields))
        if len(sessions) > MAX_ROWS:
            lines.append(f"{len(sessions) - MAX_ROWS} more known sessions; use rollcall list.")
        lines.append("Current login may be included.")
    return "\n".join(lines)


def login_query(config, identity, owner, deadline, *, call=authenticated_call):
    remaining = deadline.remaining()
    if remaining < .001:
        raise wire.DeadlineExceeded("Login query deadline")
    result = call(origin=config.repository_origin, key_path=config.key_path,
                  ca_file=config.ca_file, host_id=identity.host_id, boot_id=identity.boot_id,
                  machine_derivative=identity.machine_derivative, purpose="read",
                  body=wire.normalized(AttestedQuery(owner, QuerySpec(view="list"))),
                  timeout=remaining, connection_timeout=min(config.connection_timeout_seconds, remaining))
    return render_notice(result, owner)


def serve_login(connection, config, identity, store, deadline, *, resolve=resolve_name, call=authenticated_call, session=verify_session):
    """Fixed binary request: length (u16, high bit graphical), remaining ms (u32), UTF-8 PAM_USER.

    Only a locally authenticated root peer can assert a PAM name. The name
    must be verified through NSS in both directions before signing a query.
    Return a fixed-size opaque token; never return identity or session data
    to the native PAM bridge.
    """
    with connection:
        try:
            peer = peer_credentials(connection)
            if peer.uid != 0:
                return
            size, milliseconds = HEADER.unpack(wire._read_exact(connection, HEADER.size, deadline))
            graphical = bool(size & GRAPHICAL_FLAG)
            size &= ~GRAPHICAL_FLAG
            if not 1 <= size <= 256 or not 1 <= milliseconds <= 60000:
                return
            username = wire._read_exact(connection, size, deadline).decode("utf-8")
            identifier(username, maximum=256)
            deadline.end = min(deadline.end, time.monotonic() + milliseconds / 1000)
            owner = resolve(username, deadline)
            if type(owner) is not UserIdentity or owner.username != username:
                return
            graphical_session = None
            if graphical:
                graphical_session = session(peer.pid, owner.uid, deadline)
                if graphical_session is None or owner.uid == 0:
                    return
            try:
                text = login_query(config, identity, owner, deadline, call=call)
            except (ValueError, OSError, RuntimeError, KeyError, TypeError):
                text = UNAVAILABLE
            deadline.remaining()
            token = store.issue(owner, text, graphical_session=graphical_session,
                                modal=config.dialog_modal if graphical else False)
            if token is not None:
                connection.settimeout(deadline.remaining())
                connection.sendall(token.encode("ascii"))
        except (ValueError, OSError, TimeoutError, RuntimeError):
            return


def serve_claim(connection, store, deadline, *, resolve=resolve_uid, session=verify_session):
    with connection:
        try:
            request = wire.object_fields(wire.receive_frame(connection, deadline, maximum=4096),
                                         ("version", "operation", "body"))
            body = wire.object_fields(request["body"], ("token",))
            if (type(request["version"]) is not int or request["version"] != 1
                    or request["operation"] not in ("notice", "graphical-notice") or not valid_token(body["token"])):
                return
            peer = peer_credentials(connection)
            user = peer.uid
            owner = resolve(user, deadline)
            if type(owner) is not UserIdentity or owner.uid != user:
                return
            graphical_session = None
            if request["operation"] == "graphical-notice":
                graphical_session = session(peer.pid, owner.uid, deadline)
                if graphical_session is None or user == 0:
                    return
            text = store.claim(body["token"], owner, graphical_session=graphical_session)
            if text is None:
                return
            wire.send_frame(connection, {"status": 200, "body": wire.success({"text": text} if graphical_session is None else text)}, deadline)
        except (ValueError, OSError, RuntimeError):
            return


class PamNoticeListener(QueryListener):
    """Independent two-slot listeners: private root login and user claim."""
    def __init__(self, config, identity, store, *, claim=False):
        super().__init__(config, identity)
        self.store, self.claim = store, claim
        self.path = config.runtime_directory / (NOTICE_SOCKET if claim else LOGIN_SOCKET)
        self.socket_mode = 0o666 if claim else 0o600
        self.thread_name = "rollcall-notice-claim" if claim else "rollcall-pam-login"

    def request_deadline(self):
        return wire.Deadline(min(self.config.display_deadline_seconds,
                                 CLAIM_TIMEOUT if self.claim else 60))

    def serve(self, connection, deadline):
        if self.claim:
            serve_claim(connection, self.store, deadline)
        else:
            serve_login(connection, self.config, self.identity, self.store, deadline)

    def __enter__(self):
        try:
            return super().__enter__()
        except (OSError, ValueError, RuntimeError):
            LOG.warning("PAM notice listener unavailable")
            return self

    def __exit__(self, *_):
        try:
            super().__exit__(*_)
        except OSError:
            self.bound = False
            LOG.warning("PAM notice socket cleanup unavailable")


if __name__ == "__main__":
    _worker()
