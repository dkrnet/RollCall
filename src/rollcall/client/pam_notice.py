# SPDX-License-Identifier: AGPL-3.0-only
"""Separate PAM-only login query and identity-bound, one-use notice delivery."""
import io
import logging
import secrets
import struct
import threading
import time
from dataclasses import dataclass

from rollcall.client.https import authenticated_call
from rollcall.client.graphical_session import verify_session
from rollcall.client.query_helper import QueryListener
from rollcall.client.identity_worker import ResolvedName, resolve_name, resolve_uid
from rollcall.client.notice_protocol import (NOTICE_SOCKET, TOKEN_ENV, GRAPHICAL_ENV, UNAVAILABLE,
                                             TOKEN_BYTES, CLAIM_TIMEOUT, GRAPHICAL_CLAIM_TIMEOUT, GRAPHICAL_NSS_TIMEOUT,
                                             valid_token, unavailable,
                                             DEFAULT_TERMINAL_COLUMNS, MAX_TERMINAL_COLUMNS)
from rollcall.common import wire
from rollcall.common.auth_protocol import AuthenticationError, UserIdentity, identifier
from rollcall.common.cli_output import validate_view, render_view
from rollcall.common.local_identity import peer_credentials
from rollcall.common.models import AttestedQuery, QuerySpec

LOG = logging.getLogger(__name__)
LOGIN_SOCKET = "pam-login.sock"
GRAPHICAL_FLAG = 0x8000
NOTICE_TTL = 60
MAX_NOTICES = 128
MAX_ROWS = 20
HEADER = struct.Struct("!HI")


@dataclass(frozen=True)
class NoticeLayout:
    # Store only the two bounded, already-authorized text projections.
    wide: str
    narrow: str
    full_width: int

    def select(self, columns):
        return self.wide if self.full_width <= columns else self.narrow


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

    def claim(self, token, owner, *, graphical_session=None, columns=DEFAULT_TERMINAL_COLUMNS):
        with self.lock:
            self._purge(self.clock())
            item = self.items.get(token)
            if item is None or item[1] != owner or item[3] != graphical_session:
                if graphical_session is not None:
                    if item is None:
                        LOG.info("PAM graphical claim: token unknown, expired or consumed")
                    elif item[1] != owner:
                        LOG.info("PAM graphical claim: token identity mismatch")
                    else:
                        LOG.info("PAM graphical claim: token session or channel mismatch")
                return None
            del self.items[token]
            if graphical_session is None:
                return item[2].select(columns) if isinstance(item[2], NoticeLayout) else item[2]
            return {"text": item[2], "dialog_modal": item[4]}


def _render_notice(result, owner, *, width, include_origin=None, originless_out=None):
    _, sessions = validate_view(result)
    if (result["scope"] != "own_visible_hosts"
            or any((row.username, row.uid) != (owner.username, owner.uid)
                   for row, _ in sessions)):
        raise AuthenticationError("Unexpected login query scope")
    # Same table as the ordinary CLI, bounded to keep login messages concise.
    out = io.StringIO()
    def emit(line):
        print(line, file=out)
        if originless_out is not None:
            print(line, file=originless_out)

    full_width = render_view(result, "list", verbose=False, out=out, max_rows=MAX_ROWS,
                             max_cell=80, width=width, include_origin=include_origin,
                             originless_out=originless_out)
    if sessions:
        emit("Current login may be included.")
    return out.getvalue().rstrip("\n"), full_width or 0


def render_notice(result, owner, *, width=DEFAULT_TERMINAL_COLUMNS, include_origin=None):
    return _render_notice(result, owner, width=width, include_origin=include_origin)[0]


def render_notice_layout(result, owner):
    # The terminal is not available to the root reporter. Render both bounded
    # layouts from the same authorized result; the claim selects exactly one.
    narrow = io.StringIO()
    wide, full_width = _render_notice(result, owner, width=DEFAULT_TERMINAL_COLUMNS,
                                      include_origin=True, originless_out=narrow)
    return NoticeLayout(wide, narrow.getvalue().rstrip("\n"), full_width)


def login_query(config, identity, owner, deadline, *, call=authenticated_call,
                terminal_layout=False, graphical=False):
    # Leave a small part of the same deadline for rendering and returning the token.
    remaining = deadline.remaining() - .025
    if remaining < .001:
        raise wire.DeadlineExceeded("Login query deadline")
    result = call(origin=config.repository_origin, key_path=config.key_path,
                  ca_file=config.ca_file, host_id=identity.host_id, boot_id=identity.boot_id,
                  machine_derivative=identity.machine_derivative, purpose="read",
                  body=wire.normalized(AttestedQuery(owner, QuerySpec(view="list"))),
                  timeout=remaining, connection_timeout=min(config.connection_timeout_seconds, remaining))
    if terminal_layout:
        return render_notice_layout(result, owner)
    return render_notice(result, owner, include_origin=True if graphical else None)


def serve_login(connection, config, identity, store, deadline, *, resolve=resolve_name, call=authenticated_call, session=verify_session):
    """Fixed binary request: length (u16, high bit graphical), remaining ms (u32), UTF-8 PAM_USER.

    Only a locally authenticated root peer can assert a PAM name. The name
    must be verified through NSS in both directions before signing a query.
    Return a fixed-size opaque token; never return identity or session data
    to the native PAM bridge.
    """
    with connection:
        stage = "PAM intake"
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
            stage = "PAM identity"
            verified = resolve(username, deadline)
            if (type(verified) is not ResolvedName or verified.requested != username
                    or type(verified.owner) is not UserIdentity):
                LOG.info("PAM notice: identity verification failed")
                return
            owner = verified.owner
            graphical_session = None
            if graphical:
                stage = "graphical session correlation"
                graphical_session = session(peer.pid, owner.uid, deadline)
                if graphical_session is None or owner.uid == 0:
                    LOG.info("PAM notice: graphical session correlation unavailable")
                    return
            stage = "repository query"
            try:
                text = login_query(config, identity, owner, deadline, call=call,
                                   terminal_layout=not graphical, graphical=graphical)
            except TimeoutError:
                LOG.info("PAM notice: repository query deadline")
                text = unavailable("repository query deadline")
            except wire.RemoteError as exc:
                reason = "repository query deadline" if exc.status == 408 else "repository query unavailable"
                LOG.info("PAM notice: %s", reason)
                text = unavailable(reason)
            except (ValueError, OSError, RuntimeError, KeyError, TypeError):
                LOG.info("PAM notice: repository response or validation failed")
                text = unavailable("repository response or validation")
            stage = "token handoff"
            deadline.remaining()
            token = store.issue(owner, text, graphical_session=graphical_session,
                                modal=config.dialog_modal if graphical else False)
            if token is not None:
                connection.settimeout(deadline.remaining())
                connection.sendall(token.encode("ascii"))
                LOG.info("PAM notice: issued (graphical)" if graphical else "PAM notice: issued")
            else:
                LOG.info("PAM notice: capacity unavailable")
        except TimeoutError:
            LOG.info("PAM notice: %s deadline", stage)
            return
        except (ValueError, OSError, RuntimeError):
            LOG.info("PAM notice: %s failed", stage)
            return


def serve_claim(connection, store, deadline, *, graphical_deadline=None,
                resolve=None, session=None):
    with connection:
        graphical = False
        stage = "intake"
        try:
            request = wire.object_fields(wire.receive_frame(connection, deadline, maximum=4096),
                                         ("version", "operation", "body"))
            if (type(request["version"]) is not int or request["version"] != 1
                    or request["operation"] not in ("notice", "graphical-notice")):
                return
            graphical = request["operation"] == "graphical-notice"
            if graphical:
                LOG.info("PAM graphical claim: received")
            body = request["body"]
            columns = DEFAULT_TERMINAL_COLUMNS
            if request["operation"] == "notice" and type(body) is dict and "columns" in body:
                body = wire.object_fields(body, ("token", "columns"))
                columns = body["columns"]
                if type(columns) is not int or not 1 <= columns <= MAX_TERMINAL_COLUMNS:
                    return
            else:
                body = wire.object_fields(body, ("token",))
            if not valid_token(body["token"]):
                if graphical:
                    LOG.info("PAM graphical claim: invalid token")
                return
            # Only a well-formed graphical request gets the asynchronous budget.
            # The frame intake and terminal path retain their original deadline.
            deadline.remaining()
            if graphical and graphical_deadline is not None:
                deadline = graphical_deadline
            stage = "peer identity"
            peer = peer_credentials(connection)
            user = peer.uid
            if resolve is None:
                # Only the asynchronous path permits a longer NSS worker call.
                # The absolute claim deadline remains the outer bound.
                owner = resolve_uid(user, deadline, worker_timeout=GRAPHICAL_NSS_TIMEOUT if graphical else 1)
            else:
                owner = resolve(user, deadline)
            if type(owner) is not UserIdentity or owner.uid != user:
                if graphical:
                    LOG.info("PAM graphical claim: identity verification failed")
                return
            graphical_session = None
            if graphical:
                stage = "session correlation"
                # Issuance still uses direct session verification; only a
                # graphical claimant may use the owner-approved fallback.
                if session is None:
                    graphical_session = verify_session(peer.pid, owner.uid, deadline, allow_user_manager=True)
                else:
                    graphical_session = session(peer.pid, owner.uid, deadline)
                if graphical_session is None or user == 0:
                    LOG.info("PAM graphical claim: session correlation unavailable")
                    return
            stage = "token redemption"
            text = store.claim(body["token"], owner, graphical_session=graphical_session, columns=columns)
            if text is None:
                return
            stage = "reply delivery"
            wire.send_frame(connection, {"status": 200, "body": wire.success({"text": text} if graphical_session is None else text)}, deadline)
            if graphical:
                LOG.info("PAM graphical claim: delivered")
        except TimeoutError:
            if graphical:
                LOG.info("PAM graphical claim: %s deadline", stage)
        except (ValueError, OSError, RuntimeError):
            if graphical:
                LOG.info("PAM graphical claim: %s failed", stage)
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
            graphical_deadline = wire.Deadline(GRAPHICAL_CLAIM_TIMEOUT)
            # Both deadlines begin at acceptance, not after parsing the request.
            graphical_deadline.end = deadline.end - min(
                self.config.display_deadline_seconds, CLAIM_TIMEOUT) + GRAPHICAL_CLAIM_TIMEOUT
            serve_claim(connection, self.store, deadline, graphical_deadline=graphical_deadline)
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
