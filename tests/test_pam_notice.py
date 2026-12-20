# SPDX-License-Identifier: AGPL-3.0-only
"""Authenticated PAM notification intake, delivery and native deadline guards."""
import ctypes
import io
import os
from pathlib import Path
import shutil
import socket
import subprocess
import threading
import time
import unittest
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from rollcall.client import login_notice, graphical_notice, gtk_notice, graphical_session
from rollcall.client.config import ClientConfig
from rollcall.client.host_identity import HostIdentity
from rollcall.client.pam_notice import (
    HEADER, GRAPHICAL_FLAG, GRAPHICAL_ENV, NoticeStore, PamNoticeListener, TOKEN_ENV, UNAVAILABLE,
    MAX_NOTICES, NOTICE_TTL, render_notice, serve_login, serve_claim,
)
from rollcall.common import wire
from rollcall.common.auth_protocol import UserIdentity, AuthenticationError
from rollcall.common.local_identity import PeerCredentials
from rollcall.common.models import SessionRecord, SessionKey
from test_authentication import AUDIENCE, MACHINE_A, fresh_id

OWNER = UserIdentity("fixture", 1000)


def projection(owner=OWNER, *, scope="own_visible_hosts"):
    host, boot = fresh_id(), fresh_id()
    row = SessionRecord(SessionKey(host, boot, "1"), owner.username, owner.uid,
                        10, 10, login_service="sshd", os_state="closing",
                        idle_hint=True, idle_since_us=1)
    return {"as_of_us": 10, "scope": scope, "coverage": "limited",
            "hosts": [{"host_id": host, "hostname": "host\x1b", "fqdn": None,
                       "boot_id": boot, "status": "stale", "last_report_us": 10,
                       "last_complete_inventory_us": 10, "matched_sessions": 1}],
            "sessions": [{"session": wire.normalized(row), "freshness": "unverified"}]}


class NoticeTests(unittest.TestCase):
    def setUp(self):
        self.config = ClientConfig(repository_origin=AUDIENCE, key_path=Path("/fixture"))
        self.identity = HostIdentity(fresh_id(), fresh_id(), MACHINE_A)
        self.store = NoticeStore()

    def issue(self, *, peer=0, username=b"fixture", resolve=None, call=None, ms=1000, graphical=False, session=None):
        resolve = resolve or Mock(return_value=OWNER)
        call = call or Mock(return_value=projection())
        client, server = socket.socketpair()
        with patch("rollcall.client.pam_notice.peer_credentials",
                   return_value=PeerCredentials(42, peer, 0)):
            thread = threading.Thread(target=serve_login, args=(server, self.config,
                self.identity, self.store, wire.Deadline(1)),
                kwargs={"resolve": resolve, "call": call, "session": Mock(return_value=session)})
            with client:
                client.settimeout(2)
                client.sendall(HEADER.pack(len(username) | (GRAPHICAL_FLAG if graphical else 0), ms) + username)
                thread.start()
                data = bytearray()
                while True:
                    try:
                        part = client.recv(128)
                    except ConnectionResetError:
                        break
                    if not part:
                        break
                    data.extend(part)
            thread.join(2)
            self.assertFalse(thread.is_alive())
        return data.decode(), resolve, call

    def claim(self, token, owner, *, graphical=False, session=None):
        client, server = socket.socketpair()
        with patch("rollcall.client.pam_notice.peer_credentials",
                   return_value=PeerCredentials(42, owner.uid, 0)):
            thread = threading.Thread(target=serve_claim, args=(server, self.store, wire.Deadline(1)),
                                      kwargs={"resolve": lambda *_: owner, "session": Mock(return_value=session)})
            thread.start()
            with client:
                wire.send_frame(client, {"version":1, "operation":"graphical-notice" if graphical else "notice", "body":{"token":token}},
                                wire.Deadline(1))
                try:
                    result = wire.result_of(wire.receive_frame(client, wire.Deadline(1)))
                except (ValueError, OSError):
                    result = None
            thread.join(2)
            self.assertFalse(thread.is_alive())
        return result

    def test_fixed_own_query_and_single_use_token_bound_to_pair(self):
        token, resolve, call = self.issue()
        self.assertEqual(len(token), 64)
        query = wire.attested_query(call.call_args.kwargs["body"])
        self.assertEqual(query.identity, OWNER)
        self.assertFalse(query.query.all_sessions)
        self.assertEqual(query.query.view, "list")
        self.assertLessEqual(call.call_args.kwargs["timeout"], 1)
        self.assertIsNone(self.claim(token, UserIdentity("fixture", 1234)))
        self.assertIsNone(self.claim(token, UserIdentity("other", 1000)))
        text = self.claim(token, OWNER)["text"]
        self.assertIn("closing", text)
        self.assertIn("unverified", text)
        self.assertIn("idle=", text)
        self.assertNotIn("\x1b", text)
        self.assertIsNone(self.claim(token, OWNER))

    def test_graphical_requires_same_os_session_and_channel(self):
        sid = ("session-a", 200, ("bus", ":1.2"))
        token, _, call = self.issue(graphical=True)
        self.assertEqual(token, "")
        call.assert_not_called()
        for modal in (False, True):
            from dataclasses import replace
            self.config = replace(self.config, dialog_modal=modal)
            token, _, _ = self.issue(graphical=True, session=sid)
            self.assertEqual(len(token), 64)
            self.assertIsNone(self.claim(token, OWNER))
            self.assertIsNone(self.claim(token, OWNER, graphical=True))
            self.assertIsNone(self.claim(token, OWNER, graphical=True, session=("session-b", 200, ("bus", ":1.2"))))
            self.assertIsNone(self.claim(token, OWNER, graphical=True, session=("session-a", 201, ("bus", ":1.2"))))
            self.assertIsNone(self.claim(token, UserIdentity("other", 1000), graphical=True, session=sid))
            result = self.claim(token, OWNER, graphical=True, session=sid)
            self.assertIn("closing", result["text"])
            self.assertIs(result["dialog_modal"], modal)
            self.assertIsNone(self.claim(token, OWNER, graphical=True, session=sid))
        token, _, _ = self.issue()
        self.assertIsNone(self.claim(token, OWNER, graphical=True, session=sid))
        self.assertIsNotNone(self.claim(token, OWNER))

    def test_graphical_helper_bounded_and_no_data_in_arguments(self):
        for modal in (False, True):
            call = Mock(return_value={"text":"private fixture", "dialog_modal":modal})
            run = Mock(side_effect=subprocess.TimeoutExpired("fixture", 120))
            env = {GRAPHICAL_ENV:"a"*64, "WAYLAND_DISPLAY":"fixture"}
            graphical_notice.main([], call=call, run=run, environ=env, uid=lambda:1000, euid=lambda:1000)
            self.assertNotIn(GRAPHICAL_ENV, env)
            self.assertEqual(call.call_args.args[1], "graphical-notice")
            args, kwargs = run.call_args
            self.assertNotIn("private fixture", str(args))
            self.assertEqual(wire.decode(kwargs["input"]), call.return_value)
            self.assertEqual(kwargs["timeout"], 120)
        for env, uid in (({"DISPLAY":"fixture"},1000), ({GRAPHICAL_ENV:"a"*64},1000),
                         ({GRAPHICAL_ENV:"a"*64,"DISPLAY":"fixture"},0)):
            call = Mock()
            graphical_notice.main([], call=call, run=Mock(), environ=env, uid=lambda:uid,euid=lambda:uid)
            call.assert_not_called()
        for result in ({"text":"\x1b", "dialog_modal":False}, {"text":"safe","dialog_modal":1},
                       {"text":"safe"}):
            run = Mock()
            graphical_notice.main([], call=Mock(return_value=result), run=run,
                environ={GRAPHICAL_ENV:"a"*64,"DISPLAY":"fixture"},uid=lambda:1000,euid=lambda:1000)
            run.assert_not_called()

    def test_session_worker_validates_and_times_out(self):
        with patch("rollcall.client.graphical_session.subprocess.run") as run:
            run.return_value.stdout = wire.encode({"session":"session-a","start":10,"epoch":["bus",":1.2"]})
            self.assertEqual(graphical_session.verify_session(42,1000,wire.Deadline(.5)),
                             ("session-a",10,("bus",":1.2")))
            self.assertLessEqual(run.call_args.kwargs["timeout"], .5)
            run.side_effect = subprocess.TimeoutExpired("fixture", .5)
            self.assertIsNone(graphical_session.verify_session(42,1000,wire.Deadline(.5)))

    def test_session_lookup_requires_authoritative_properties_and_stability(self):
        from rollcall.client.sd_bus import ListedSession
        from unittest.mock import MagicMock
        props = {"Id":"s1","User":(1000,"/fixture"),"Timestamp":10,"Service":"gdm-password",
                 "Class":"user","Type":"wayland","State":"active"}
        bus = MagicMock()
        bus.__enter__.return_value = bus
        bus.epoch.return_value = ("bus",":1.2")
        bus.list_sessions.return_value = [ListedSession("s1",1000,"fixture","seat","/fixture")]
        bus.properties.return_value = props
        factory = Mock(return_value=bus)
        lookup = graphical_session._lookup
        self.assertEqual(lookup(42,1000,pid_session=lambda _:"s1",bus_factory=factory),
                         {"session":"s1","start":10,"epoch":["bus",":1.2"]})
        for bad in ({"Class":"greeter"}, {"Service":"sshd"}, {"Type":"tty"}, {"State":"closing"},
                    {"Timestamp":0}, {"User":(1001,"/fixture")}):
            bus.properties.return_value = dict(props, **bad)
            self.assertIsNone(lookup(42,1000,pid_session=lambda _:"s1",bus_factory=factory))
        bus.properties.return_value = props
        self.assertIsNone(lookup(42,1000,pid_session=Mock(side_effect=["s1","s2"]),bus_factory=factory))
        bus.epoch.side_effect = [("bus",":1.2"),("bus",":1.3")]
        self.assertIsNone(lookup(42,1000,pid_session=lambda _:"s1",bus_factory=factory))

    def test_gtk_respects_modality_and_plain_text(self):
        gtk, gobject = Mock(), Mock()
        for modal in (False, True):
            gtk_notice.show({"text":"<fixture>", "dialog_modal":modal},
                load=lambda name: gtk if name == "libgtk-3.so.0" else gobject)
            self.assertEqual(gtk.gtk_window_set_modal.call_args.args[1], int(modal))
            self.assertEqual(gtk.gtk_text_buffer_set_text.call_args.args[1:], (b"<fixture>",9))
            gtk.gtk_dialog_run.assert_not_called()
        gtk.gtk_main.assert_called()

    def test_nonroot_malformed_and_mismatch_never_sign(self):
        for options in ({"peer":1000}, {"username":b"\x00"}, {"ms":0},
                        {"resolve":Mock(return_value=UserIdentity("other", 1000))}):
            token, _, call = self.issue(**options)
            self.assertEqual(token, "")
            call.assert_not_called()

    def test_query_failure_returns_explicit_unavailable(self):
        token, _, _ = self.issue(call=Mock(side_effect=wire.RemoteError(503)))
        self.assertEqual(self.claim(token, OWNER)["text"], UNAVAILABLE)
        for result in (projection(UserIdentity("other", 1000)), projection(scope="all_enrolled")):
            with self.assertRaises(AuthenticationError):
                render_notice(result, OWNER)

    def test_store_expiry_and_capacity(self):
        clock = Mock(return_value=0)
        store = NoticeStore(clock)
        tokens = [store.issue(OWNER, "notice") for _ in range(MAX_NOTICES)]
        self.assertEqual(len(set(tokens)), MAX_NOTICES)
        self.assertIsNone(store.issue(OWNER, "extra"))
        clock.return_value = NOTICE_TTL
        self.assertIsNone(store.claim(tokens[0], OWNER))
        self.assertIsNotNone(store.issue(OWNER, "new"))

    def test_independent_listener_slots(self):
        root = PamNoticeListener(self.config, self.identity, self.store)
        claims = PamNoticeListener(self.config, self.identity, self.store, claim=True)
        self.assertEqual(root.socket_mode, 0o600)
        self.assertEqual(claims.socket_mode, 0o666)
        for listener in (root, claims):
            listener.pool = Mock()
            self.assertTrue(listener._dispatch(Mock()))
            self.assertTrue(listener._dispatch(Mock()))
            extra = Mock()
            self.assertFalse(listener._dispatch(extra))
            extra.close.assert_called_once()

    def test_terminal_helper_is_silent_without_interactive_tty_and_escapes_bad_response(self):
        for tty in (False, True):
            out = io.StringIO()
            out.isatty = lambda: tty
            stdin = Mock()
            stdin.isatty.return_value = tty
            environ = {TOKEN_ENV:"a"*64}
            call = Mock(return_value={"text":"hello"})
            self.assertEqual(login_notice.main([], call=call, stdin=stdin, out=out, environ=environ), 0)
            self.assertNotIn(TOKEN_ENV, environ)
            self.assertEqual(out.getvalue(), "hello\n" if tty else "")
            if not tty:
                call.assert_not_called()
        out = io.StringIO()
        out.isatty = lambda: True
        login_notice.main([], call=Mock(return_value={"text":"\x1b[2J"}), stdin=stdin,
                          out=out, environ={TOKEN_ENV:"a"*64})
        self.assertEqual(out.getvalue(), UNAVAILABLE + "\n")


@unittest.skipUnless(shutil.which("cc"), "C compiler unavailable")
class NativeNoticeTests(unittest.TestCase):
    def test_native_token_only_silent_mode_peer_check_and_timeout(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            include = base / "security"
            include.mkdir()
            header = """
#define PAM_SUCCESS 0
#define PAM_SILENT 32768
#define PAM_SERVICE 1
#define PAM_USER 2
typedef struct pam_handle pam_handle_t;
int pam_get_item(const pam_handle_t *, int, const void **);
int pam_putenv(pam_handle_t *, const char *);
"""
            (include / "pam_modules.h").write_text(header)
            (include / "pam_appl.h").write_text("")
            (base / "fixture.c").write_text(r"""
#define _GNU_SOURCE
#include <string.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
#include "security/pam_modules.h"
static char value[128];
static int privileged_peer=1, endpoint=-1;
static const char *service="sshd";
void set_service(const char *name) { service=name; }
void set_endpoint(int fd) { endpoint=fd; }
int fixture_socket(int domain,int type,int protocol) {
    (void)domain; (void)type; (void)protocol; return dup(endpoint);
}
int fixture_connect(int fd,const struct sockaddr *address,socklen_t len) {
    (void)fd; (void)address; (void)len; return 0;
}
uid_t fixture_uid(void) { return 0; }
void reset(int peer) { privileged_peer=peer; value[0]=0; }
const char *environment(void) { return value; }
int pam_get_item(const pam_handle_t *p,int kind,const void **item) {
    (void)p;
    *item = kind == PAM_SERVICE ? service : "fixture";
    return PAM_SUCCESS;
}
int pam_putenv(pam_handle_t *p,const char *str) {
    (void)p; strncpy(value,str,sizeof(value)-1); return PAM_SUCCESS;
}
int fixture_getsockopt(int fd,int level,int option,void *data,socklen_t *len) {
    if (option == SO_PEERCRED) {
        struct ucred *peer = data;
        peer->pid=42; peer->uid=privileged_peer?0:1000; peer->gid=0;
        *len=sizeof(*peer);
        return 0;
    }
    return getsockopt(fd,level,option,data,len);
}
""")
            source = Path(__file__).resolve().parents[1] / "pam/pam_notice.c"
            library = base / "notice.so"
            # Compile separately so fixture's real getsockopt is not macro-replaced.
            subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-fPIC", "-I", tmp,
                            "-Dgetuid=fixture_uid", "-Dgeteuid=fixture_uid",
                            "-Dgetsockopt=fixture_getsockopt", "-Dsocket=fixture_socket",
                            "-Dconnect=fixture_connect", "-c", str(source),
                            "-o", str(base/"notice.o")], check=True, capture_output=True)
            subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared", "-I", tmp,
                            str(base/"notice.o"), str(base/"fixture.c"), "-o", str(library)],
                           check=True, capture_output=True)
            lib = ctypes.CDLL(str(library))
            lib.environment.restype = ctypes.c_char_p
            fn = lib.rollcall_login_notice
            fn.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
                           ctypes.POINTER(ctypes.c_char_p)]
            path = str(base/"login.sock")
            args = (ctypes.c_char_p*2)(b"notice_socket="+os.fsencode(path), b"timeout_ms=100")
            left, right = socket.socketpair()
            with left, right:
                lib.set_endpoint(left.fileno())
                def responder():
                    deadline = wire.Deadline(1)
                    size, ms = HEADER.unpack(wire._read_exact(right, HEADER.size, deadline))
                    if not ms or wire._read_exact(right, size, deadline) != b"fixture":
                        return
                    right.sendall(b"a"*64)
                thread = threading.Thread(target=responder)
                thread.start()
                lib.reset(1)
                fn(1, 0, 2, args)
                thread.join(2)
                self.assertFalse(thread.is_alive())
                self.assertEqual(lib.environment(), b"ROLLCALL_LOGIN_TOKEN="+b"a"*64)
                lib.reset(1)
                fn(1, 32768, 2, args)
                self.assertEqual(lib.environment(), b"")
            for service in (b"gdm-password", b"xrdp-sesman", b"xrdp"):
                lib.set_service(service)
                left, right = socket.socketpair()
                with left, right:
                    lib.set_endpoint(left.fileno())
                    def graphical_responder():
                        deadline = wire.Deadline(1)
                        size, ms = HEADER.unpack(wire._read_exact(right, HEADER.size, deadline))
                        if size == GRAPHICAL_FLAG | 7 and ms and wire._read_exact(right, 7, deadline) == b"fixture":
                            right.sendall(b"a"*64)
                    thread = threading.Thread(target=graphical_responder)
                    thread.start()
                    lib.reset(1)
                    fn(1, 0, 2, args)
                    thread.join(2)
                    self.assertEqual(lib.environment(), b"ROLLCALL_GRAPHICAL_TOKEN="+b"a"*64)
            lib.set_service(b"gdm-launch-environment")
            lib.reset(1)
            fn(1, 0, 2, args)
            self.assertEqual(lib.environment(), b"")
            lib.set_service(b"sshd")
            left, right = socket.socketpair()
            with left, right:
                lib.set_endpoint(left.fileno())
                lib.reset(0)
                fn(1, 0, 2, args)
                self.assertEqual(lib.environment(), b"ROLLCALL_LOGIN_TOKEN=unavailable")
                right.settimeout(.1)
                with self.assertRaises(socket.timeout):
                    right.recv(10)
            left, right = socket.socketpair()
            with left, right:
                lib.set_endpoint(left.fileno())
                lib.reset(1)
                start = time.monotonic()
                fn(1, 0, 2, args)
                self.assertLess(time.monotonic()-start, .5)
                self.assertEqual(lib.environment(), b"ROLLCALL_LOGIN_TOKEN=unavailable")
