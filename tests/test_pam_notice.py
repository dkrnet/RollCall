# SPDX-License-Identifier: AGPL-3.0-only
"""Authenticated PAM notification intake, delivery and native deadline guards."""
import ctypes
import errno
from dataclasses import replace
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
from unittest.mock import MagicMock, Mock, patch

from rollcall.client import login_notice, graphical_notice, gtk_notice, graphical_session
from rollcall.client.identity_worker import ResolvedName, canonical_name, resolve_uid
from rollcall.client.notice_protocol import CLAIM_TIMEOUT, GRAPHICAL_CLAIM_TIMEOUT, GRAPHICAL_NSS_TIMEOUT, unavailable
from rollcall.client.config import ClientConfig
from rollcall.client.host_identity import HostIdentity
from rollcall.client.pam_notice import (
    HEADER, GRAPHICAL_FLAG, GRAPHICAL_ENV, NoticeStore, PamNoticeListener, TOKEN_ENV, UNAVAILABLE,
    MAX_NOTICES, NOTICE_TTL, render_notice, render_notice_layout, serve_login, serve_claim,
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
        home = TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.notice_home = home.name

    def issue(self, *, peer=0, username=b"fixture", resolve=None, call=None, ms=1000, graphical=False, session=None):
        resolve = resolve or Mock(return_value=ResolvedName(username.decode("utf-8", errors="replace"), OWNER))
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

    def claim(self, token, owner, *, graphical=False, session=None, columns=None):
        client, server = socket.socketpair()
        with patch("rollcall.client.pam_notice.peer_credentials",
                   return_value=PeerCredentials(42, owner.uid, 0)):
            thread = threading.Thread(target=serve_claim, args=(server, self.store, wire.Deadline(1)),
                                      kwargs={"resolve": lambda *_: owner, "session": Mock(return_value=session)})
            thread.start()
            with client:
                body = {"token":token}
                if columns is not None:
                    body["columns"] = columns
                wire.send_frame(client, {"version":1, "operation":"graphical-notice" if graphical else "notice", "body":body},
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
        self.assertIn("sshd", text)
        self.assertNotIn("closing", text)
        self.assertIn("unverified", text)
        self.assertIn("IDLE", text)
        self.assertNotIn("\x1b", text)
        self.assertIsNone(self.claim(token, OWNER))

    def test_pam_alias_requires_nss_canonical_roundtrip(self):
        from types import SimpleNamespace
        canonical = SimpleNamespace(pw_name="fixture@example.test", pw_uid=1000, pw_gid=100)
        nss = Mock()
        nss.user_by_name.return_value = canonical
        nss.user_by_uid.return_value = canonical
        verified = canonical_name("fixture", nss)
        self.assertEqual(verified, ResolvedName("fixture", UserIdentity("fixture@example.test", 1000)))
        # Only the verified canonical identity reaches the signed query.
        token, _, call = self.issue(resolve=Mock(return_value=verified),
                                    call=Mock(return_value=projection(verified.owner)))
        self.assertEqual(wire.attested_query(call.call_args.kwargs["body"]).identity, verified.owner)
        self.assertIsNone(self.claim(token, OWNER))
        self.assertIsNotNone(self.claim(token, verified.owner))
        nss.user_by_uid.return_value = SimpleNamespace(pw_name="other", pw_uid=1000, pw_gid=100)
        with self.assertRaises(AuthenticationError):
            canonical_name("fixture", nss)
        nss.user_by_uid.return_value = SimpleNamespace(pw_name=canonical.pw_name, pw_uid=1001, pw_gid=100)
        with self.assertRaises(AuthenticationError):
            canonical_name("fixture", nss)
        token, _, call = self.issue(resolve=Mock(return_value=ResolvedName("other", verified.owner)))
        self.assertEqual(token, "")
        call.assert_not_called()

    def test_compact_notice_starts_with_coverage_and_no_greeting(self):
        result = projection()
        for coverage in ("recent", "limited", "incomplete"):
            result["coverage"] = coverage
            expected = f"Coverage: {coverage} (own visible hosts); data as of 1970-01-01T00:00:00+00:00"
            layout = render_notice_layout(result, OWNER)
            for text in (layout.wide, layout.narrow, render_notice(result, OWNER)):
                lines = text.splitlines()
                self.assertEqual(lines[0], expected)
                self.assertLessEqual(len(lines[0]), 80)
                self.assertNotIn("RollCall: your known sessions", text)
                self.assertIn("HOST", lines[1])
                self.assertIn("Current login may be included.", text)

    def test_notice_table_bounded_and_long_fields_explicit(self):
        import copy
        result = projection()
        result["hosts"][0]["hostname"] = "x"*200
        fixture = result["sessions"][0]
        result["sessions"] = [copy.deepcopy(fixture) for _ in range(25)]
        for i, item in enumerate(result["sessions"]):
            item["session"]["key"]["session_id"] = str(i)
        result["hosts"][0]["matched_sessions"] = 25
        text = render_notice(result, OWNER)
        self.assertIn("HOST", text)
        self.assertIn("SID", text)
        self.assertEqual(text.splitlines()[1].split(),
                         ["HOST","SID","USER","SERVICE","IDLE","FRESH","TTY/DISP"])
        self.assertIn("Long fields shortened", text)
        self.assertIn("5 more known sessions", text)
        self.assertLess(len(text), 20000)
        self.assertNotIn("Session key:", text)

    def test_terminal_claim_selects_layout_using_columns_not_reporter_terminal(self):
        projection_with_origin = projection()
        projection_with_origin["sessions"][0]["session"]["remote_host"] = "long-origin-" * 4
        layout = render_notice_layout(projection_with_origin, OWNER)
        lines = layout.wide.splitlines()[1:3]
        self.assertEqual(layout.full_width, max(map(len, lines)))
        self.assertGreater(layout.full_width, 80)
        for columns, visible in ((layout.full_width, True), (layout.full_width-1, False), (None, False)):
            token, _, _ = self.issue(call=Mock(return_value=projection_with_origin))
            # A malformed width must not consume an otherwise valid token.
            self.assertIsNone(self.claim(token, OWNER, columns=True))
            self.assertIsNone(self.claim(token, OWNER, columns=10001))
            claimed = self.claim(token, OWNER, columns=columns)["text"]
            self.assertEqual("ORIGIN" in claimed.splitlines()[1].split(), visible)
            self.assertEqual("long-origin" in claimed, visible)
            self.assertIsNone(self.claim(token, OWNER, columns=columns))
        sid = ("session-a", 200, ("bus", ":1.2"))
        token, _, _ = self.issue(call=Mock(return_value=projection_with_origin), graphical=True, session=sid)
        self.assertIsNone(self.claim(token, OWNER, graphical=True, session=sid, columns=80))
        claimed = self.claim(token, OWNER, graphical=True, session=sid)["text"]
        self.assertIn("ORIGIN", claimed.splitlines()[1].split())

    def test_terminal_helper_reports_actual_pty_columns_with_fallback(self):
        stdin = Mock()
        stdin.isatty.return_value = True
        out = io.StringIO()
        out.isatty = lambda: True
        out.fileno = lambda: 42
        call = Mock(return_value={"text":"fixture"})
        with patch("rollcall.client.login_notice.os.get_terminal_size",
                   return_value=os.terminal_size((91, 24))) as size:
            login_notice.main([], call=call, stdin=stdin, out=out,
                              environ={"HOME": self.notice_home, TOKEN_ENV:"a"*64})
            size.assert_any_call(42)
        self.assertEqual(call.call_args.args[2], {"token":"a"*64,"columns":91})
        with patch("rollcall.client.login_notice.os.get_terminal_size", side_effect=OSError):
            login_notice.main([], call=call, stdin=stdin, out=out,
                              environ={"HOME": self.notice_home, TOKEN_ENV:"a"*64})
        self.assertEqual(call.call_args.args[2]["columns"], 80)

    def test_failure_diagnostics_are_fixed_and_no_identity_or_token_is_logged(self):
        with self.assertLogs("rollcall.client.pam_notice", level="INFO") as logs:
            token, _, _ = self.issue(call=Mock(side_effect=wire.RemoteError(408)))
        allowed = "PAM notice: repository query deadline"
        self.assertIn(allowed, "\n".join(logs.output))
        self.assertNotIn(token, "\n".join(logs.output))
        self.assertNotIn("fixture", "\n".join(logs.output))
        stdin, out = Mock(), io.StringIO()
        stdin.isatty.return_value = True
        out.isatty = lambda: True
        login_notice.main([], call=Mock(), stdin=stdin, out=out,
                          environ={"HOME": self.notice_home, TOKEN_ENV:"unavailable:socket"})
        self.assertEqual(out.getvalue(), unavailable("PAM socket connection") + "\n")
        out = io.StringIO()
        out.isatty = lambda: True
        login_notice.main([], call=Mock(side_effect=PermissionError("private fixture")),
                          stdin=stdin, out=out, environ={"HOME": self.notice_home, TOKEN_ENV:"a"*64})
        self.assertEqual(out.getvalue(), unavailable("local notice claim") + "\n")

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
            self.assertIn("sshd", result["text"])
            self.assertNotIn("closing", result["text"])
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
            graphical_notice.main([], call=call, run=run, environ=env, uid=lambda:1000, euid=lambda:1000, report=Mock())
            self.assertNotIn(GRAPHICAL_ENV, env)
            self.assertEqual(call.call_args.args[1], "graphical-notice")
            self.assertEqual(call.call_args.kwargs["timeout"], GRAPHICAL_CLAIM_TIMEOUT)
            args, kwargs = run.call_args
            self.assertNotIn("private fixture", str(args))
            self.assertEqual(wire.decode(kwargs["input"]), call.return_value)
            self.assertEqual(kwargs["timeout"], 120)
        for env, uid in (({"DISPLAY":"fixture"},1000), ({GRAPHICAL_ENV:"a"*64},1000),
                         ({GRAPHICAL_ENV:"a"*64,"DISPLAY":"fixture"},0)):
            call = Mock()
            graphical_notice.main([], call=call, run=Mock(), environ=env, uid=lambda:uid,euid=lambda:uid, report=Mock())
            call.assert_not_called()
        for result in ({"text":"\x1b", "dialog_modal":False}, {"text":"safe","dialog_modal":1},
                       {"text":"safe"}):
            run = Mock()
            graphical_notice.main([], call=Mock(return_value=result), run=run,
                environ={GRAPHICAL_ENV:"a"*64,"DISPLAY":"fixture"},uid=lambda:1000,euid=lambda:1000, report=Mock())
            run.assert_not_called()

    def test_graphical_launcher_diagnostics_are_fixed_and_distinguish_stages(self):
        fixture = "private fixture"
        token = "a"*64
        for call, run, category in (
                (Mock(side_effect=PermissionError(fixture)), Mock(), "claim unavailable or rejected"),
                (Mock(side_effect=TimeoutError(fixture)), Mock(), "claim deadline"),
                (Mock(return_value={"text":fixture,"dialog_modal":False}),
                 Mock(side_effect=subprocess.CalledProcessError(1, fixture)), "dialog execution unavailable"),
                (Mock(return_value={"text":fixture,"dialog_modal":False}), Mock(), "dialog completed")):
            report = Mock()
            err = io.StringIO()
            with patch("rollcall.client.graphical_notice.sys.stderr", err):
                graphical_notice.main(["--diagnostics"], call=call, run=run,
                    environ={GRAPHICAL_ENV:token,"DISPLAY":fixture},
                    uid=lambda:1000,euid=lambda:1000,report=report)
            messages = "\n".join(c.args[0] for c in report.call_args_list)
            self.assertIn("launcher started", messages)
            self.assertIn(category, messages)
            self.assertIn(category, err.getvalue())
            self.assertNotIn(fixture, messages + err.getvalue())
            self.assertNotIn(token, messages + err.getvalue())
        report = Mock()
        graphical_notice.main([], call=Mock(), run=Mock(), environ={"DISPLAY":fixture},
                              uid=lambda:1000,euid=lambda:1000,report=report)
        self.assertIn("token absent or invalid", report.call_args.args[0])

    def test_graphical_claim_logs_fixed_correlation_and_token_failures(self):
        sid = ("session-a", 200, ("bus", ":1.2"))
        token, _, _ = self.issue(graphical=True, session=sid)
        with self.assertLogs("rollcall.client.pam_notice", level="INFO") as logs:
            self.assertIsNone(self.claim(token, OWNER, graphical=True))
            self.assertIsNone(self.claim(token, OWNER, graphical=True, session=("other", 200, ("bus", ":1.2"))))
            self.assertIsNotNone(self.claim(token, OWNER, graphical=True, session=sid))
            self.assertIsNone(self.claim(token, OWNER, graphical=True, session=sid))
        messages = "\n".join(logs.output)
        self.assertIn("session correlation unavailable", messages)
        self.assertIn("token session or channel mismatch", messages)
        self.assertIn("delivered", messages)
        self.assertIn("token unknown, expired or consumed", messages)
        self.assertNotIn(token, messages)
        self.assertNotIn(OWNER.username, messages)
        self.assertNotIn(sid[0], messages)

    def test_session_worker_failure_categories_are_fixed(self):
        with patch("rollcall.client.graphical_session.subprocess.run") as run:
            for category, expected in (
                    ("no peer logind session", "no peer logind session"),
                    ("session properties or association mismatch", "session properties or association mismatch"),
                    ("private fixture", "invalid worker response")):
                run.return_value.stdout = wire.encode({"failure":category})
                with self.assertLogs("rollcall.client.graphical_session", level="INFO") as logs:
                    self.assertIsNone(graphical_session.verify_session(42,1000,wire.Deadline(.5)))
                self.assertIn(expected, logs.output[0])
                self.assertNotIn("private fixture", logs.output[0])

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

    def test_native_session_lookup_distinguishes_absence_from_errors(self):
        library = Mock()
        with patch("rollcall.client.graphical_session.C.CDLL",return_value=library):
            library.sd_pid_get_session.return_value = -errno.ENODATA
            with self.assertRaises(graphical_session.NoSessionAssociation):
                graphical_session._pid_session(42)
            for error in (errno.ESRCH, errno.EACCES, errno.EINVAL):
                library.sd_pid_get_session.return_value = -error
                with self.assertRaises(OSError):
                    graphical_session._pid_session(42)
            def owner(pid,pointer):
                ctypes.cast(pointer,ctypes.POINTER(ctypes.c_uint32)).contents.value = 1000
                return 0
            library.sd_pid_get_owner_uid.side_effect = owner
            self.assertEqual(graphical_session._pid_manager_owner(42),1000)
            library.sd_pid_get_owner_uid.side_effect = None
            library.sd_pid_get_owner_uid.return_value = -errno.ENODATA
            with self.assertRaises(graphical_session.UserManagerAssociationUnavailable):
                graphical_session._pid_manager_owner(42)

    def test_user_manager_worker_mode_requires_explicit_claim_permission(self):
        result = {"session":"s1", "start":10, "epoch":["bus",":1.2"], "association":"user-manager"}
        with patch("rollcall.client.graphical_session.subprocess.run") as run:
            run.return_value.stdout = wire.encode(result)
            self.assertIsNone(graphical_session.verify_session(42,1000,wire.Deadline(1)))
            self.assertIs(wire.decode(run.call_args.kwargs["input"])["allow_user_manager"], False)
            with self.assertLogs("rollcall.client.graphical_session", level="INFO") as logs:
                self.assertEqual(graphical_session.verify_session(42,1000,wire.Deadline(1),
                                                                 allow_user_manager=True),
                                 ("s1",10,("bus",":1.2")))
            self.assertIs(wire.decode(run.call_args.kwargs["input"])["allow_user_manager"], True)
            self.assertIn("unique user manager session verified", logs.output[0])
            self.assertNotIn("s1", logs.output[0])

    def test_user_manager_session_unique_for_uid_not_whole_host(self):
        from rollcall.client.sd_bus import ListedSession
        absent = Mock(side_effect=graphical_session.NoSessionAssociation)
        owner = Mock(return_value=1000)
        bus = MagicMock()
        bus.__enter__.return_value = bus
        bus.epoch.return_value = ("bus",":1.2")
        rows = [ListedSession("s1",1000,"fixture","seat","/s1"),
                ListedSession("s2",1001,"other","seat","/s2"),
                ListedSession("s3",1000,"fixture","","/s3"),
                ListedSession("s4",1000,"fixture","","/s4")]
        bus.list_sessions.return_value = rows
        props = {"Id":"s1","User":(1000,"/user"),"Timestamp":10,"Service":"gdm-password",
                 "Class":"user","Type":"wayland","State":"active"}
        properties = {"/s1":props,
                      "/s3":dict(props,Id="s3",Timestamp=11,Service="sshd",Type="tty"),
                      "/s4":dict(props,Id="s4",Timestamp=12,Service="sshd",Type="unspecified")}
        bus.properties.side_effect = lambda epoch, path: properties[path]
        result = graphical_session._lookup(42,1000,pid_session=absent,pid_manager_owner=owner,
                                           bus_factory=Mock(return_value=bus),allow_user_manager=True)
        self.assertEqual(result, {"session":"s1","start":10,"epoch":["bus",":1.2"],
                                  "association":"user-manager"})
        self.assertEqual(owner.call_count,2)
        self.assertEqual(bus.list_sessions.call_count,2)
        self.assertNotIn("/s2", [call.args[1] for call in bus.properties.call_args_list])
        # A closing graphical session or a not-yet-classified XRDP session
        # for the same UID are still potential alternative destinations.
        for state, typ in (("closing","x11"),("online","unspecified")):
            properties["/s4"] = dict(props,Id="s4",Service="xrdp-sesman",State=state,Type=typ)
            with self.assertRaises(graphical_session.UserManagerAssociationUnavailable):
                graphical_session._lookup(42,1000,pid_session=absent,pid_manager_owner=owner,
                                          bus_factory=Mock(return_value=bus),allow_user_manager=True)
        properties["/s4"] = dict(props,Id="s4",Service="unknown",Type="unspecified")
        with self.assertRaises(graphical_session.UserManagerAssociationUnavailable):
            graphical_session._lookup(42,1000,pid_session=absent,pid_manager_owner=owner,
                                      bus_factory=Mock(return_value=bus),allow_user_manager=True)

    def test_user_manager_fallback_denies_wrong_owner_direct_mismatch_and_races(self):
        from rollcall.client.sd_bus import ListedSession
        absent = graphical_session.NoSessionAssociation
        bus = MagicMock()
        bus.__enter__.return_value = bus
        bus.epoch.return_value = ("bus",":1.2")
        row = ListedSession("s1",1000,"fixture","seat","/s1")
        bus.list_sessions.return_value = [row]
        props = {"Id":"s1","User":(1000,"/user"),"Timestamp":10,"Service":"gdm-password",
                 "Class":"user","Type":"wayland","State":"active"}
        bus.properties.return_value = props
        factory = Mock(return_value=bus)
        # Strict issuance or non-ENODATA errors cannot invoke the fallback.
        for exception, allowed in ((absent,False),(OSError,True)):
            owner = Mock(return_value=1000)
            with self.assertRaises(exception):
                graphical_session._lookup(42,1000,pid_session=Mock(side_effect=exception),
                                          pid_manager_owner=owner,bus_factory=factory,allow_user_manager=allowed)
            owner.assert_not_called()
        owner = Mock(return_value=1000)
        self.assertIsNone(graphical_session._lookup(42,1000,pid_session=lambda _:"other",
                          pid_manager_owner=owner,bus_factory=factory,allow_user_manager=True))
        owner.assert_not_called()
        for owner_values, peer_values in (([1001],[absent()]),
                                          ([1000,1001],[absent(),absent()]),
                                          ([1000],[absent(),"s1"])):
            with self.assertRaises(graphical_session.UserManagerAssociationUnavailable):
                graphical_session._lookup(42,1000,pid_session=Mock(side_effect=peer_values),
                                          pid_manager_owner=Mock(side_effect=owner_values),
                                          bus_factory=factory,allow_user_manager=True)
        # Membership, identity/start, or logind epoch changes fail closed.
        for changed in ("membership","start","epoch"):
            bus.list_sessions.side_effect = [[row],[]] if changed == "membership" else None
            bus.properties.side_effect = [props,dict(props,Timestamp=11)] if changed == "start" else None
            bus.epoch.side_effect = [("bus",":1.2"),("bus",":1.3")] if changed == "epoch" else None
            with self.assertRaises(graphical_session.UserManagerAssociationUnavailable):
                graphical_session._lookup(42,1000,pid_session=Mock(side_effect=absent),
                                          pid_manager_owner=Mock(return_value=1000),
                                          bus_factory=factory,allow_user_manager=True)

    def test_default_graphical_claim_only_uses_fallback_and_still_matches_token(self):
        sid = ("session-a",200,("bus",":1.2"))
        token, _, _ = self.issue(graphical=True, session=sid)
        request = {"version":1,"operation":"graphical-notice","body":{"token":token}}
        with patch("rollcall.client.pam_notice.peer_credentials",return_value=PeerCredentials(42,1000,0)), \
             patch("rollcall.client.pam_notice.wire.receive_frame",return_value=request), \
             patch("rollcall.client.pam_notice.wire.send_frame") as send, \
             patch("rollcall.client.pam_notice.verify_session",return_value=("other",200,("bus",":1.2"))) as verify:
            serve_claim(MagicMock(), self.store, wire.Deadline(1),resolve=lambda *_:OWNER)
            self.assertIs(verify.call_args.kwargs["allow_user_manager"],True)
            send.assert_not_called()
            verify.return_value = sid
            serve_claim(MagicMock(), self.store, wire.Deadline(1),resolve=lambda *_:OWNER)
            send.assert_called_once()
            # One-use token cannot be reclaimed.
            send.reset_mock()
            serve_claim(MagicMock(), self.store, wire.Deadline(1),resolve=lambda *_:OWNER)
            send.assert_not_called()
            # Terminal requests never invoke the graphical lookup.
            verify.reset_mock()
            terminal, _, _ = self.issue()
            request.update(operation="notice",body={"token":terminal})
            serve_claim(MagicMock(), self.store, wire.Deadline(1),resolve=lambda *_:OWNER)
            verify.assert_not_called()

    def test_gtk_dialog_width_measures_all_text_and_respects_monitor(self):
        text = b"long header including origin\nshort"
        for rendered, workarea, expected in ((400, 1920, 720), (850, 1920, 914),
                                             (3000, 1280, 1232), (850, 640, 592)):
            for primary in (True, False):
                with self.subTest(rendered=rendered, workarea=workarea, primary=primary):
                    gtk, gdk, pango, gobject = (Mock() for _ in range(4))
                    libs = {"libgtk-3.so.0": gtk, "libgdk-3.so.0": gdk,
                            "libpango-1.0.so.0": pango, "libgobject-2.0.so.0": gobject}
                    def work(monitor, pointer):
                        ctypes.cast(pointer, ctypes.POINTER(gtk_notice.Rectangle)).contents.width = workarea
                    def measure(layout, pointer, height):
                        ctypes.cast(pointer, ctypes.POINTER(ctypes.c_int)).contents.value = rendered
                    gdk.gdk_display_get_primary_monitor.return_value = 2 if primary else None
                    gdk.gdk_display_get_n_monitors.return_value = 1
                    gdk.gdk_display_get_monitor.return_value = 3
                    gdk.gdk_monitor_get_workarea.side_effect = work
                    pango.pango_layout_get_pixel_size.side_effect = measure
                    self.assertTrue(gtk_notice.show({"text":text.decode(), "dialog_modal":False},
                                                    load=libs.__getitem__))
                    self.assertEqual(gtk.gtk_window_set_default_size.call_args.args[1:], (expected,350))
                    self.assertEqual(gtk.gtk_widget_create_pango_layout.call_args.args[1], text)
                    gobject.g_object_unref.assert_called_once_with(gtk.gtk_widget_create_pango_layout.return_value)
                    self.assertEqual(gtk.gtk_text_view_set_wrap_mode.call_args.args[1], 0)
                    if primary:
                        gdk.gdk_display_get_monitor.assert_not_called()
                    else:
                        gdk.gdk_display_get_monitor.assert_called_once_with(gtk.gtk_widget_get_display.return_value, 0)

    def test_gtk_width_falls_back_if_monitor_or_measurement_unavailable(self):
        gtk, gdk = Mock(), Mock()
        self.assertEqual(gtk_notice.initial_width(1,b"test",gtk,Mock(side_effect=OSError)),720)
        gdk.gdk_display_get_primary_monitor.return_value = None
        gdk.gdk_display_get_n_monitors.return_value = 0
        self.assertEqual(gtk_notice.initial_width(1,b"test",gtk,lambda _:gdk),720)
        gdk.gdk_display_get_primary_monitor.return_value = 2
        def work(monitor,pointer):
            ctypes.cast(pointer,ctypes.POINTER(gtk_notice.Rectangle)).contents.width = 640
        gdk.gdk_monitor_get_workarea.side_effect = work
        def load(name):
            if name == "libgdk-3.so.0":
                return gdk
            raise OSError("unavailable")
        self.assertEqual(gtk_notice.initial_width(1,b"test",gtk,load),592)

    def test_gtk_respects_modality_and_plain_text(self):
        gtk, gobject = Mock(), Mock()
        for modal in (False, True):
            self.assertTrue(gtk_notice.show({"text":"<fixture>", "dialog_modal":modal},
                load=lambda name: gtk if name == "libgtk-3.so.0" else gobject))
            self.assertEqual(gtk.gtk_window_set_modal.call_args.args[1], int(modal))
            self.assertEqual(gtk.gtk_text_buffer_set_text.call_args.args[1:], (b"<fixture>",9))
            gtk.gtk_dialog_run.assert_not_called()
            self.assertEqual(gtk.gtk_text_view_set_monospace.call_args.args[1], 1)
            self.assertEqual(gtk.gtk_text_view_set_wrap_mode.call_args.args[1], 0)
        gtk.gtk_main.assert_called()
        gtk.gtk_init_check.return_value = 0
        self.assertFalse(gtk_notice.show({"text":"fixture", "dialog_modal":False}, load=lambda _: gtk))

    def test_nonroot_malformed_and_mismatch_never_sign(self):
        for options in ({"peer":1000}, {"username":b"\x00"}, {"ms":0},
                        {"resolve":Mock(return_value=UserIdentity("other", 1000))}):
            token, _, call = self.issue(**options)
            self.assertEqual(token, "")
            call.assert_not_called()

    def test_query_failure_returns_explicit_unavailable(self):
        token, _, _ = self.issue(call=Mock(side_effect=wire.RemoteError(503)))
        self.assertEqual(self.claim(token, OWNER)["text"], unavailable("repository query unavailable"))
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

    def test_claim_budgets_start_at_acceptance_and_keep_terminal_intake_limit(self):
        for configured in (2, .2):
            config = replace(self.config, display_deadline_seconds=configured)
            listener = PamNoticeListener(config, self.identity, self.store, claim=True)
            terminal_limit = min(configured, CLAIM_TIMEOUT)
            for operation in ("notice", "graphical-notice"):
                with self.subTest(configured=configured, operation=operation):
                    clock = [100.]
                    ends = {}
                    graphical = operation == "graphical-notice"
                    conn = MagicMock()
                    def receive(connection, deadline, **kwargs):
                        ends["intake"] = deadline.end
                        clock[0] += .05
                        return {"version": 1, "operation": operation, "body": {"token": "a"*64}}
                    def resolve(uid, deadline):
                        ends["identity"] = deadline.end
                        # Simulate a slow identity lookup that fits only the GUI budget.
                        if graphical:
                            clock[0] += 5.5
                            deadline.remaining()
                        return OWNER
                    def session(pid, uid, deadline):
                        ends["session"] = deadline.end
                        return ("session-a", 200, ("bus", ":1.2"))
                    def send(connection, response, deadline):
                        ends["reply"] = deadline.end
                        deadline.remaining()
                    store = Mock()
                    store.claim.return_value = "fixture"
                    listener.store = store
                    with patch("rollcall.common.wire.time.monotonic", side_effect=lambda: clock[0]), \
                         patch("rollcall.client.pam_notice.peer_credentials", return_value=PeerCredentials(42, 1000, 0)), \
                         patch("rollcall.client.pam_notice.wire.receive_frame", side_effect=receive), \
                         patch("rollcall.client.pam_notice.wire.send_frame", side_effect=send), \
                         patch("rollcall.client.pam_notice.serve_claim", side_effect=lambda *args, **kwargs:
                               serve_claim(*args, **kwargs, resolve=resolve, session=session)):
                        deadline = listener.request_deadline()
                        clock[0] += .025  # Acceptance-to-worker startup delay.
                        listener.serve(conn, deadline)
                    expected_end = 100 + (GRAPHICAL_CLAIM_TIMEOUT if graphical else terminal_limit)
                    self.assertAlmostEqual(ends["intake"], 100 + terminal_limit)
                    self.assertAlmostEqual(ends["identity"], expected_end)
                    self.assertAlmostEqual(ends["reply"], expected_end)
                    if graphical:
                        self.assertAlmostEqual(ends["session"], expected_end)
                    else:
                        self.assertNotIn("session", ends)
                    store.claim.assert_called_once()

    def test_graphical_nss_worker_budget_is_separate_and_clamped(self):
        for graphical in (False, True):
            request = {"version": 1, "operation": "graphical-notice" if graphical else "notice",
                       "body": {"token": "a"*64}}
            store = Mock()
            with patch("rollcall.client.pam_notice.wire.receive_frame", return_value=request), \
                 patch("rollcall.client.pam_notice.peer_credentials", return_value=PeerCredentials(42,1000,0)), \
                 patch("rollcall.client.pam_notice.resolve_uid", return_value=OWNER) as resolve:
                serve_claim(MagicMock(), store, wire.Deadline(CLAIM_TIMEOUT),
                            graphical_deadline=wire.Deadline(GRAPHICAL_CLAIM_TIMEOUT),
                            session=Mock(return_value=None))
            self.assertEqual(resolve.call_args.kwargs["worker_timeout"],
                             GRAPHICAL_NSS_TIMEOUT if graphical else 1)
        for seconds, cap, expected in ((15, GRAPHICAL_NSS_TIMEOUT, 10), (3, GRAPHICAL_NSS_TIMEOUT, 3), (15, 1, 1), (.5, 1, .5)):
            with patch("rollcall.client.identity_worker.subprocess.run",
                       return_value=Mock(stdout=wire.encode(wire.normalized(OWNER)))) as run, \
                 patch("rollcall.common.wire.time.monotonic", return_value=100.):
                self.assertEqual(resolve_uid(1000, wire.Deadline(seconds), worker_timeout=cap), OWNER)
                self.assertEqual(run.call_args.kwargs["timeout"], expected)

    def test_graphical_claim_cannot_extend_expired_or_malformed_intake(self):
        for valid in (False, True):
            store, resolve = Mock(), Mock()
            request = {"version": 1, "operation": "graphical-notice",
                       "body": {"token": "a"*64 if valid else "bad"}}
            with patch("rollcall.common.wire.time.monotonic", return_value=100.), \
                 patch("rollcall.client.pam_notice.wire.receive_frame", return_value=request):
                deadline = wire.Deadline(CLAIM_TIMEOUT)
                if valid:
                    deadline.end = 99.
                serve_claim(MagicMock(), store, deadline,
                            graphical_deadline=wire.Deadline(GRAPHICAL_CLAIM_TIMEOUT),
                            resolve=resolve)
            resolve.assert_not_called()
            store.claim.assert_not_called()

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
            environ = {"HOME": self.notice_home, TOKEN_ENV:"a"*64}
            call = Mock(return_value={"text":"hello"})
            self.assertEqual(login_notice.main([], call=call, stdin=stdin, out=out, environ=environ), 0)
            self.assertNotIn(TOKEN_ENV, environ)
            self.assertEqual(out.getvalue(), "hello\n" if tty else "")
            if not tty:
                call.assert_not_called()
        out = io.StringIO()
        out.isatty = lambda: True
        login_notice.main([], call=Mock(return_value={"text":"\x1b[2J"}), stdin=stdin,
                          out=out, environ={"HOME": self.notice_home, TOKEN_ENV:"a"*64})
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
                self.assertEqual(lib.environment(), b"ROLLCALL_LOGIN_TOKEN=unavailable:peer")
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
                self.assertEqual(lib.environment(), b"ROLLCALL_LOGIN_TOKEN=unavailable:handoff")
