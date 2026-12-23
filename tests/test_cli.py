# SPDX-License-Identifier: AGPL-3.0-only
"""RT-UI-001/USERAUTH-001/ADMIN-001/052/046/047: CLI, scoped status, signed reads."""
import contextlib
import io
import json
import os
import socket
import threading
import unittest
from dataclasses import asdict, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from rollcall.client import cli
from rollcall.client.config import ClientConfig
from rollcall.client.host_identity import HostIdentity
from rollcall.client.query_helper import QueryListener, serve_query
from rollcall.client.pam_notice import login_query
from rollcall.common import wire
from rollcall.common.auth_protocol import GENERATION_DIGEST, RequestClaim, UserIdentity, payload_digest
from rollcall.common.cli_output import render_view
from rollcall.common.cli import protected_local_call
from rollcall.common.auth_protocol import AuthenticationError
from rollcall.common.local_identity import PeerCredentials
from rollcall.common.models import MAX_AGE_SECONDS, AttestedQuery, HostAttributes, Position, QuerySpec, Report, SessionObservation
from rollcall.server import admin_cli
from rollcall.server.api import API
from rollcall.server.authentication import CentralAuthority
from rollcall.server.authorization import Authorizer
from rollcall.server.storage import Repository
from test_authentication import AUDIENCE, MACHINE_A, MACHINE_B, POLICY, FakeNSS, fresh_id, signer


class CLIViewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Repository(Path(self.tmp.name))
        self.repo.initialize()
        self.authority = CentralAuthority(self.repo,AUDIENCE,authorizer=Authorizer(nss=FakeNSS()),crypto_policy=POLICY)
        self.now = 10_000_000
        self.api = API(self.authority,clock=lambda:self.now)
        self.peers = patch("rollcall.server.authorization.peer_credentials",
                           side_effect=lambda user:PeerCredentials(42,user,100))
        self.peers.start()
        self.addCleanup(self.peers.stop)
        self.a = self.enroll(MACHINE_A,"shared")
        self.b = self.enroll(MACHINE_B,"shared")
        self.c = self.enroll("3"*64,"unknown",open_generation=False)
        self.report(self.a, (SessionObservation("1","dave",1000,self.now,self.now,
                                                os_state="closing",idle_hint=True,idle_since_us=1),
                             SessionObservation("2","other",1005,self.now,self.now,os_state="active")))
        self.report(self.b, ())

    def enroll(self, machine, hostname, open_generation=True):
        key = signer()
        host, _ = self.authority.enroll(1002, derived_machine_id=machine,public_key=key.public.canonical_key,
                                        at_us=1,reason="fixture",attributes=HostAttributes(hostname=hostname))
        boot = fresh_id()
        identity = HostIdentity(host,boot,machine)
        result = (identity,key)
        if open_generation:
            self.grant(result)
        return result

    def signed(self, host, purpose, body, digest, route):
        identity,key = host
        claim = RequestClaim(identity.host_id,key.public.credential_ref,identity.machine_derivative,
                             identity.boot_id,purpose,digest)
        issued = self.authority.issue_challenge(claim)
        sig = key.sign(issued,expected=claim,audience=AUDIENCE)
        return self.api.network({"route":route,"body":wire.proof_body(issued.nonce,sig,body)})

    def grant(self, host):
        return wire.result_of(self.signed(host,"generation",{"action":"open_generation"},
                                          GENERATION_DIGEST,"/v1/generations"))["generation"]

    def report(self,host,rows):
        identity,key = host
        report = Report(identity.host_id,identity.boot_id,Position(1,1),"inventory",rows,True)
        return wire.result_of(self.signed(host,"report",wire.normalized(report),report.digest(),"/v1/reports"))

    def query(self, identity, spec):
        q = AttestedQuery(identity,spec)
        return self.signed(self.a,"read",wire.normalized(q),q.digest(),"/v1/queries")

    def test_signed_own_scope_name_uid_and_unauthorized_all(self):
        q = QuerySpec(view="list",host_name="shared",username="dave",uid=1000)
        result = wire.result_of(self.query(UserIdentity("dave",1000),q))
        self.assertEqual(result["scope"],"own_visible_hosts")
        self.assertEqual(result["coverage"],"limited")
        self.assertEqual(len(result["hosts"]),1)
        self.assertEqual(result["hosts"][0]["matched_sessions"],1)
        self.assertEqual(result["sessions"][0]["session"]["os_state"],"closing")
        self.assertEqual(result["sessions"][0]["freshness"],"recent")
        self.assertNotIn("derived_machine_id", result["hosts"][0])
        self.assertNotIn("other",json.dumps(result))
        denied = self.query(UserIdentity("dave",1000),replace(q,all_sessions=True))
        self.assertEqual(denied["status"],403)
        zero = wire.result_of(self.query(UserIdentity("dave",1000),replace(q,username="other")))
        self.assertEqual(zero["hosts"],[])
        self.assertEqual(zero["sessions"],[])
        self.assertEqual(zero["coverage"],"limited")

    def test_minimum_age_boundary_scope_counts_and_freshness(self):
        # Inclusive cutoff, one microsecond younger, unknown/invalid start,
        # a different owner, and a closing session; all initially recent.
        now = self.now
        starts = (("1", "dave", 1000, now - 5_000_000),
                  ("2", "other", 1005, now - 7_000_000),
                  ("3", "dave", 1000, now - 4_999_999),
                  ("4", "dave", 1000, None),
                  ("5", "dave", 1000, now + 1),
                  ("6", "dave", 1000, -1))
        rows = tuple(SessionObservation(sid, name, uid, now, now, started_us=start,
                                        os_state="closing" if sid == "1" else "active")
                     for sid, name, uid, start in starts)
        ident = self.a[0]
        report = Report(ident.host_id, ident.boot_id, Position(1, 2), "inventory", rows, True)
        wire.result_of(self.signed(self.a, "report", wire.normalized(report), report.digest(), "/v1/reports"))
        def ids(result):
            return {row["session"]["key"]["session_id"] for row in result["sessions"]}
        q = QuerySpec(view="list", min_age_seconds=5)
        own = wire.result_of(self.query(UserIdentity("dave", 1000), q))
        self.assertEqual(ids(own), {"1"})
        self.assertEqual(own["hosts"][0]["matched_sessions"], 1)
        self.assertEqual(own["sessions"][0]["session"]["os_state"], "closing")
        self.assertEqual(own["coverage"], "limited")
        self.assertEqual(self.query(UserIdentity("dave", 1000), replace(q, all_sessions=True))["status"], 403)
        self.assertEqual(self.query(UserIdentity("enroller", 1002), replace(q, all_sessions=True))["status"], 403)
        self.assertEqual(ids(wire.result_of(self.query(UserIdentity("enroller", 1002), q))), set())
        self.assertEqual(ids(wire.result_of(self.query(UserIdentity("dave", 1000),
                                                       replace(q, min_age_seconds=0)))), {"1", "3"})
        self.assertEqual(ids(wire.result_of(self.query(UserIdentity("dave", 1000),
                                                       replace(q, min_age_seconds=None)))), {"1", "3", "4", "5", "6"})
        for name, uid in (("admin", 1001), ("auditor", 1003), ("both", 1004)):
            all_query = replace(q, all_sessions=True)
            result = wire.result_of(self.query(UserIdentity(name, uid), all_query))
            self.assertEqual(ids(result), {"1", "2"})
            self.assertEqual(result["coverage"], "limited")
            self.assertEqual(sum(h["matched_sessions"] for h in result["hosts"]), 2)
            self.assertEqual(len(result["hosts"]), 3)
            combined = replace(all_query, host_name="shared", username="dave", uid=1000)
            self.assertEqual(ids(wire.result_of(self.query(UserIdentity(name, uid), combined))), {"1"})
        def local_call(path, operation, body, **_):
            return wire.result_of(self.api.local(0, {"version": 1, "operation": operation, "body": body}))
        out = io.StringIO()
        self.assertEqual(admin_cli.main(["list", "--all", "--min-age", "5s", "--json"], call=local_call, out=out), 0)
        self.assertEqual(ids(json.loads(out.getvalue())["result"]), {"1", "2"})
        def client_call(path, operation, body, **_):
            return wire.result_of(self.query(UserIdentity("dave", 1000), wire.query(body)))
        for options in ([], ["--verbose"]):
            out = io.StringIO()
            self.assertEqual(cli.main(["list", "--min-age", "5s"] + options,
                                      call=client_call, out=out), 0)
            self.assertIn("dave", out.getvalue())
            self.assertNotIn("other", out.getvalue())
            if options:
                self.assertIn("closing", out.getvalue())
        self.now += 181_000_000
        old = wire.result_of(self.query(UserIdentity("dave", 1000), replace(q, min_age_seconds=180)))
        self.assertEqual(ids(old), {"1", "3"})  # future-at-verification excluded even later
        self.assertTrue(all(item["freshness"] == "unverified" for item in old["sessions"]))
        empty = wire.result_of(self.query(UserIdentity("dave", 1000), replace(q, min_age_seconds=MAX_AGE_SECONDS)))
        self.assertEqual(empty["sessions"], [])
        self.assertEqual(empty["hosts"], [])
        self.assertEqual(ids(wire.result_of(self.query(UserIdentity("dave", 1000),
                                                       replace(q, min_age_seconds=None)))), {"1", "3", "4", "5", "6"})

    def test_age_filter_before_result_limit_and_signed_binding(self):
        query = AttestedQuery(UserIdentity("dave", 1000), QuerySpec(view="list", min_age_seconds=5))
        tampered = wire.normalized(AttestedQuery(query.identity, replace(query.query, min_age_seconds=0)))
        self.assertEqual(self.signed(self.a, "read", tampered, query.digest(), "/v1/queries")["status"], 403)
        previous = wire.normalized(AttestedQuery(query.identity, QuerySpec(view="list")))
        self.assertNotIn("min_age_seconds", previous["query"])
        self.assertEqual(wire.attested_query(previous).digest(), payload_digest(previous))
        # Existing rows have unknown starts and must be filtered before the bound.
        with patch("rollcall.server.authorization.MAX_SESSIONS", 0):
            empty = wire.result_of(self.query(query.identity, query.query))
            self.assertEqual(empty["sessions"], [])

    def test_pam_notice_uses_real_signed_own_scope(self):
        def call(**kwargs):
            query = wire.attested_query(kwargs["body"])
            self.assertEqual(kwargs["purpose"], "read")
            self.assertFalse(query.query.all_sessions)
            return wire.result_of(self.signed(self.a, "read", kwargs["body"],
                                             query.digest(), "/v1/queries"))
        config = ClientConfig(repository_origin=AUDIENCE, key_path=Path("/fixture"))
        text = login_query(config, self.a[0], UserIdentity("dave", 1000),
                           wire.Deadline(2), call=call)
        self.assertIn("shared", text)
        self.assertIn("dave", text)
        self.assertNotIn("closing", text)
        self.assertIn("IDLE", text)
        self.assertNotIn("other", text)

    def test_host_states_and_no_false_empty(self):
        query = QuerySpec(all_sessions=True,view="status")
        result = wire.result_of(self.query(UserIdentity("auditor",1003),query))
        hosts = {h["host_id"]:h for h in result["hosts"]}
        self.assertEqual(hosts[self.b[0].host_id]["status"],"recent")
        self.assertEqual(hosts[self.b[0].host_id]["matched_sessions"],0)
        self.assertEqual(hosts[self.c[0].host_id]["status"],"unknown")
        self.assertIsNone(hosts[self.c[0].host_id]["last_complete_inventory_us"])
        self.assertEqual(result["coverage"],"incomplete")
        self.assertEqual(result["sessions"],[])
        self.now += 181_000_000
        result = wire.result_of(self.query(UserIdentity("auditor",1003),replace(query,view="list")))
        self.assertEqual(result["sessions"][0]["freshness"],"unverified")
        self.assertTrue(any(row["session"]["os_state"]=="closing" for row in result["sessions"]))
        self.assertTrue(any(h["status"]=="stale" for h in result["hosts"]))
        self.grant(self.b)
        result = wire.result_of(self.query(UserIdentity("auditor",1003),query))
        self.assertEqual(next(h for h in result["hosts"] if h["host_id"]==self.b[0].host_id)["status"],"incomplete")

    def test_old_os_observation_not_fresh_despite_recent_receipt(self):
        self.now += 181_000_000
        identity = self.a[0]
        # A current-generation complete inventory with an old OS verification.
        report = Report(identity.host_id,identity.boot_id,Position(1,2),"inventory",
                        (SessionObservation("1","dave",1000,1,1,os_state="closing"),),True)
        wire.result_of(self.signed(self.a,"report",wire.normalized(report),report.digest(),"/v1/reports"))
        result = wire.result_of(self.query(UserIdentity("dave",1000),QuerySpec(view="list")))
        self.assertEqual(result["hosts"][0]["status"],"recent")
        self.assertEqual(result["sessions"][0]["freshness"],"unverified")
        self.assertEqual(result["sessions"][0]["session"]["os_state"],"closing")

    def test_view_binding_and_legacy_wire_digest(self):
        old = {"identity":{"username":"dave","uid":1000},"query":{"all_sessions":False,"host_id":None,
                                                                  "username":None,"uid":None}}
        self.assertEqual(wire.attested_query(old).digest(),payload_digest(old))
        q = AttestedQuery(UserIdentity("dave",1000),QuerySpec(view="list"))
        modified = wire.normalized(AttestedQuery(q.identity,replace(q.query,view="hosts",host_name="shared")))
        self.assertEqual(self.signed(self.a,"read",modified,q.digest(),"/v1/queries")["status"],403)
        legacy = self.signed(self.a,"read",old,payload_digest(old),"/v1/queries")
        self.assertEqual(set(wire.result_of(legacy)),{"sessions"})

    def test_repo_local_cli_authorization_and_remove(self):
        def local_call(path,operation,body,**_):
            return wire.result_of(self.api.local(0,{"version":1,"operation":operation,"body":body}))
        out = io.StringIO()
        self.assertEqual(admin_cli.main(["hosts","--all","--json"],call=local_call,out=out),0)
        self.assertEqual(len(json.loads(out.getvalue())["result"]["hosts"]),3)
        out = io.StringIO()
        identity = self.a[0]
        args = ["remove","--host",identity.host_id,"--boot",identity.boot_id,"--session","1",
                "--reason","fixture","--json"]
        self.assertEqual(admin_cli.main(args,call=local_call,out=out),0)
        self.assertEqual(json.loads(out.getvalue())["result"]["removed"],1)
        def enrollment_only(path,operation,body,**_):
            return wire.result_of(self.api.local(1002,{"version":1,"operation":operation,"body":body}))
        out = io.StringIO()
        self.assertEqual(admin_cli.main(["hosts","--all","--json"],call=enrollment_only,out=out),3)
        self.assertEqual(json.loads(out.getvalue())["error"]["code"],"not_authorized")

    def test_admin_host_selector_is_exact_unique_and_role_protected(self):
        # Both "shared" hosts remain separate. Give only A a distinct FQDN.
        a, b = self.a[0], self.b[0]
        with self.repo.transaction(write=True) as tx:
            tx.update_host_attributes(a.host_id, hostname="shared", fqdn="shared.example",
                                      addresses=())
        def call_as(uid):
            def call(path, operation, body, **_):
                return wire.result_of(self.api.local(uid, {"version": 1, "operation": operation, "body": body}))
            return call
        def invoke(uid, args, expected):
            out = io.StringIO()
            self.assertEqual(admin_cli.main(args + ["--json"], call=call_as(uid), out=out), expected)
            return json.loads(out.getvalue())
        for selector in ("shared.example", a.host_id, "unknown"):
            result = invoke(1002, ["enrollment-status", "--host", selector], 0)
            expected = self.c[0].host_id if selector == "unknown" else a.host_id
            self.assertEqual(result["result"]["host"]["host_id"], expected)
        for operation, extra in (("enrollment-status", []),
                                 ("disable", ["--reason", "fixture"]),
                                 ("remove", ["--all-host", "--confirm", "--reason", "fixture"])):
            self.assertEqual(invoke(1004, [operation, "--host", "shared"] + extra, 5)
                             ["error"]["code"], "ambiguous_host")
            self.assertEqual(invoke(1004, [operation, "--host", "absent"] + extra, 5)
                             ["error"]["code"], "not_found")
            self.assertEqual(invoke(1000, [operation, "--host", "shared"] + extra, 3)
                             ["error"]["code"], "not_authorized")
        with self.repo.transaction() as tx:
            self.assertTrue(tx.host(a.host_id).enabled)
            self.assertTrue(tx.host(b.host_id).enabled)
            self.assertEqual(len(list(tx.sessions(host_id=a.host_id))), 2)
        invoke(1002, ["disable", "--host", "shared.example", "--reason", "fixture"], 0)
        invoke(1002, ["enable", "--host", "shared.example", "--reason", "fixture"], 0)
        invoke(1001, ["remove", "--host", "shared.example", "--boot", a.boot_id,
                      "--session", "1", "--reason", "fixture"], 0)
        with self.repo.transaction() as tx:
            self.assertEqual([row.key.session_id for row in tx.sessions(host_id=a.host_id)], ["2"])
            self.assertEqual([entry.action for entry in tx.enrollment_audit_entries(a.host_id)][-2:],
                             ["disable", "enable"])
            self.assertEqual(list(tx.audit_entries(a.host_id))[-1].keys[0].host_id, a.host_id)
        # All credential operations resolve the same selector inside their write transaction.
        ref = self.a[1].public.credential_ref
        invoke(1002, ["approve-instance", "--host", "shared.example", "--credential", ref,
                      "--boot", fresh_id(), "--prior-boot", a.boot_id,
                      "--confirm-independent-verification", "--reason", "fixture"], 0)
        key = signer()
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "key.pub"
            path.write_text(key.public.canonical_key)
            rotated = invoke(1002, ["rotate", "--host", "shared.example", "--public-key", str(path),
                                    "--reason", "fixture"], 0)
        invoke(1002, ["revoke", "--host", "shared.example", "--credential",
                      rotated["result"]["credential_ref"], "--reason", "fixture"], 0)

    def test_default_list_remains_tabular_at_narrow_width(self):
        result = wire.result_of(self.query(UserIdentity("dave",1000),QuerySpec(view="list")))
        out = io.StringIO()
        render_view(result,"list",verbose=False,out=out,width=44)
        text = out.getvalue()
        self.assertTrue(text.startswith("Coverage: limited (own visible hosts); data as of "))
        self.assertIn("HOST",text)
        self.assertIn("SID",text)
        self.assertNotIn("HOST:",text)
        self.assertNotIn("Session key:",text)
        header = text.splitlines()[1].split()
        self.assertEqual(header, ["HOST","SID","USER","SERVICE","IDLE","FRESH","TTY/DISP"])
        self.assertEqual(len(text.splitlines()), 2 + len(result["sessions"]))
        detail = io.StringIO()
        render_view(result,"list",verbose=True,out=detail,width=200)
        verbose_header = detail.getvalue().splitlines()[1].split()
        self.assertIn("UID",verbose_header)
        self.assertIn("STATE",verbose_header)
        self.assertIn("closing",detail.getvalue())
        self.assertIn("1000",detail.getvalue())

    def test_origin_column_fits_header_and_aligned_rows(self):
        result = wire.result_of(self.query(UserIdentity("dave",1000),QuerySpec(view="list")))
        result["sessions"][0]["session"]["remote_host"] = "x"
        # Header ORIGIN is wider than the cell; count headers, alignment
        # and separators rather than summing the raw session field lengths.
        wide = io.StringIO()
        full_width = render_view(result,"list",verbose=False,out=wide,width=1000)
        table_lines = wide.getvalue().splitlines()[1:]
        self.assertEqual(full_width, max(map(len, table_lines)))
        self.assertIn("ORIGIN", table_lines[0].split())
        for width, visible in ((full_width, True), (full_width-1, False)):
            out = io.StringIO()
            render_view(result,"list",verbose=False,out=out,width=width)
            lines = out.getvalue().splitlines()[1:]
            self.assertEqual("ORIGIN" in lines[0].split(), visible)
            self.assertLessEqual(max(map(len, lines)), width)
        result["sessions"][0]["session"]["remote_host"] = "long-origin-" * 10
        out = io.StringIO()
        render_view(result,"list",verbose=False,out=out,width=80)
        self.assertNotIn("ORIGIN",out.getvalue().splitlines()[1].split())
        self.assertNotIn("long-origin",out.getvalue())
        verbose = io.StringIO()
        render_view(result,"list",verbose=True,out=verbose,width=80)
        self.assertIn("ORIGIN:",verbose.getvalue())
        self.assertIn("long-origin",verbose.getvalue())

    def test_human_output_narrow_width_escape_and_unknown(self):
        result = wire.result_of(self.query(UserIdentity("dave",1000),QuerySpec(view="list")))
        result["sessions"][0]["session"]["remote_host"]="evil\x1b[31m\n\u202e"
        out = io.StringIO()
        render_view(result,"list",verbose=True,out=out,width=44)
        text = out.getvalue()
        self.assertNotIn("\x1b",text)
        self.assertNotIn("\u202e",text)
        self.assertIn("closing",text)
        self.assertIn("Session key:",text)
        self.assertIn("limited",text)


class CLIInvocationTests(unittest.TestCase):
    def test_filters_and_json_unavailable(self):
        call=Mock(side_effect=wire.RemoteError(503))
        out=io.StringIO()
        self.assertEqual(cli.main(["list","--all","--host","fixture","--uid","1000","--user","dave","--json"],
                                  call=call,out=out),4)
        self.assertFalse(json.loads(out.getvalue())["ok"])
        args=call.call_args.args
        self.assertEqual(args[1],"query")
        self.assertEqual(args[2]["host_name"],"fixture")
        self.assertEqual(args[2]["uid"],1000)
        self.assertNotIn("identity",args[2])
        self.assertEqual(call.call_args.kwargs["listener_uid"],0)

    def test_minimum_age_parser_both_commands(self):
        for main in (cli.main, admin_cli.main):
            for value, seconds in (("0", 0), ("30", 30), ("30s", 30), ("30m", 1800),
                                   ("8h", 28800), ("7d", 604800), ("2w", 1209600),
                                   (str(MAX_AGE_SECONDS), MAX_AGE_SECONDS)):
                call = Mock(side_effect=wire.RemoteError(503))
                self.assertEqual(main(["list", "--min-age", value, "--json"], call=call, out=io.StringIO()), 4)
                self.assertEqual(call.call_args.args[2]["min_age_seconds"], seconds)
            for args in (["list", "--min-age", value] for value in
                         ("-1", "1.5h", "NaN", "1x", "1h30m", "", "9"*80, str(MAX_AGE_SECONDS+1))):
                call = Mock()
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as exc:
                    main(args, call=call)
                self.assertEqual(exc.exception.code, 2)
                call.assert_not_called()
            for command in ("hosts", "status"):
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    main([command, "--min-age", "5s"], call=Mock())
        for value in (-1, True, 1.5, "5", MAX_AGE_SECONDS+1):
            with self.assertRaises(AuthenticationError):
                wire.query(dict(wire.normalized(QuerySpec(view="list")), min_age_seconds=value))
        with self.assertRaises(AuthenticationError):
            wire.query(dict(wire.normalized(QuerySpec(view="status")), min_age_seconds=5))

    def test_admin_confirmation_and_uncertain_outcome(self):
        host=fresh_id()
        base=["remove","--host",host,"--all-host","--reason","fixture","--json"]
        call=Mock(side_effect=wire.RemoteError(408))
        with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as exc:
            admin_cli.main(base,call=call)
        self.assertEqual(exc.exception.code,2)
        call.assert_not_called()
        out=io.StringIO()
        self.assertEqual(admin_cli.main(base+["--confirm"],call=call,out=out),4)
        self.assertTrue(json.loads(out.getvalue())["error"]["outcome_unknown"])
        self.assertEqual(call.call_count,1)
        self.assertEqual(call.call_args.args[2]["scope"],{"host_id":host,"owner":None,"key":None})

    def test_enroll_public_only_and_independent_approval(self):
        with TemporaryDirectory() as directory:
            key=signer()
            p=Path(directory)/"public"
            p.write_text(key.public.canonical_key+" fixture\n")
            args=["enroll","--machine-derivative",MACHINE_A,"--public-key",str(p),"--reason","fixture","--json"]
            call=Mock(return_value={"host_id":fresh_id(),"credential_ref":key.public.credential_ref})
            with patch("rollcall.server.admin_cli.CryptoPolicy.system",return_value=POLICY):
                self.assertEqual(admin_cli.main(args,call=call,out=io.StringIO()),0)
                self.assertEqual(call.call_args.args[2]["public_key"],key.public.canonical_key)
                p.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\nsecret\n")
                call.reset_mock()
                with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                    admin_cli.main(args,call=call)
                call.assert_not_called()
            args=["approve-instance","--host",fresh_id(),"--boot",fresh_id(),
                  "--credential",key.public.credential_ref,"--no-prior-boot","--reason","fixture","--json"]
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                admin_cli.main(args,call=call)
            call.assert_not_called()
            self.assertEqual(admin_cli.main(args+["--confirm-independent-verification"],call=call,out=io.StringIO()),0)
            self.assertIsNone(call.call_args.args[2]["expected_prior_boot"])

    def test_routine_enrollment_default_reason_and_conflict_requires_reason(self):
        with TemporaryDirectory() as directory:
            key=signer()
            p=Path(directory)/"public"
            p.write_text(key.public.canonical_key+"\n")
            args=["enroll","--machine-derivative",MACHINE_A,"--public-key",str(p),"--json"]
            call=Mock(return_value={"host_id":fresh_id(),"credential_ref":key.public.credential_ref})
            with patch("rollcall.server.admin_cli.CryptoPolicy.system",return_value=POLICY):
                self.assertEqual(admin_cli.main(args,call=call,out=io.StringIO()),0)
                self.assertEqual(call.call_args.args[2]["reason"],"Initial host enrollment")
                call.reset_mock()
                with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                    admin_cli.main(args+["--confirm-duplicate-machine"],call=call)
                call.assert_not_called()
                self.assertEqual(admin_cli.main(args+["--confirm-duplicate-machine","--reason","verified separate host"],
                                                call=call,out=io.StringIO()),0)
                self.assertEqual(call.call_args.args[2]["reason"],"verified separate host")
                self.assertTrue(call.call_args.args[2]["confirm_duplicate_machine"])
                call.reset_mock()
                with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                    admin_cli.main(args+["--reason",""],call=call)
                call.assert_not_called()
            host_args=["--host",fresh_id()]
            cases=(["disable"],["enable"],["remove","--all-host","--confirm"],
                   ["rotate","--public-key",str(p)],["revoke","--credential",key.public.credential_ref],
                   ["approve-instance","--boot",fresh_id(),"--credential",key.public.credential_ref,
                    "--no-prior-boot","--confirm-independent-verification"])
            for command in cases:
                with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit):
                    admin_cli.main(command+host_args,call=call)
            call.assert_not_called()

    def test_regular_file_is_not_a_trusted_socket(self):
        with TemporaryDirectory() as directory:
            path = Path(directory)/"query.sock"
            path.write_text("not a socket")
            with self.assertRaises(AuthenticationError):
                protected_local_call(path,"query",{},listener_uid=0,timeout=1)

    def test_help_version_no_transport(self):
        for main in (cli.main,admin_cli.main):
            for option in ("--help","--version"):
                call=Mock()
                with contextlib.redirect_stdout(io.StringIO()),self.assertRaises(SystemExit) as exc:
                    main([option],call=call)
                self.assertEqual(exc.exception.code,0)
                call.assert_not_called()


class QueryHelperTests(unittest.TestCase):
    def exchange(self,request,call,resolve):
        config=ClientConfig(repository_origin=AUDIENCE,key_path=Path("/fixture"))
        identity=HostIdentity(fresh_id(),fresh_id(),MACHINE_A)
        client,accepted=socket.socketpair()
        thread=threading.Thread(target=serve_query,args=(accepted,config,identity,wire.Deadline(2)),
                                kwargs={"resolve":resolve,"call":call})
        thread.start()
        with client:
            wire.send_frame(client,request,wire.Deadline(2))
            response=wire.receive_frame(client,wire.Deadline(2))
        thread.join(3)
        self.assertFalse(thread.is_alive())
        return response

    def test_kernel_peer_and_explicit_filter_not_identity(self):
        resolve=Mock(side_effect=lambda user,deadline:UserIdentity("fixture",user))
        call=Mock(return_value={"sessions":[]})
        q=wire.normalized(QuerySpec(uid=1234,username="someone",view="list",min_age_seconds=1800))
        response=self.exchange({"version":1,"operation":"query","body":q},call,resolve)
        self.assertEqual(response["status"],200)
        self.assertEqual(resolve.call_args.args[0],os.getuid())
        attested=wire.attested_query(call.call_args.kwargs["body"])
        self.assertEqual(attested.identity.uid,os.getuid())
        self.assertEqual(attested.query.uid,1234)
        self.assertEqual(attested.query.min_age_seconds,1800)
        self.assertEqual(call.call_args.kwargs["purpose"],"read")
        self.assertLessEqual(call.call_args.kwargs["timeout"],2)

    def test_forged_identity_and_privileged_operation_not_signed(self):
        call=Mock()
        resolve=Mock()
        for req in ({"version":1,"operation":"remove","body":{}},
                    {"version":1,"operation":"query","body":{"identity":{"username":"root","uid":0},"query":{}}}):
            self.assertEqual(self.exchange(req,call,resolve)["status"],400)
        call.assert_not_called()
        resolve.assert_not_called()
        q=wire.normalized(QuerySpec())
        resolve=Mock(return_value=UserIdentity("forged",(os.getuid()+1)%10000))
        self.assertEqual(self.exchange({"version":1,"operation":"query","body":q},call,resolve)["status"],403)
        call.assert_not_called()

    def test_bounded_slots_no_pending_queue(self):
        listener=QueryListener(ClientConfig(),HostIdentity(fresh_id(),fresh_id(),MACHINE_A))
        listener.pool=Mock()
        first,second,third=Mock(),Mock(),Mock()
        self.assertTrue(listener._dispatch(first))
        self.assertTrue(listener._dispatch(second))
        self.assertFalse(listener._dispatch(third))
        third.close.assert_called_once()
        self.assertEqual(listener.pool.submit.call_count,2)


if __name__=="__main__":
    unittest.main()
