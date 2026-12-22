# SPDX-License-Identifier: AGPL-3.0-only
"""RT-API-001, RT-ADMIN-001, RT-TIME-001: isolated wire, peer and TLS regressions."""
import io
import os
import socket
import ssl
import struct
import threading
import time
import unittest
from dataclasses import asdict
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer  # TEST FIXTURE ONLY
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from rollcall.client.https import authenticated_call
from rollcall.common import wire
from rollcall.common.auth_protocol import GENERATION_DIGEST, RequestClaim, UserIdentity
from rollcall.common.models import AttestedQuery, HostAttributes, Position, QuerySpec, Report, SessionObservation
from rollcall.common.local_identity import PeerCredentials
from rollcall.server.api import API
from rollcall.server.authentication import CentralAuthority
from rollcall.server.authorization import Authorizer
from rollcall.server.nss_worker import BoundedAuthorizer
from rollcall.server.config import ServerConfig, load_server_config
from rollcall.common.config import ConfigurationError
from rollcall.server.service import Service, serve_connection
from rollcall.server.storage import Repository
from rollcall.server.wsgi import create_application
from test_authentication import FakeNSS, MACHINE_A, POLICY, fresh_id, signer

AUDIENCE = "https://repository.example.test"


class WireTests(unittest.TestCase):
    def test_reject_malformed_and_oversized_json(self):
        for body in [b'{"x":1,"x":2}', b'{"x":1.0}', b'{"x":NaN}', b'{"x":999999999999999999999999}',
                     b'\xff', b'[' * 2000, b'{} trailing']:
            with self.assertRaises(wire.WireError):
                wire.decode(body)
        with self.assertRaises(wire.LimitExceeded):
            wire.decode(b"123", maximum=2)
        with self.assertRaises(wire.WireError):
            wire.object_fields({"uid": 1000, "admin": True}, ("uid",))
        for origin in ("http://host", "https://host/", "https://a@host", "https://host#",
                       "https://host:0", "https://HOST", "https://host?x", "https://host:443/path"):
            with self.assertRaises(wire.WireError):
                wire.https_origin(origin)
        self.assertEqual(wire.https_origin("https://host:8443"), ("host", 8443))

    def test_frame_deadline_cumulative_trickle_and_bounds(self):
        left, right = socket.socketpair()
        with left, right:
            def drip():
                try:
                    for byte in struct.pack("!I", 50) + b" " * 50:
                        right.sendall(bytes([byte]))
                        time.sleep(.03)
                except OSError:
                    pass
            thread = threading.Thread(target=drip, daemon=True)
            thread.start()
            start = time.monotonic()
            with self.assertRaises(TimeoutError):
                wire.receive_frame(left, wire.Deadline(.13))
            self.assertLess(time.monotonic() - start, .8)
        thread.join(1)
        left, right = socket.socketpair()
        with left, right:
            right.sendall(struct.pack("!I", wire.MAX_FRAME + 1))
            with self.assertRaises(wire.LimitExceeded):
                wire.receive_frame(left, wire.Deadline(1))


    def test_socket_timeout_normalized_read_write(self):
        # Python 3.9 socket.timeout is not a TimeoutError subclass.
        connection = Mock()
        connection.recv.side_effect = socket.timeout("fixture")
        with self.assertRaises(wire.DeadlineExceeded):
            wire.receive_frame(connection, wire.Deadline(1))
        connection.sendall.side_effect = socket.timeout("fixture")
        with self.assertRaises(wire.DeadlineExceeded):
            wire.send_frame(connection, {}, wire.Deadline(1))

    def test_transport_limits_config(self):
        with TemporaryDirectory() as directory:
            config = Path(directory) / "server.conf"
            config.write_text("[transport]\nremote_workers=3\nlocal_workers=2\nrequest_timeout_seconds=4\nnss_timeout_seconds=1\n")
            self.assertEqual(load_server_config(config).remote_workers, 3)
            for settings in ("remote_workers=0", "local_workers=65", "request_timeout_seconds=61",
                             "nss_timeout_seconds=6", "remote_workers=1.5"):
                config.write_text("[transport]\n" + settings + "\n")
                with self.assertRaises(ConfigurationError):
                    load_server_config(config)

    def test_unavailable_not_empty_and_bounded_nss_failure(self):
        self.assertEqual(wire.result_of({"status": 200, "body": wire.success({"sessions": []})}),
                         {"sessions": []})
        with self.assertRaises(wire.RemoteError):
            wire.result_of({"status": 503, "body": wire.error(503)})
        identity = UserIdentity("dave", 1000)
        authorizer = BoundedAuthorizer(ServerConfig())
        with patch("rollcall.server.nss_worker.subprocess.run", side_effect=TimeoutError):
            # OSError includes TimeoutError.
            self.assertEqual(authorizer.attested_read(identity).owner, identity)
            self.assertFalse(authorizer.attested_read(identity).read_all)


class APITests(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.repository = Repository(Path(self.directory.name))
        self.repository.initialize()
        self.authority = CentralAuthority(self.repository, AUDIENCE, authorizer=Authorizer(nss=FakeNSS()),
                                          crypto_policy=POLICY)
        self.api = API(self.authority, clock=lambda: 100)
        self.key = signer()
        self.boot = fresh_id()
        self.local_peer = patch("rollcall.server.authorization.peer_credentials",
                                side_effect=lambda user: PeerCredentials(42, user, 10))
        self.local_peer.start()
        self.addCleanup(self.local_peer.stop)
        result = self.local("enroll", {"derived_machine_id": MACHINE_A, "public_key": self.key.public.canonical_key,
                                      "reason": "fixture", "kind": "ssh_host",
                                      "attributes": wire.normalized(HostAttributes()),
                                      "confirm_duplicate_machine": False})
        self.host = wire.result_of(result)["host_id"]
        self.generation = wire.result_of(self.call("generation", {"action": "open_generation"},
                                                   GENERATION_DIGEST))["generation"]

    def local(self, operation, body, user=1002):
        return self.api.local(user, {"version": 1, "operation": operation, "body": body})

    def proof(self, purpose, data, digest):
        claim = RequestClaim(self.host, self.key.public.credential_ref, MACHINE_A, self.boot, purpose, digest)
        response = self.api.network({"route": "/v1/challenges", "body": asdict(claim)})
        issued = wire.challenge(wire.result_of(response))
        signature = self.key.sign(issued, expected=claim, audience=AUDIENCE)
        return wire.proof_body(issued.nonce, signature, data)

    def call(self, purpose, data, digest):
        path = next(p for p, intent in wire.NETWORK_ROUTES.items() if intent == purpose)
        return self.api.network({"route": path, "body": self.proof(purpose, data, digest)})

    def test_signed_roundtrip_retry_and_local_mutation_boundary(self):
        report = Report(self.host, self.boot, Position(self.generation, 1), "established",
                        (SessionObservation("1", "dave", 1000, 50, 50),))
        data = wire.normalized(report)
        proof = self.proof("report", data, report.digest())
        request = {"route": "/v1/reports", "body": proof}
        self.assertEqual(wire.result_of(self.api.network(request))["updated"], 1)
        self.assertEqual(self.api.network(request)["status"], 403)
        self.assertTrue(wire.result_of(self.call("report", data, report.digest()))["duplicate"])
        query = AttestedQuery(UserIdentity("dave", 1000))
        result = wire.result_of(self.call("read", wire.normalized(query), query.digest()))
        self.assertEqual(len(result["sessions"]), 1)
        other = AttestedQuery(UserIdentity("dave", 1001))
        self.assertEqual(wire.result_of(self.call("read", wire.normalized(other), other.digest()))["sessions"], [])
        elevated = AttestedQuery(UserIdentity("dave", 1000), QuerySpec(all_sessions=True))
        self.assertEqual(self.call("read", wire.normalized(elevated), elevated.digest())["status"], 403)
        remove = {"scope": {"host_id": self.host, "key": None, "owner": None},
                  "reason": "fixture", "confirm_bulk": True}
        self.assertEqual(self.api.network({"route": "/v1/remove", "body": remove})["status"], 404)
        self.assertEqual(self.local("remove", remove, user=1002)["status"], 403)
        self.assertEqual(wire.result_of(self.local("remove", remove, user=1001)), {"removed": 1})

    def test_https_enrollment_requires_pam_and_group_and_reuses_binding(self):
        from rollcall.common.auth_protocol import AuthenticationError
        body = {"username": "enroller", "password": "fixture", "derived_machine_id": MACHINE_A,
                "public_key": self.key.public.canonical_key, "kind": "ssh_host",
                "attributes": wire.normalized(HostAttributes())}
        request = {"route": "/v1/enrollments", "body": body}
        with self.assertLogs("rollcall.server.authentication", "WARNING") as events:
            self.assertEqual(self.api.network(request), {"status": 403, "body": wire.error(403)})
            self.assertEqual(self.api.network(request)["status"], 403)
        self.assertEqual(len(events.output), 1)
        self.assertIn("API enrollment disabled", events.output[0])
        helper = Mock(side_effect=AuthenticationError("fixture-secret"))
        self.authority.enrollment_authenticator = helper
        with self.assertLogs("rollcall.server.authentication", "WARNING") as events:
            self.assertEqual(self.api.network(request), {"status": 403, "body": wire.error(403)})
        self.assertNotIn("fixture-secret", "".join(events.output))
        self.assertIn("authentication failure", "".join(events.output))
        helper.side_effect = None
        with self.assertLogs("rollcall.server.authentication", "WARNING") as events:
            for identity in (UserIdentity("dave", 1000), UserIdentity("root", 0)):
                helper.return_value = identity
                self.assertEqual(self.api.network(request)["status"], 403)
        self.assertEqual(len(events.output), 1)
        self.assertIn("required enrollment group missing", events.output[0])
        helper.side_effect = wire.RemoteError(429)
        with self.assertLogs("rollcall.server.authentication", "WARNING") as events:
            self.assertEqual(self.api.network(request), {"status": 429, "body": wire.error(429)})
        self.assertIn("rate limit", events.output[0])
        helper.side_effect = None
        helper.return_value = UserIdentity("enroller", 1002)
        with patch.object(self.authority.authorizer.nss, "groups_for_user",
                          side_effect=OSError("fixture-secret")):
            with self.assertLogs("rollcall.server.authentication", "WARNING") as events:
                self.assertEqual(self.api.network(request)["status"], 403)
            self.assertIn("NSS authorization lookup failed", events.output[0])
            self.assertNotIn("fixture-secret", events.output[0])
        duplicate = dict(body, public_key=signer().public.canonical_key)
        with self.assertLogs("rollcall.server.authentication", "WARNING") as events:
            self.assertEqual(self.api.network({"route": "/v1/enrollments", "body": duplicate})["status"], 403)
        self.assertIn("duplicate machine identity", events.output[0])
        expected = {"host_id": self.host, "credential_ref": self.key.public.credential_ref}
        self.assertEqual(wire.result_of(self.api.network(request)), expected)
        self.assertEqual(wire.result_of(self.api.network(request)), expected)
        self.authority.authorizer.nss.memberships["root"] = [2002]
        helper.return_value = UserIdentity("root", 0)
        body["username"] = "root"
        self.assertEqual(wire.result_of(self.api.network(request)), expected)
        body["confirm_duplicate_machine"] = True
        self.assertEqual(self.api.network(request)["status"], 400)

    def test_local_enrollment_retry_returns_original_wire_identity(self):
        body = {"derived_machine_id": MACHINE_A, "public_key": self.key.public.canonical_key,
                "reason": "repeat install", "kind": "ssh_host",
                "attributes": wire.normalized(HostAttributes(hostname="reinstalled")),
                "confirm_duplicate_machine": False}
        expected = {"host_id": self.host, "credential_ref": self.key.public.credential_ref}
        self.assertEqual(wire.result_of(self.local("enroll", body)), expected)
        self.assertEqual(self.local("enroll", body, user=1000)["status"], 403)
        self.assertEqual(self.api.network({"route": "/v1/enroll", "body": body})["status"], 404)
        with self.repository.transaction() as tx:
            self.assertEqual(len(list(tx.hosts())), 1)
            self.assertEqual([a.action for a in tx.enrollment_audit_entries(self.host)],
                             ["enroll"])

    def test_wrong_body_and_invalid_scope_do_not_delete(self):
        report = Report(self.host, self.boot, Position(self.generation, 1), "inventory", (), complete=True)
        data = wire.normalized(report)
        body = self.proof("report", data, report.digest())
        body["body"]["complete"] = False
        self.assertEqual(self.api.network({"route": "/v1/reports", "body": body})["status"], 403)
        self.assertEqual(self.api.network({"route": "/v1/reports", "body": {"nonce": "x"}})["status"], 400)
        self.assertEqual(self.api.network({"route": "/v1/challenges", "body": {"username": "root"}})["status"], 400)
        self.assertEqual(self.api.local(0, {"version": True, "operation": "enroll", "body": {}})["status"], 400)

    def test_proxy_peer_and_interface_are_independent(self):
        left, right = socket.socketpair()
        with left, right:
            thread = threading.Thread(target=serve_connection, args=(self.api, right),
                                      kwargs={"local": False, "proxy_uid": os.geteuid(),
                                              "deadline": wire.Deadline(1)})
            thread.start()
            wire.send_frame(left, {"route": "/v1/enroll", "body": {}}, wire.Deadline(1))
            self.assertEqual(wire.receive_frame(left, wire.Deadline(1))["status"], 404)
            thread.join(1)
        left, right = socket.socketpair()
        with left, right:
            serve_connection(self.api, right, local=False, proxy_uid=(os.geteuid()+1) % 4294967294,
                             deadline=wire.Deadline(1))
            self.assertEqual(left.recv(1), b"")


    def test_wsgi_to_private_unix_listener_actual_framing(self):
        path = Path(self.directory.name) / "proxy.sock"
        try:
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            listener.bind(str(path))
            listener.listen(1)
        except PermissionError:
            self.skipTest("Execution sandbox prohibits isolated Unix listener")
        with listener:
            listener.settimeout(2)
            def once():
                connection, _ = listener.accept()
                serve_connection(self.api, connection, local=False, proxy_uid=os.geteuid(), deadline=wire.Deadline(2))
            thread = threading.Thread(target=once, daemon=True)
            thread.start()
            app = create_application(path, listener_uid=os.geteuid())
            claim = RequestClaim(self.host, self.key.public.credential_ref, MACHINE_A, self.boot,
                                 "generation", GENERATION_DIGEST)
            raw = wire.encode(asdict(claim))
            env = {"wsgi.url_scheme": "https", "PATH_INFO": "/v1/challenges", "QUERY_STRING": "",
                   "REQUEST_METHOD": "POST", "CONTENT_TYPE": "application/json",
                   "CONTENT_LENGTH": str(len(raw)), "wsgi.input": io.BytesIO(raw)}
            status = []
            reply = wire.decode(b"".join(app(env, lambda s, h: status.append(int(s.split()[0])))))
            self.assertEqual(status, [200])
            issued = wire.challenge(reply["result"])
            self.assertEqual(issued.claim, claim)
            thread.join(2)

    def test_saturation_never_queues_and_local_slots_reserved(self):
        service = Service(self.api, os.geteuid(), remote_workers=1, local_workers=1, timeout=.15)
        self.addCleanup(service.close)
        a, b = socket.socketpair()
        c, d = socket.socketpair()
        e, f = socket.socketpair()
        with a, b, c, d, e, f:
            self.assertTrue(service._dispatch(b, False))
            self.assertFalse(service._dispatch(d, False))
            self.assertTrue(service._dispatch(f, True))
            self.assertEqual(c.recv(1), b"")

    def test_wsgi_rejects_plaintext_and_local_routes_before_forwarding(self):
        application = create_application("/not-used", listener_uid=0)
        def invoke(**updates):
            data = b"{}"
            env = {"wsgi.url_scheme": "https", "PATH_INFO": "/v1/challenges", "QUERY_STRING": "",
                   "REQUEST_METHOD": "POST", "CONTENT_TYPE": "application/json",
                   "CONTENT_LENGTH": str(len(data)), "wsgi.input": io.BytesIO(data)}
            env.update(updates)
            status = []
            response = application(env, lambda s, h: status.append(int(s.split()[0])))
            return status[0], wire.decode(b"".join(response))
        with patch("rollcall.server.wsgi.exchange", return_value=(200, wire.success({}))) as forward:
            self.assertEqual(invoke(**{"wsgi.url_scheme": "http", "HTTP_X_FORWARDED_PROTO": "https"})[0], 403)
            self.assertEqual(invoke(PATH_INFO="/v1/enroll")[0], 404)
            self.assertEqual(invoke(REQUEST_METHOD="GET")[0], 405)
            self.assertEqual(invoke(CONTENT_LENGTH=str(wire.MAX_BODY + 1))[0], 413)
            self.assertEqual(invoke(CONTENT_LENGTH="4")[0], 400)
            self.assertEqual(invoke(CONTENT_TYPE="text/plain")[0], 415)
            forward.assert_not_called()
            self.assertEqual(invoke()[0], 200)
            forward.assert_called_once()
        with patch("rollcall.server.wsgi.exchange", side_effect=OSError):
            self.assertEqual(invoke(), (503, wire.error(503)))


class TLSFixtureTests(unittest.TestCase):
    def test_https_real_verified_tls_and_wrong_hostname(self):
        # Ephemeral loopback only; never contact a real repository or modify system trust.
        try:
            server = HTTPServer(("127.0.0.1", 0), BaseHTTPRequestHandler)
        except PermissionError:
            self.skipTest("Execution sandbox prohibits isolated loopback listener")
        with server, TemporaryDirectory() as directory:
            path = Path(directory)
            tls_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
            now = datetime.now(timezone.utc)
            cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                    .public_key(tls_key.public_key()).serial_number(x509.random_serial_number())
                    .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
                    .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
                    .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
                    .sign(tls_key, hashes.SHA256()))
            cert_file, tls_file, host_file = path / "cert.pem", path / "tls.pem", path / "host.pem"
            cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
            tls_file.write_bytes(tls_key.private_bytes(serialization.Encoding.PEM,
                                                      serialization.PrivateFormat.PKCS8,
                                                      serialization.NoEncryption()))
            host_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            host_file.write_bytes(host_key.private_bytes(serialization.Encoding.PEM,
                                                        serialization.PrivateFormat.PKCS8,
                                                        serialization.NoEncryption()))
            host_file.chmod(0o600)
            from rollcall.common.host_keys import HostSigner
            key = HostSigner(host_key, POLICY)
            origin = "https://localhost:" + str(server.server_port)
            repo = Repository(path)
            repo.initialize()
            authority = CentralAuthority(repo, origin, authorizer=Authorizer(nss=FakeNSS()), crypto_policy=POLICY)
            with patch("rollcall.server.authorization.peer_credentials", return_value=PeerCredentials(42, 1002, 10)):
                host, _ = authority.enroll(None, derived_machine_id=MACHINE_A, public_key=key.public.canonical_key,
                                           at_us=1, reason="fixture")
            api = API(authority)
            seen = []
            class Handler(BaseHTTPRequestHandler):
                def do_POST(self):
                    seen.append(self.path)
                    if getattr(server, "slow", False):
                        time.sleep(.8)
                        return
                    body = wire.decode(self.rfile.read(int(self.headers["Content-Length"])))
                    response = api.network({"route": self.path, "body": body})
                    data = wire.encode(response["body"])
                    self.send_response(response["status"])
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)

                def log_message(self, *args):
                    pass
            server.RequestHandlerClass = Handler
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert_file, tls_file)
            server.socket = context.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            kwargs = {"origin": origin, "key_path": host_file, "host_id": host, "boot_id": fresh_id(),
                      "machine_derivative": MACHINE_A, "purpose": "generation",
                      "body": {"action": "open_generation"}, "ca_file": cert_file}
            try:
                self.assertEqual(authenticated_call(**kwargs), {"generation": 1})
                self.assertEqual(seen, ["/v1/challenges", "/v1/generations"])
                for changed in ({"origin": origin.replace("localhost", "127.0.0.1")}, {"ca_file": None},
                                {"origin": origin.replace("https:", "http:")}):
                    with self.assertRaises(wire.RemoteError):
                        authenticated_call(**{**kwargs, **changed})
                self.assertEqual(len(seen), 2)  # no proof/request sent on failed TLS
                from rollcall.client.enrollment import enroll
                authority.enrollment_authenticator = Mock(return_value=UserIdentity("enroller", 1002))
                enrollment = {"username": "enroller", "password": "fixture-secret",
                              "derived_machine_id": MACHINE_A, "public_key": key.public.canonical_key,
                              "kind": "ssh_host", "attributes": wire.normalized(HostAttributes())}
                self.assertEqual(enroll(origin, cert_file, enrollment),
                                 {"host_id": host, "credential_ref": key.public.credential_ref})
                self.assertEqual(seen[-1], "/v1/enrollments")
                authority.enrollment_authenticator.assert_called_once_with("enroller", "fixture-secret")
                with self.assertRaises(wire.RemoteError):
                    enroll(origin.replace("localhost", "127.0.0.1"), cert_file, enrollment)
                authority.enrollment_authenticator.assert_called_once()
                server.slow = True
                start = time.monotonic()
                with self.assertRaises(wire.RemoteError) as unavailable:
                    authenticated_call(**kwargs, timeout=.4, connection_timeout=.3)
                self.assertEqual(unavailable.exception.status, 408)
                self.assertLess(time.monotonic() - start, 1.5)
            finally:
                server.shutdown()
                thread.join(2)


if __name__ == "__main__":
    unittest.main()
