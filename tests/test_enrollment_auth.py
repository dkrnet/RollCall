# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated REST password boundary tests; never touch live PAM or accounts."""
import socket
import unittest
from unittest.mock import Mock, patch

from rollcall.common import wire
from rollcall.common.auth_protocol import AuthenticationError, UserIdentity
from rollcall.common.local_identity import PeerCredentials
from rollcall.server.enrollment_auth import EnrollmentAuthenticator
from rollcall.server.pam_auth import serve, verify_password


class EnrollmentAuthTests(unittest.TestCase):
    def test_private_socket_identity_and_response(self):
        identity = UserIdentity("fixture", 1001)
        auth = Mock(return_value=identity)
        left, right = socket.socketpair()
        with left, right, patch("rollcall.server.pam_auth.peer_credentials",
                                return_value=PeerCredentials(1, 1000, 1000)):
            wire.send_frame(right, {"username": "fixture", "password": "fixture-secret"}, wire.Deadline(1))
            serve(left, repository_uid=1000, authenticate=auth)
            self.assertEqual(wire.result_of(wire.receive_frame(right, wire.Deadline(1))), wire.normalized(identity))
            auth.assert_called_once_with("fixture", "fixture-secret")
        left, right = socket.socketpair()
        with left, right, patch("rollcall.server.pam_auth.peer_credentials",
                                return_value=PeerCredentials(1, 1001, 1001)):
            auth.reset_mock()
            serve(left, repository_uid=1000, authenticate=auth)
            auth.assert_not_called()

    def test_authentication_error_is_generic(self):
        left, right = socket.socketpair()
        with left, right, patch("rollcall.server.pam_auth.peer_credentials",
                                return_value=PeerCredentials(1, 1000, 1000)):
            wire.send_frame(right, {"username": "fixture", "password": "fixture-secret"}, wire.Deadline(1))
            serve(left, repository_uid=1000, authenticate=Mock(side_effect=AuthenticationError("fixture-secret")))
            result = wire.receive_frame(right, wire.Deadline(1))
            self.assertEqual(result, {"status": 403, "body": wire.error(403)})

    def test_pam_nss_failure_logs_fixed_category(self):
        nss = Mock()
        nss.user_by_name.side_effect = KeyError("fixture-secret")
        with self.assertLogs("rollcall.server.pam_auth", "WARNING") as events:
            with self.assertRaises(AuthenticationError):
                verify_password("fixture-name", "fixture-secret", nss=nss)
        self.assertIn("canonical NSS account lookup failed", events.output[0])
        self.assertNotIn("fixture-secret", events.output[0])
        self.assertNotIn("fixture-name", events.output[0])

    def test_global_budget_and_root_listener(self):
        now = [0]
        call = Mock(return_value=(200, wire.success({"username": "fixture", "uid": 1001})))
        auth = EnrollmentAuthenticator("/fixture", clock=lambda: now[0], call=call)
        for _ in range(5):
            self.assertEqual(auth("fixture", "secret"), UserIdentity("fixture", 1001))
        self.assertEqual(call.call_args.kwargs["listener_uid"], 0)
        with self.assertRaises(wire.RemoteError) as error:
            auth("other", "secret")
        self.assertEqual(error.exception.status, 429)
        now[0] = 61
        self.assertEqual(auth("fixture", "secret").uid, 1001)
        auth.active = True
        with self.assertRaises(wire.RemoteError):
            auth("fixture", "secret")
        with self.assertRaises(AuthenticationError):
            auth("fixture", "")
