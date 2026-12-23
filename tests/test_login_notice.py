# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated terminal quiet-login preference tests; no PAM or live sessions."""
import io
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

from rollcall.client import login_notice
from rollcall.client.notice_protocol import TOKEN_ENV


class QuietLoginTests(unittest.TestCase):
    def setUp(self):
        home = TemporaryDirectory()
        self.addCleanup(home.cleanup)
        self.notice_home = home.name

    def test_terminal_helper_honors_hushlogin_before_any_claim_or_output(self):
        # The same helper is used for interactive console and SSH sessions.
        stdin = Mock()
        stdin.isatty.return_value = True
        out = io.StringIO()
        out.isatty = lambda: True
        call = Mock(return_value={"text": "hello"})
        marker = Path(self.notice_home) / ".hushlogin"
        marker.touch()
        for token in ("a"*64, "unavailable:socket", "invalid"):
            with self.subTest(token=token):
                environ = {"HOME": self.notice_home, TOKEN_ENV: token}
                self.assertEqual(login_notice.main([], call=call, stdin=stdin, out=out,
                                                   environ=environ), 0)
                self.assertNotIn(TOKEN_ENV, environ)
                self.assertEqual(out.getvalue(), "")
                call.assert_not_called()
        marker.unlink()
        login_notice.main([], call=call, stdin=stdin, out=out,
                          environ={"HOME": self.notice_home, TOKEN_ENV: "a"*64})
        self.assertEqual(out.getvalue(), "hello\n")
        call.assert_called_once()

    def test_hushlogin_missing_home_fallback_and_unavailable_home(self):
        marker = Path(self.notice_home) / ".hushlogin"
        with patch.object(login_notice.pwd, "getpwuid") as lookup:
            lookup.return_value.pw_dir = self.notice_home
            self.assertFalse(login_notice.hush_login({}))
            marker.touch()
            self.assertTrue(login_notice.hush_login({}))
            lookup.side_effect = KeyError
            self.assertTrue(login_notice.hush_login({}))
        with patch.object(login_notice.os, "stat", side_effect=PermissionError):
            self.assertTrue(login_notice.hush_login({"HOME": self.notice_home}))


if __name__ == "__main__":
    unittest.main()
