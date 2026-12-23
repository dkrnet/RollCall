# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated RPM client setup tests; no real HTTPS, systemd or machine identities."""
import argparse
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import sys
import subprocess
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch
from contextlib import redirect_stderr, redirect_stdout

from rollcall.client import setup

HOST = "00000000-0000-4000-8000-000000000001"
DERIVATIVE = "a" * 64
CA = b"fixture CA"
VALIDATE_CA = setup.validate_ca
SELECT_KEY = setup.select_key
ENROLL_API = setup.enroll_api
PUBLIC = SimpleNamespace(canonical_key="ssh-rsa AAAA", credential_ref="fixture")


class SetupTests(unittest.TestCase):
    def test_endpoint(self):
        self.assertEqual(setup.origin_for("Repo.Example", 8443), "https://repo.example:8443")
        self.assertEqual(setup.origin_for("repo.example", 443), "https://repo.example")
        for host in ("-oProxyCommand", "a@b", "https://repo", "a..b", "a;id", "a.-b"):
            with self.assertRaises(setup.SetupError):
                setup.origin_for(host, 8443)

    def test_key_fallback_and_saved_key_no_regeneration(self):
        fake = SimpleNamespace(CryptoPolicy=SimpleNamespace(system=lambda: object()))
        dedicated = self.state / "host-key"
        self.state.mkdir(mode=0o700)
        seen = []
        def signer(path, policy):
            seen.append(path)
            if path != dedicated:
                raise PermissionError()
            return SimpleNamespace(public=PUBLIC)
        fake.HostSigner = SimpleNamespace(from_private_file=signer)
        with patch.dict(sys.modules, {"rollcall.common.host_keys": fake}), \
                patch("rollcall.client.setup.subprocess.run") as run:
            key, kind, public = SELECT_KEY(self.state, None)
            self.assertEqual((key, kind, public), (dedicated, "dedicated", PUBLIC))
            self.assertEqual(len(seen), 4)
            self.assertIn("ssh-keygen", run.call_args.args[0][0])
            run.reset_mock()
            with self.assertRaises(setup.SetupError):
                SELECT_KEY(self.state, {"key_path": "/etc/ssh/ssh_host_rsa_key"})
            run.assert_not_called()

    def test_invalid_ca(self):
        for raw in (b"", b"-----BEGIN PRIVATE KEY-----\nabc", b"a" * (setup.MAX_CA+1)):
            with self.assertRaises(setup.SetupError):
                VALIDATE_CA(raw)

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.config = Path(directory.name) / "client.conf"
        self.config.write_text("[client]\n[login]\ndialog_modal = true\n")
        self.config.chmod(0o600)
        self.args = argparse.Namespace(repository="repo.example", port=8443, user="admin",
                                      password=None, password_file=None, password_stdin=False, ca_file=None, ca_sha256=None)
        self.state = self.config.parent / "client-setup"
        for target, values in (
                ("rollcall.client.host_identity.local_identifiers", {"return_value": (HOST, DERIVATIVE)}),
                ("rollcall.client.setup.system_ca", {"return_value": CA}),
                ("rollcall.client.setup.validate_ca", {}),
                ("rollcall.client.setup.check_tls", {}),
                ("rollcall.client.setup.select_key", {"return_value": (Path("/etc/ssh/ssh_host_rsa_key"), "ssh_host", PUBLIC)}),
                ("rollcall.client.setup.enroll_api", {"return_value": HOST}),
                ("rollcall.client.setup.start_reporter", {})):
            mocked = patch(target, **values)
            setattr(self, target.split(".")[-1], mocked.start())
            self.addCleanup(mocked.stop)

    def test_client_lifecycle_cli_standalone_confirmation_and_root(self):
        with patch.object(setup.os, "geteuid", return_value=0), \
                patch.object(setup, "restart_client") as restart, \
                patch.object(setup, "uninstall_client") as uninstall:
            for args in (["--uninstall"], ["--restart", "--yes"],
                         ["--uninstall", "--yes", "repo.example"],
                         ["--restart", "--port", "8443"], ["--restart", "--enable-pam"],
                         ["--uninstall", "--yes", "--password", "fixture-secret"],
                         ["--restart", "--uninstall"]):
                with redirect_stderr(io.StringIO()) as errors, self.assertRaises(SystemExit):
                    setup.main(args)
                self.assertNotIn("fixture-secret", errors.getvalue())
            restart.assert_not_called()
            uninstall.assert_not_called()
            self.assertEqual(setup.main(["--restart"]), 0)
            restart.assert_called_once_with()
            self.assertEqual(setup.main(["--uninstall", "--yes"]), 0)
            uninstall.assert_called_once_with()
        with patch.object(setup.os, "geteuid", return_value=1000), \
                patch.object(setup, "uninstall_client") as uninstall:
            self.assertEqual(setup.main(["--uninstall", "--yes"]), 3)
            uninstall.assert_not_called()

    def test_enable_client_requires_configuration_and_active_reporter(self):
        root = self.config.parent
        config = root / "etc/rollcall/client.conf"
        config.parent.mkdir(parents=True)
        config.write_bytes(self.config.read_bytes())
        config.chmod(0o600)
        run = Mock()
        with self.assertRaisesRegex(setup.SetupError, "Enrolled client"):
            setup.enable_client(root=root, run=run)
        run.assert_not_called()
        self.assertEqual(setup.configure(self.args, config), HOST)
        before = config.read_bytes()
        run.side_effect = subprocess.CalledProcessError(3, ["systemctl", "is-active"])
        with self.assertRaises(subprocess.CalledProcessError):
            setup.enable_client(root=root, run=run)
        run.assert_called_once_with([setup.SYSTEMCTL, "is-active", "--quiet", setup.SERVICE],
                                    check=True, timeout=10)
        run.reset_mock()
        run.side_effect = None
        for _ in range(2):
            setup.enable_client(root=root, run=run)
        self.assertEqual([call.args[0] for call in run.call_args_list], [
            [setup.SYSTEMCTL, "is-active", "--quiet", setup.SERVICE],
            [setup.SYSTEMCTL, "enable", setup.SERVICE],
            [setup.SYSTEMCTL, "is-enabled", "--quiet", setup.SERVICE],
        ] * 2)
        self.assertEqual(config.read_bytes(), before)
        with setup.setup_lock(config), self.assertRaises(BlockingIOError):
            setup.enable_client(root=root, run=run)

    def test_enable_cli_standalone_combined_and_failure(self):
        with patch.object(setup.os, "geteuid", return_value=0), \
                patch.object(setup, "configure", return_value=HOST) as enroll, \
                patch.object(setup, "enable_client") as enable, \
                patch.object(setup, "setup_lock") as lock, \
                patch("rollcall.client.pam_setup.configure_pam", return_value=("login",)) as pam:
            for args in (["--enable", "--restart"], ["--enable", "--uninstall", "--yes"],
                         ["--enable", "--disable-pam"], ["--enable", "--port", "8443"]):
                with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    setup.main(args)
            enable.assert_not_called()
            enroll.assert_not_called()
            self.assertEqual(setup.main(["--enable"]), 0)
            enable.assert_called_once_with()
            enroll.assert_not_called()
            pam.assert_not_called()
            enable.reset_mock()
            self.assertEqual(setup.main(["repo.example"]), 0)
            enable.assert_not_called()
            self.assertEqual(setup.main(["repo.example", "--enable", "--enable-pam"]), 0)
            pam.assert_called_once_with(True)
            enable.assert_called_once_with()
            enable.reset_mock()
            enroll.side_effect = setup.SetupError("fixture failure")
            self.assertEqual(setup.main(["repo.example", "--enable"]), 4)
            enable.assert_not_called()
            enroll.side_effect = None
            pam.side_effect = setup.SetupError("fixture PAM failure")
            self.assertEqual(setup.main(["repo.example", "--enable", "--enable-pam"]), 4)
            enable.assert_not_called()
            enable.side_effect = subprocess.CalledProcessError(1, ["systemctl"])
            self.assertEqual(setup.main(["--enable"]), 4)
        with patch.object(setup.os, "geteuid", return_value=1000), \
                patch.object(setup, "enable_client") as enable:
            self.assertEqual(setup.main(["--enable"]), 3)
            enable.assert_not_called()

    def test_client_uninstall_allows_fresh_enrollment(self):
        root = self.config.parent
        config = root / "etc/rollcall/client.conf"
        config.parent.mkdir(parents=True)
        config.write_bytes(self.config.read_bytes())
        config.chmod(0o600)
        defaults = root / setup.DEFAULT_CONFIG.relative_to("/")
        defaults.parent.mkdir(parents=True)
        defaults.write_bytes(self.config.read_bytes())
        defaults.chmod(0o600)
        state = config.parent / "client-setup"
        self.assertEqual(setup.configure(self.args, config), HOST)
        with patch("rollcall.client.pam_setup.configure_pam"), \
                patch.object(setup.subprocess, "run") as run:
            run.return_value.returncode = 3
            setup.uninstall_client(root=root, run=run)
        self.assertFalse((state / "state.json").exists())
        self.assertFalse((state / "ca.pem").exists())
        self.assertEqual(setup.configure(self.args, config), HOST)
        self.assertEqual(self.enroll_api.call_count, 2)
        self.assertEqual(self.system_ca.call_count, 2)

    def test_enrollment_credential_sources(self):
        # RT-ENROLL-003: all input modes produce the same credentials without echo.
        fixture = " fixture password "
        with patch("builtins.input", return_value="account") as username, \
                patch.object(setup.getpass, "getpass", return_value=fixture) as prompt:
            args = argparse.Namespace(user=None, password=None, password_file=None, password_stdin=False)
            self.assertEqual(setup.enrollment_credentials(args), ("account", fixture))
            args.user = "account"
            self.assertEqual(setup.enrollment_credentials(args), ("account", fixture))
            username.assert_called_once()
            self.assertEqual(prompt.call_count, 2)
            prompt.reset_mock()
            args.password = fixture
            self.assertEqual(setup.enrollment_credentials(args), ("account", fixture))
            args.password = None
            args.password_stdin = True
            with patch.object(sys, "stdin", SimpleNamespace(buffer=io.BytesIO(fixture.encode() + b"\n"))):
                self.assertEqual(setup.enrollment_credentials(args), ("account", fixture))
            prompt.assert_not_called()

    def test_invalid_password_and_conflicting_options(self):
        for secret in ("", "x" * 1025, "x\x00y"):
            with self.assertRaises(setup.SetupError):
                setup.enrollment_credentials(argparse.Namespace(
                    user="account", password=secret, password_file=None, password_stdin=False))
        for argv in (
                ["repo.example", "--password", "fixture-secret"],
                ["repo.example", "--password-stdin"],
                ["repo.example", "--password-file", "/fixture"],
                ["repo.example", "--user", "account", "--password-file", "/fixture", "--password-stdin"],
                ["repo.example", "--user", "account", "--password-file", "/fixture", "--password", "fixture-secret"],
                ["--disable-pam", "--user", "account", "--password-file", "/fixture"],
                ["repo.example", "--user", "account", "--password", "fixture-secret", "--password-stdin"],
                ["--enable-pam", "--user", "account", "--password", "fixture-secret"],
                ["repo.example", "--user", "account", "--password", "fixture-secret", "extra-fixture-secret"]):
            output = io.StringIO()
            with patch.object(setup.os, "geteuid", return_value=0), \
                    patch.object(setup, "configure") as configure, redirect_stderr(output):
                with self.assertRaises(SystemExit) as exc:
                    setup.main(argv)
                self.assertEqual(exc.exception.code, 2)
                configure.assert_not_called()
            self.assertNotIn("fixture-secret", output.getvalue())

    def root_file_stat(self, path, uid=0):
        # Exercise real open, file type, mode and link count on unprivileged CI.
        inode = path.stat().st_ino
        original = os.fstat
        def fstat(fd):
            info = original(fd)
            if info.st_ino == inode:
                return SimpleNamespace(st_mode=info.st_mode, st_uid=uid, st_nlink=info.st_nlink)
            return info
        return patch.object(setup.os, "fstat", side_effect=fstat)

    def test_password_file_contents_and_modes(self):
        path = self.config.parent / "password"
        fixtures = ((b" fixture password ", " fixture password "),
                    (b" fixture password \n", " fixture password "),
                    (b"x" * 1024 + b"\n", "x" * 1024),
                    ("café\n".encode(), "café"))
        for mode in (0o400, 0o600):
            for raw, expected in fixtures:
                # Recreate mode-0400 fixtures without requiring root write permission.
                if path.exists():
                    path.unlink()
                path.write_bytes(raw)
                path.chmod(mode)
                with self.root_file_stat(path):
                    args = argparse.Namespace(user="account", password=None,
                                              password_file=path, password_stdin=False)
                    self.assertEqual(setup.enrollment_credentials(args), ("account", expected))
                self.assertEqual(path.read_bytes(), raw)
        path.unlink()
        path.write_bytes(b"fixture")
        for mode in (0o644, 0o640, 0o660, 0o700, 0o200, 0o4600):
            path.chmod(mode)
            with self.root_file_stat(path), self.assertRaises(setup.SetupError):
                setup.read_password_file(path)
        path.chmod(0o600)
        with self.root_file_stat(path, uid=12345), self.assertRaises(setup.SetupError):
            setup.read_password_file(path)
        for raw in (b"", b"\n", b"\xff", b"x\x00y", b"x\ny", b"x\r\n", b"x" * 1025, b"x" * 2048):
            path.write_bytes(raw)
            with self.root_file_stat(path), self.assertRaises(setup.SetupError):
                setup.read_password_file(path)

    def test_password_file_rejects_unsafe_paths(self):
        path = self.config.parent / "password"
        path.write_bytes(b"fixture")
        path.chmod(0o600)
        symlink = self.config.parent / "symlink"
        symlink.symlink_to(path)
        hardlink = self.config.parent / "hardlink"
        os.link(path, hardlink)
        fifo = self.config.parent / "fifo"
        os.mkfifo(fifo, 0o600)
        with self.root_file_stat(path):
            for bad in (path, hardlink, symlink, fifo, self.config.parent,
                        self.config.parent / "missing"):
                with self.assertRaises(setup.SetupError):
                    setup.read_password_file(bad)

    def test_password_file_cli_accepts_explicit_username_and_path(self):
        output = io.StringIO()
        with patch.object(setup.os, "geteuid", return_value=0), \
                patch.object(setup, "configure", return_value=HOST) as configure, \
                redirect_stderr(output), redirect_stdout(output):
            self.assertEqual(setup.main(["repo.example", "--user", "account",
                                         "--password-file", "/run/fixture"]), 0)
        self.assertEqual(configure.call_args.args[0].password_file, Path("/run/fixture"))
        self.assertNotIn("Warning:", output.getvalue())

    def test_password_file_only_read_for_actual_enrollment_and_not_persisted(self):
        path = self.config.parent / "password"
        path.write_bytes(b"fixture-secret\n")
        path.chmod(0o600)
        self.args.password_file = path
        self.enroll_api.side_effect = ENROLL_API
        with self.root_file_stat(path), patch("rollcall.client.enrollment.enroll",
                return_value={"host_id": HOST, "credential_ref": PUBLIC.credential_ref}) as enroll:
            self.check_tls.side_effect = OSError("TLS verification failed")
            with patch.object(setup, "read_password_file", wraps=setup.read_password_file) as read:
                with self.assertRaises(OSError):
                    setup.configure(self.args, self.config)
                read.assert_not_called()
            enroll.assert_not_called()
            self.check_tls.side_effect = None
            self.assertEqual(setup.configure(self.args, self.config), HOST)
            self.assertEqual(enroll.call_args.args[2]["password"], "fixture-secret")
            self.assertEqual(path.read_bytes(), b"fixture-secret\n")
            for persisted in (self.config, self.state / "state.json"):
                self.assertNotIn(b"fixture-secret", persisted.read_bytes())
            path.unlink()
            self.assertEqual(setup.configure(self.args, self.config), HOST)
            enroll.assert_called_once()

    def test_explicit_password_warning_and_no_echo(self):
        output = io.StringIO()
        with patch.object(setup.os, "geteuid", return_value=0), \
                patch.object(setup, "configure", return_value=HOST) as configure, \
                redirect_stderr(output), redirect_stdout(output):
            self.assertEqual(setup.main(["repo.example", "--user", "account",
                                         "--password", "fixture-secret"]), 0)
        self.assertEqual(configure.call_args.args[0].password, "fixture-secret")
        self.assertIn("Warning:", output.getvalue())
        self.assertNotIn("fixture-secret", output.getvalue())

    def test_confirmed_resume_preserves_config_and_no_second_enrollment(self):
        self.assertEqual(setup.configure(self.args, self.config), HOST)
        from rollcall.client.config import load_client_config
        config = load_client_config(self.config)
        self.assertTrue(config.dialog_modal)
        self.assertEqual(config.host_id, HOST)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.assertEqual(setup.configure(self.args, self.config), HOST)
        self.enroll_api.assert_called_once()
        self.system_ca.assert_called_once()
        (self.state / "ca.pem").write_bytes(b"changed")
        with self.assertRaises(setup.SetupError):
            setup.configure(self.args, self.config)
        self.enroll_api.assert_called_once()

    def test_uncertain_write_exact_retry(self):
        self.enroll_api.side_effect = setup.SetupError("lost response")
        with self.assertRaises(setup.SetupError):
            setup.configure(self.args, self.config)
        self.assertTrue(json.loads((self.state / "state.json").read_text())["attempted"])
        self.enroll_api.side_effect = None
        self.assertEqual(setup.configure(self.args, self.config), HOST)
        self.assertEqual(self.enroll_api.call_count, 2)
        self.system_ca.assert_called_once()

    def test_uncertain_pinned_ca_mismatch(self):
        self.enroll_api.side_effect = setup.SetupError("lost response")
        with self.assertRaises(setup.SetupError):
            setup.configure(self.args, self.config)
        (self.state / "ca.pem").write_bytes(b"different CA")
        with self.assertRaises(setup.SetupError):
            setup.configure(self.args, self.config)
        self.enroll_api.assert_called_once()

    def test_manual_ca_hash_and_tls_failure_prevent_enrollment(self):
        self.args.ca_file = self.config.parent / "manual.pem"
        self.args.ca_file.write_bytes(CA)
        self.args.ca_sha256 = "0" * 64
        with self.assertRaises(setup.SetupError):
            setup.configure(self.args, self.config)
        self.args.ca_sha256 = hashlib.sha256(CA).hexdigest()
        self.check_tls.side_effect = OSError("TLS verification failed")
        with self.assertRaises(OSError):
            setup.configure(self.args, self.config)
        self.enroll_api.assert_not_called()
        self.system_ca.assert_not_called()

    def test_confirmed_response_recovers_from_start_failure(self):
        self.start_reporter.side_effect = OSError("not ready")
        with self.assertRaises(OSError):
            setup.configure(self.args, self.config)
        self.start_reporter.side_effect = None
        self.assertEqual(setup.configure(self.args, self.config), HOST)
        self.enroll_api.assert_called_once()


if __name__ == "__main__":
    unittest.main()
