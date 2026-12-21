# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated RPM client setup tests; no real SSH, systemd or machine identities."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import tempfile
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import patch
from contextlib import redirect_stderr, redirect_stdout

from rollcall.client import setup

HOST = "00000000-0000-4000-8000-000000000001"
DERIVATIVE = "a" * 64
CA = b"fixture CA"
VALIDATE_CA = setup.validate_ca
SELECT_KEY = setup.select_key
PUBLIC = SimpleNamespace(canonical_key="ssh-rsa AAAA", credential_ref="fixture")


class SetupTests(unittest.TestCase):
    def test_endpoint_ssh_and_remote_command(self):
        self.assertEqual(setup.origin_for("Repo.Example", 8443), "https://repo.example:8443")
        self.assertEqual(setup.origin_for("repo.example", 443), "https://repo.example")
        for host in ("-oProxyCommand", "a@b", "https://repo", "a..b", "a;id", "a.-b"):
            with self.assertRaises(setup.SetupError):
                setup.origin_for(host, 8443)
        for batch in (True, False):
            args = setup.ssh_args("repo", "admin", batch, enrollment=True)
            self.assertIn("ForwardAgent=no", args)
            self.assertIn("StrictHostKeyChecking=" + ("yes" if batch else "ask"), args)
            self.assertIn("-T" if batch else "-tt", args)
        with self.assertRaises(setup.SetupError):
            setup.ssh_args("repo", "-x", True)
        for sudo, batch, expected in ((False, True, "$(/usr/sbin/rollcall-admin"),
                                      (True, False, "$(sudo -p 'RollCall repository sudo password: ' /usr/sbin/rollcall-admin"),
                                      (True, True, "$(sudo -n /usr/sbin/rollcall-admin")):
            cmd = setup.remote_command(DERIVATIVE, "ssh_host", "test-host", PUBLIC.canonical_key, sudo, batch)
            self.assertIn(expected, cmd)
            self.assertIn("base64 -d", cmd)
            self.assertNotIn("PRIVATE KEY", cmd)
        with self.assertRaises(setup.SetupError):
            setup.remote_command(DERIVATIVE, "ssh_host", "a;id", PUBLIC.canonical_key, False, True)

    def test_private_connection_reuse_cleanup_and_passwordless_defaults(self):
        with patch("rollcall.client.setup.subprocess.run") as run, setup.SSHConnection(self.args) as connection:
            first = connection.command()
            second = connection.command(enrollment=True)
            self.assertIn("ControlMaster=auto", first)
            self.assertIn("ControlPersist=300", first)
            self.assertIn("ControlPath=" + str(connection.control), first)
            self.assertIn("ControlPath=" + str(connection.control), second)
            self.assertEqual(connection.control.parent.stat().st_mode & 0o777, 0o700)
            self.assertIn("BatchMode=yes", first)
            self.assertNotIn("PreferredAuthentications=password", first)
            connection.control.touch()
            control_dir = connection.control.parent
        self.assertIn("-O", run.call_args.args[0])
        self.assertIn("exit", run.call_args.args[0])
        self.assertFalse(control_dir.exists())
        self.args.batch = False
        self.args.identity_file = Path("/fixture/key with spaces")
        with patch("builtins.input") as prompt, setup.SSHConnection(self.args) as connection:
            command = connection.command()
            self.assertIn("BatchMode=no", command)
            self.assertIn("StrictHostKeyChecking=ask", command)
            self.assertIn("-T", command)
            self.assertEqual(command[command.index("-i") + 1], str(self.args.identity_file))
            self.assertNotIn("PreferredAuthentications=password", command)
            prompt.assert_not_called()

    def test_connection_cleanup_preserves_failure(self):
        with patch("rollcall.client.setup.subprocess.run", side_effect=OSError("fixture")) as run:
            with self.assertRaisesRegex(setup.SetupError, "original"):
                with setup.SSHConnection(self.args) as connection:
                    connection.command()
                    connection.control.touch()
                    directory = connection.control.parent
                    raise setup.SetupError("original")
        run.assert_called_once()
        self.assertFalse(directory.exists())

    def test_ssh_output_capture_hides_noise_and_relays_only_sudo_prompt(self):
        command = [sys.executable, "-c",
                   "import sys,time; sys.stderr.write('ssh noise'); sys.stderr.flush(); "
                   "sys.stdout.write('banner: RollCall repository '); sys.stdout.flush(); "
                   "time.sleep(.05); sys.stdout.write('sudo password: result')"]
        with redirect_stdout(io.StringIO()) as stdout, redirect_stderr(io.StringIO()) as stderr:
            captured = setup.capture_ssh(command, timeout=5, maximum=1024, stage="test", sudo_prompt=True)
        self.assertIn(b"result", captured)
        self.assertEqual(stdout.getvalue(), "")
        self.assertEqual(stderr.getvalue(), setup.SUDO_PROMPT.decode())
        out, err = io.BytesIO(), io.BytesIO()
        with patch.object(setup.sys, "stdout", SimpleNamespace(buffer=out)), \
                patch.object(setup.sys, "stderr", SimpleNamespace(buffer=err)):
            self.assertEqual(setup.capture_ssh(command, timeout=5, maximum=1024,
                                              stage="test", show_output=True), captured)
        self.assertEqual(out.getvalue(), captured)
        self.assertEqual(err.getvalue(), b"ssh noise")
        with self.assertRaisesRegex(setup.SetupError, "output exceeds limit"):
            setup.capture_ssh(command, timeout=5, maximum=1, stage="test")
        with patch.object(setup, "MAX_RESULT", 1), self.assertRaisesRegex(setup.SetupError, "output exceeds limit"):
            setup.capture_ssh(command, timeout=5, maximum=1024, stage="test")
        with self.assertRaisesRegex(setup.SetupError, "deadline"):
            setup.capture_ssh([sys.executable, "-c", "import time; time.sleep(2)"],
                              timeout=.1, maximum=1024, stage="test")
        with self.assertRaisesRegex(setup.SetupError, "failed"):
            setup.capture_ssh([sys.executable, "-c", "raise SystemExit(1)"],
                              timeout=5, maximum=1024, stage="test")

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

    def test_acknowledgement_strict(self):
        raw = b'prompt\r\nROLLCALL_ENROLLMENT_RESULT=' + json.dumps(
            {"version": 1, "ok": True, "result": {"host_id": HOST}}).encode() + b'\r\n'
        self.assertEqual(setup.result_id(raw), HOST)
        for data in (b"", raw + raw, raw.replace(b"true", b"false"), raw.replace(b'"version": 1', b'"version": 2')):
            with self.assertRaises(setup.SetupError):
                setup.result_id(data)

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
        self.args = argparse.Namespace(repository="repo.example", port=8443, ssh_user="admin",
                                      batch=True, sudo=False, show_ssh_output=False, identity_file=None, ca_file=None, ca_sha256=None,
                                      host_id=None, retry_confirmed=False)
        self.state = self.config.parent / "client-setup"
        for target, values in (
                ("rollcall.client.host_identity.local_identifiers", {"return_value": (HOST, DERIVATIVE)}),
                ("rollcall.client.setup.fetch_ca", {"return_value": CA}),
                ("rollcall.client.setup.validate_ca", {}),
                ("rollcall.client.setup.check_tls", {}),
                ("rollcall.client.setup.select_key", {"return_value": (Path("/etc/ssh/ssh_host_rsa_key"), "ssh_host", PUBLIC)}),
                ("rollcall.client.setup.enroll_ssh", {"return_value": HOST}),
                ("rollcall.client.setup.start_reporter", {})):
            mocked = patch(target, **values)
            setattr(self, target.split(".")[-1], mocked.start())
            self.addCleanup(mocked.stop)

    def test_confirmed_resume_preserves_config_and_no_second_enrollment(self):
        self.assertEqual(setup.configure(self.args, self.config), HOST)
        from rollcall.client.config import load_client_config
        config = load_client_config(self.config)
        self.assertTrue(config.dialog_modal)
        self.assertEqual(config.host_id, HOST)
        self.assertEqual(self.config.stat().st_mode & 0o777, 0o600)
        self.assertEqual(setup.configure(self.args, self.config), HOST)
        self.enroll_ssh.assert_called_once()
        self.fetch_ca.assert_called_once()
        self.assertIs(self.fetch_ca.call_args.args[0], self.enroll_ssh.call_args.args[0])
        (self.state / "ca.pem").write_bytes(b"changed")
        with self.assertRaises(setup.SetupError):
            setup.configure(self.args, self.config)
        self.enroll_ssh.assert_called_once()

    def test_uncertain_write_manual_resume(self):
        self.enroll_ssh.side_effect = setup.SetupError("lost response")
        with self.assertRaises(setup.SetupError):
            setup.configure(self.args, self.config)
        self.assertTrue(json.loads((self.state / "state.json").read_text())["attempted"])
        with self.assertRaises(setup.SetupError):
            setup.configure(self.args, self.config)
        self.enroll_ssh.assert_called_once()
        self.args.host_id = HOST
        self.assertEqual(setup.configure(self.args, self.config), HOST)
        self.enroll_ssh.assert_called_once()

    def test_uncertain_pinned_ca_mismatch(self):
        self.enroll_ssh.side_effect = setup.SetupError("lost response")
        with self.assertRaises(setup.SetupError):
            setup.configure(self.args, self.config)
        self.args.retry_confirmed = True
        self.fetch_ca.return_value = b"different CA"
        with self.assertRaises(setup.SetupError):
            setup.configure(self.args, self.config)
        self.enroll_ssh.assert_called_once()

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
        self.enroll_ssh.assert_not_called()
        self.fetch_ca.assert_not_called()

    def test_confirmed_response_recovers_from_start_failure(self):
        self.start_reporter.side_effect = OSError("not ready")
        with self.assertRaises(OSError):
            setup.configure(self.args, self.config)
        self.start_reporter.side_effect = None
        self.assertEqual(setup.configure(self.args, self.config), HOST)
        self.enroll_ssh.assert_called_once()


if __name__ == "__main__":
    unittest.main()
