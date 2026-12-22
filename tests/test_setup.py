# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated RPM client setup tests; no real HTTPS, systemd or machine identities."""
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
                                      password_stdin=False, ca_file=None, ca_sha256=None)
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
