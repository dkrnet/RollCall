# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated server setup tests: no live service, listener, firewall or OS identity changes."""
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from rollcall.common import wire
from rollcall.server import setup

ROOT = Path(__file__).resolve().parents[1]
BUNDLE = (b"fixture server cert", b"fixture key", b"fixture CA")


class ServerSetupTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.calls = []
        self.active = False
        self.binds = []
        for name in ("etc/httpd/conf", "etc/sysconfig", "etc/pki/tls/certs",
                     "etc/pki/tls/private", "etc/rollcall", "var/lib/rollcall", "etc/systemd/system"):
            (self.root / name).mkdir(parents=True, mode=0o700)
        self.apache = self.root / "etc/httpd/conf/rollcall.conf"
        self.env = self.root / "etc/sysconfig/rollcall-server"
        self.apache.write_bytes((ROOT / "packaging/apache/rollcall.conf").read_bytes())
        self.apache.chmod(0o640)
        self.env.write_bytes((ROOT / "packaging/rollcall-server.env").read_bytes())
        self.env.chmod(0o600)
        self.tls = [self.root / name for name in ("etc/pki/tls/certs/rollcall.crt",
                    "etc/pki/tls/private/rollcall.key", "etc/rollcall/repository-ca.pem")]
        self.config = self.root / "etc/rollcall/server.conf"
        self.config.write_bytes((ROOT / "config/server.conf.example").read_bytes())
        self.config.chmod(0o640)
        self.dropin = self.root / "etc/systemd/system/rollcall-admin.socket.d/60-rollcall-setup.conf"
        self.groups = {"rollcall_local": 100, "rollcall_admins": 101, "rollcall_auditors": 102,
                       "rollcall_enrollment": 103, "ipa-admins@example.com": 201,
                       "ipa-auditors": 202, "ipa-enrollers": 203, "ipa-local": 204}
        self.database = self.root / "var/lib/rollcall/existing-db"
        self.database.write_bytes(b"persistent repository")

    def command(self, args, **kwargs):
        self.calls.append(args)
        status = 0
        data = b""
        if args[:2] == ["/usr/bin/getent", "group"]:
            name = next((name for name, gid in self.groups.items()
                         if args[2] in (name, str(gid))), None)
            if name is None:
                raise setup.SetupError("group not found")
            data = f"{name}:x:{self.groups[name]}:\n".encode()
        if args[:2] == ["/usr/bin/id", "-G"]:
            data = b"999"
        if args[:2] == ["/usr/bin/getent", "ahostsv4"]:
            data = b"192.0.2.10 STREAM repository.example\n192.0.2.10 DGRAM\n"
        if args[:2] == [setup.SYSTEMCTL, "is-active"]:
            status = 0 if self.active else 3
        if args[:2] == [setup.SYSTEMCTL, "start"]:
            self.active = True
        return subprocess.CompletedProcess(args, status, stdout=data, stderr=b"")

    def verify(self, *args, **kwargs):
        self.calls.append(["verified", *args])

    def invoke(self, *args):
        options = setup.parser().parse_args(["repository.example", *args])
        return setup.setup(options, root=self.root, command=self.command,
                           bind=lambda *args: self.binds.append(args), verify=self.verify)

    def install_fixture(self):
        for file, data, mode in zip(self.tls, BUNDLE, (0o644, 0o600, 0o600)):
            file.write_bytes(data)
            file.chmod(mode)

    def test_existing_certificates_and_repeat(self):
        self.install_fixture()
        with patch.object(setup, "validate_tls") as validate:
            self.assertEqual(self.invoke(), "https://repository.example:8443")
            validate.assert_called_once()
            self.assertIn(b"Listen 192.0.2.10:8443 https", self.apache.read_bytes())
            self.assertEqual(self.apache.read_text().count("ServerName repository.example"), 2)
            self.assertIn(b"ROLLCALL_AUDIENCE=https://repository.example:8443", self.env.read_bytes())
            self.assertEqual(stat.S_IMODE(self.tls[2].stat().st_mode), 0o644)
            self.assertEqual([p.read_bytes() for p in self.tls], list(BUNDLE))
            self.assertEqual(self.database.read_bytes(), b"persistent repository")
            self.assertIn([setup.SYSTEMCTL, "start", setup.HTTPD], self.calls)
            self.assertEqual(stat.S_IMODE(self.apache.stat().st_mode), 0o640)
            self.assertFalse(any(c[0] == "/usr/sbin/httpd" for c in self.calls))
            self.assertIn("ExecStartPre=/usr/sbin/httpd -t", (ROOT / "packaging/systemd/rollcall-httpd.service").read_text())
            self.assertFalse(any("firewall-cmd" in c[0] or "enable" in c for c in self.calls))
            before = self.apache.stat().st_ino, self.env.stat().st_ino
            self.invoke()
            self.assertEqual(before, (self.apache.stat().st_ino, self.env.stat().st_ino))
            self.assertEqual(self.binds, [("192.0.2.10", 0), ("192.0.2.10", 8443), ("192.0.2.10", 0)])

    def test_group_options_and_api_applied_before_start_and_resume(self):
        from rollcall.server.config import load_server_config
        self.install_fixture()
        with self.config.open("a") as stream:
            stream.write("\n")
        with patch.object(setup, "validate_tls"):
            self.invoke("--admins-group", "ipa-admins@example.com", "--auditors-group", "ipa-auditors",
                        "--enrollment-group", "ipa-enrollers", "--local-group", "ipa-local",
                        "--enable-api-enrollment")
            config = load_server_config(self.config)
            self.assertEqual((config.admins_group, config.auditors_group, config.enrollment_group,
                              config.local_group, config.api_enrollment),
                             ("ipa-admins@example.com", "ipa-auditors", "ipa-enrollers", "ipa-local", True))
            self.assertEqual(self.config.stat().st_mode & 0o777, 0o640)
            self.assertIn("SocketGroup=204", self.dropin.read_text())
            self.assertIn("g:201:rw,g:202:rw,g:203:rw,m::rw,o::---", self.dropin.read_text())
            self.assertLess(self.calls.index([setup.SYSTEMCTL, "daemon-reload"]),
                            self.calls.index([setup.SYSTEMCTL, "start", setup.HTTPD]))
            before = self.config.stat().st_ino, self.dropin.stat().st_ino
            self.invoke()
            self.assertEqual(before, (self.config.stat().st_ino, self.dropin.stat().st_ino))
            with self.assertRaises(setup.SetupError):
                self.invoke("--admins-group", "rollcall_admins")
            self.assertEqual(load_server_config(self.config), config)
            self.assertFalse(any(c[:2] == [setup.SYSTEMCTL, "restart"] for c in self.calls))

    def test_bad_groups_refused_before_writing(self):
        self.install_fixture()
        before = self.config.read_bytes()
        with patch.object(setup, "validate_tls"):
            for group in ("missing", "bad;group", "bad\nname"):
                with self.assertRaises(setup.SetupError):
                    self.invoke("--admins-group", group)
            self.groups["proxy-overlap"] = 999
            with self.assertRaises(setup.SetupError):
                self.invoke("--admins-group", "proxy-overlap")
        self.assertFalse(self.dropin.exists())
        self.assertEqual(self.config.read_bytes(), before)
        self.assertFalse(any(c[:2] == [setup.SYSTEMCTL, "start"] for c in self.calls))

    def test_test_tls_and_explicit_activation_options(self):
        with patch.object(setup, "test_bundle", return_value=BUNDLE) as generate, \
                patch.object(setup, "validate_tls"):
            self.invoke("--test-tls", "--port", "443", "--enable", "--firewall-zone", "internal")
            generate.assert_called_once()
            self.assertEqual([p.read_bytes() for p in self.tls], list(BUNDLE))
            self.assertIn(b"ROLLCALL_AUDIENCE=https://repository.example\n", self.env.read_bytes())
            self.assertIn([setup.SYSTEMCTL, "enable", setup.HTTPD], self.calls)
            self.assertIn(["/usr/bin/firewall-cmd", "--zone=internal", "--add-port=443/tcp"], self.calls)
            self.assertIn(["/usr/bin/firewall-cmd", "--permanent", "--zone=internal", "--add-port=443/tcp"], self.calls)
            self.invoke("--test-tls", "--port", "443")
            generate.assert_called_once()

    def test_external_tls_paths_preserved_and_reused(self):
        source = self.root / "supplied"
        source.mkdir(mode=0o700)
        files = [source / name for name in ("cert", "key", "ca")]
        for file, data in zip(files, BUNDLE):
            file.write_bytes(data)
            file.chmod(0o600)
        ca_link = source / "ca-link"
        ca_link.symlink_to("ca")
        before = [(p.stat().st_ino, p.stat().st_mode, p.read_bytes()) for p in files]
        with patch.object(setup, "validate_tls") as validate:
            options = ("--cert", str(files[0]), "--key", str(files[1]), "--ca", str(ca_link))
            self.invoke(*options)
            validate.assert_called_with(BUNDLE, "repository.example", command=self.command)
            self.assertIn("SSLCertificateFile " + str(files[0]), self.apache.read_text())
            self.assertIn("SSLCertificateKeyFile " + str(files[1]), self.apache.read_text())
            self.assertIn(setup.CA_MARKER + str(ca_link), self.apache.read_text())
            self.assertIn(["verified", "repository.example", "192.0.2.10", 8443, ca_link], self.calls)
            self.assertFalse(any(p.exists() for p in self.tls))
            self.assertEqual(before, [(p.stat().st_ino, p.stat().st_mode, p.read_bytes()) for p in files])
            self.assertTrue(ca_link.is_symlink())
            self.assertFalse(any(str(p) in call for p in (*files, ca_link)
                                 for call in self.calls if call[0] == "/usr/sbin/restorecon"))
            self.invoke()
            self.invoke(*options)
            # Renewal may replace a file at the same literal path.
            files[0].write_bytes(b"renewed certificate")
            self.invoke(*options)
            validate.assert_called_with((b"renewed certificate", *BUNDLE[1:]),
                                        "repository.example", command=self.command)

    def test_external_tls_rejects_unprotected_paths(self):
        source = self.root / "supplied"
        source.mkdir(mode=0o700)
        key = source / "key"
        key.write_bytes(b"fixture")
        key.chmod(0o600)
        self.assertEqual(setup.external_path(key, root=self.root), key)
        source.chmod(0o777)
        with self.assertRaises(setup.SetupError):
            setup.external_path(key, root=self.root)
        with self.assertRaises(setup.SetupError):
            setup.external_path(Path("relative"), root=self.root)

    def test_failed_https_verification_does_not_enable_or_open_firewall(self):
        self.install_fixture()
        options = setup.parser().parse_args(["repository.example", "--enable", "--firewall-zone", "internal"])
        with patch.object(setup, "validate_tls"), self.assertRaises(setup.SetupError):
            def refuse(*args, **kwargs):
                raise setup.SetupError("TLS failure")
            setup.setup(options, root=self.root, command=self.command,
                        bind=lambda *_: None, verify=refuse)
        self.assertFalse(any("enable" in call or "firewall-cmd" in call[0] for call in self.calls))
        self.assertEqual(self.database.read_bytes(), b"persistent repository")

    def test_missing_tls_and_incomplete_existing_bundle_are_not_overwritten(self):
        before = self.apache.read_bytes()
        with self.assertRaises(setup.SetupError):
            self.invoke()
        self.tls[0].write_bytes(BUNDLE[0])
        with self.assertRaises(setup.SetupError):
            self.invoke("--test-tls")
        self.assertEqual(self.apache.read_bytes(), before)
        self.assertFalse(any(c[:2] == [setup.SYSTEMCTL, "start"] for c in self.calls))

    def test_conflicts_and_active_service_change_refused(self):
        self.install_fixture()
        before = self.apache.read_bytes()
        with patch.object(setup, "validate_tls"):
            self.active = True
            with self.assertRaises(setup.SetupError):
                self.invoke()
            self.active = False
            self.invoke()
            with self.assertRaises(setup.SetupError):
                self.invoke("--port", "443")
            supplied = self.root / "supplied"
            supplied.mkdir()
            for name, data in zip(("cert", "key", "ca"), (b"different cert", BUNDLE[1], BUNDLE[2])):
                (supplied / name).write_bytes(data)
                (supplied / name).chmod(0o600)
            with self.assertRaises(setup.SetupError):
                self.invoke("--cert", str(supplied / "cert"), "--key", str(supplied / "key"),
                            "--ca", str(supplied / "ca"))
            self.assertEqual(self.tls[0].read_bytes(), BUNDLE[0])
            self.assertNotEqual(self.apache.read_bytes(), before)
            self.assertEqual(self.database.read_bytes(), b"persistent repository")

    def test_invalid_config_or_private_key_permissions(self):
        self.install_fixture()
        self.tls[1].chmod(0o644)
        with self.assertRaises(setup.SetupError):
            self.invoke()
        self.tls[1].chmod(0o600)
        self.apache.write_bytes(self.apache.read_bytes().replace(b"127.0.0.1:8443", b"0.0.0.0:443"))
        with self.assertRaises(setup.SetupError):
            self.invoke()

    def test_verified_https_response_and_failures(self):
        calls = []
        def command(args, **kwargs):
            calls.append(args)
            if len(calls) == 1:
                return subprocess.CompletedProcess(args, 7, stdout=b"")
            data = json.dumps(wire.error(400)).encode() + b"\n400"
            return subprocess.CompletedProcess(args, 0, stdout=data)
        setup.verify_startup("repository.example", "192.0.2.10", 8443, self.tls[2],
                             command=command, sleep=lambda _: None)
        self.assertEqual(len(calls), 2)
        self.assertIn("--cacert", calls[0])
        self.assertIn("--capath", calls[0])
        self.assertNotIn("-k", calls[0])
        for exitcode, body in ((60, b""), (0, b"{}\n400")):
            def invalid(args, **kwargs):
                return subprocess.CompletedProcess(args, exitcode, stdout=body)
            with self.assertRaises(setup.SetupError):
                setup.verify_startup("repository.example", "192.0.2.10", 8443, self.tls[2],
                                     command=invalid, sleep=lambda _: self.fail("Should not retry"))

    def test_invalid_endpoint_refused(self):
        for host in ("-example", "https://example", "x;foo", "localhost"):
            with self.assertRaises(setup.SetupError):
                setup.endpoint(host, 8443, None, command=self.command)
        with self.assertRaises(setup.SetupError):
            setup.endpoint("repository.example", 8443, "0.0.0.0", command=self.command)

    def test_openssl_failure_includes_bounded_diagnostic(self):
        def fail(args, **kwargs):
            kwargs["stderr"].write(b"x" * 3000 + b"\nerror 20 at 0 depth lookup")
            return subprocess.CompletedProcess(args, 2)
        with patch.object(setup.subprocess, "run", side_effect=fail):
            with self.assertRaises(setup.SetupError) as error:
                setup.run([setup.OPENSSL, "verify"])
            self.assertIn("error 20 at 0 depth lookup", str(error.exception))
            self.assertIn("during verify", str(error.exception))
            self.assertLess(len(str(error.exception)), 2200)
            with self.assertRaises(setup.SetupError) as other:
                setup.run([setup.SYSTEMCTL, "start", setup.HTTPD])
            self.assertNotIn("error 20", str(other.exception))

    def test_real_openssl_test_bundle(self):
        executable = os.environ.get("ROLLCALL_TEST_OPENSSL") or shutil.which("openssl")
        if not executable or b"OpenSSL" not in subprocess.check_output([executable, "version"]):
            self.skipTest("Vendor-compatible OpenSSL required for real isolated certificate generation")
        directory = self.root / "etc/rollcall/test-pki"
        with patch.object(setup, "OPENSSL", executable):
            bundle = setup.test_bundle(directory, "repository.example")
            setup.validate_tls(bundle, "repository.example")
            from rollcall.client.setup import validate_ca
            commented = b"# RHEL trust bundle\n" + bundle[2] + b"\n# end of trust bundle\n"
            validate_ca(commented)
            setup.validate_tls((*bundle[:2], commented), "repository.example")
            for extra in (b"not a certificate", bundle[1]):
                with self.assertRaises(ValueError):
                    validate_ca(commented + extra)
                with self.assertRaises(ValueError):
                    setup.validate_tls((*bundle[:2], commented + extra), "repository.example")
            # REGRESSION GUARD: older OpenSSL req -x509 -addext could
            # duplicate Basic Constraints from its system config.
            for name in ("ca.pem", "cert.pem"):
                decoded = subprocess.check_output([executable, "x509", "-in",
                                                    str(directory / name), "-noout", "-text"])
                self.assertEqual(decoded.count(b"X509v3 Basic Constraints:"), 1)
                self.assertEqual(decoded.count(b"X509v3 Key Usage:"), 1)
            self.assertEqual(bundle, setup.test_bundle(directory, "repository.example"))
            self.assertEqual({p.name for p in directory.iterdir()}, {"cert.pem", "key.pem", "ca.pem"})
            with self.assertRaises(setup.SetupError):
                setup.validate_tls(bundle, "different.example")


if __name__ == "__main__":
    unittest.main()
