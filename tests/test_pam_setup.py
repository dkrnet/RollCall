# SPDX-License-Identifier: AGPL-3.0-only
"""PAM activation operates only on isolated fixtures, never actual host stacks."""
from contextlib import nullcontext
from pathlib import Path
import os
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from rollcall.client import pam_setup, setup

ROOT = Path(__file__).resolve().parents[1]
STACK = b"# site configuration\nauth include system-auth\nsession include system-auth\n"
PROFILE = "etc/profile.d/rollcall-terminal.sh"
DESKTOP = "etc/xdg/autostart/rollcall-graphical.desktop"


class PamSetupTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for directory in ("etc/rollcall", "etc/pam.d", "etc/profile.d",
                          "etc/xdg/autostart", "usr/share/doc/rollcall/pam",
                          "usr/libexec/rollcall"):
            (self.root / directory).mkdir(parents=True)
        for name in ("login", "sshd", "gdm-password"):
            (self.root / "etc/pam.d" / name).write_bytes(STACK)
        (self.root / "etc/pam.d/system-auth").write_bytes(STACK)
        for _, template in pam_setup.HOOKS.values():
            (self.root / "usr/share/doc/rollcall/pam" / template).write_bytes(
                (ROOT / "config/pam" / template).read_bytes())
        helper = self.root / "usr/libexec/rollcall/graphical-notice"
        helper.write_bytes(b"fixture")
        helper.chmod(0o755)
        self.ready = Mock()
        self.run = Mock()

    def configure(self, enable):
        return pam_setup.configure_pam(enable, root=self.root, check_ready=self.ready, run=self.run)

    def test_readiness_checks_socket_metadata_in_all_selinux_modes(self):
        config = Mock(repository_origin="https://repository.example:8443",
                      runtime_directory=Path("/run/rollcall"))
        for status, defect in ((0, None), (0, "label"), (1, None),
                               (1, "owner"), (1, "mode"), (1, "type"),
                               (0, "owner"), (2, None)):
            with self.subTest(status=status, defect=defect):
                def socket_info(path):
                    mode = pam_setup.SOCKETS[path.name][1]
                    return Mock(st_uid=1000 if defect == "owner" else 0,
                                st_mode=(stat.S_IFREG if defect == "type" else stat.S_IFSOCK)
                                | (0o777 if defect == "mode" else mode))

                def label(path, *args, **kwargs):
                    kind = "wrong_t" if defect == "label" else pam_setup.SOCKETS[path.name][0]
                    return f"system_u:object_r:{kind}:s0".encode()

                with patch.object(pam_setup, "load_client_config", return_value=config), \
                     patch.object(pam_setup, "protected_file", return_value=(b"", Mock(st_mode=0o755))), \
                     patch.object(pam_setup, "exists", return_value=True), \
                     patch.object(pam_setup.subprocess, "run",
                                  side_effect=[Mock(returncode=status), Mock(returncode=0)]) as run, \
                     patch.object(Path, "lstat", socket_info), \
                     patch.object(pam_setup.os, "getxattr", side_effect=label, create=True) as getxattr:
                    if status in (0, 1) and defect is None:
                        pam_setup.ready(self.root)
                        run.assert_any_call(["/usr/bin/systemctl", "is-active", "--quiet",
                                             "rollcall-client.service"], check=True, timeout=5)
                    else:
                        with self.assertRaises(pam_setup.PamSetupError):
                            pam_setup.ready(self.root)
                    if status != 0:
                        getxattr.assert_not_called()
                    elif defect is None:
                        self.assertEqual(getxattr.call_count, len(pam_setup.SOCKETS))

    def test_standalone_enable_repeat_disable_preserves_site_edits(self):
        sshd = self.root / "etc/pam.d/sshd"
        sshd.chmod(0o640)
        self.assertEqual(self.configure(True), ("gdm-password", "login", "sshd"))
        self.configure(True)
        self.assertEqual(sshd.read_bytes(), STACK + pam_setup.PAM_LINE)
        self.assertEqual(stat.S_IMODE(sshd.stat().st_mode), 0o640)
        self.assertTrue((self.root / PROFILE).is_file())
        self.assertTrue((self.root / DESKTOP).is_file())
        self.assertEqual((self.root / "etc/pam.d/system-auth").read_bytes(), STACK)
        backups = list((self.root / "etc/rollcall/pam-setup").glob("original-sshd-*"))
        self.assertEqual(len(backups), 1)
        self.assertEqual(backups[0].read_bytes(), STACK)
        self.assertEqual(stat.S_IMODE(backups[0].stat().st_mode), 0o600)
        with sshd.open("ab") as f:
            f.write(b"# later site edit\n")
        self.ready.reset_mock()
        self.configure(False)
        self.configure(False)
        self.ready.assert_not_called()
        self.assertEqual(sshd.read_bytes(), STACK + b"# later site edit\n")
        self.assertFalse((self.root / PROFILE).exists())
        self.assertFalse((self.root / DESKTOP).exists())
        self.assertEqual(stat.S_IMODE(sshd.stat().st_mode), 0o640)

    def test_manual_exact_sample_is_recognized_and_reversible(self):
        (self.root / "etc/pam.d/sshd").write_bytes(STACK + pam_setup.PAM_LINE)
        template = self.root / "usr/share/doc/rollcall/pam/rollcall-terminal.sh.example"
        (self.root / PROFILE).write_bytes(template.read_bytes())
        self.configure(True)
        self.assertEqual((self.root / "etc/pam.d/sshd").read_bytes().count(pam_setup.PAM_LINE), 1)
        # Prior hook content remains recognizable even if a later RPM updates its template.
        template.write_bytes(b"# new package version\n")
        self.configure(False)
        self.assertFalse((self.root / PROFILE).exists())

    def test_enable_only_installs_needed_hooks_and_disable_without_reporter(self):
        (self.root / "etc/pam.d/gdm-password").unlink()
        (self.root / "usr/libexec/rollcall/graphical-notice").unlink()
        self.configure(True)
        self.assertFalse((self.root / DESKTOP).exists())
        self.ready.side_effect = RuntimeError("reporter stopped")
        self.configure(False)
        self.assertFalse((self.root / PROFILE).exists())

    def test_graphical_services_require_optional_helper_before_activation(self):
        helper = self.root / "usr/libexec/rollcall/graphical-notice"
        helper.unlink()
        for service in ("gdm-password", "xrdp-sesman"):
            with self.subTest(service=service):
                for graphical in ("gdm-password", "xrdp-sesman"):
                    path = self.root / "etc/pam.d" / graphical
                    if path.exists():
                        path.unlink()
                (self.root / "etc/pam.d" / service).write_bytes(STACK)
                with self.assertRaisesRegex(pam_setup.PamSetupError, "Install rollcall-client-gui"):
                    self.configure(True)
                self.assertEqual((self.root / "etc/pam.d/sshd").read_bytes(), STACK)
                self.assertFalse((self.root / PROFILE).exists())
                self.assertFalse((self.root / DESKTOP).exists())
        helper.write_bytes(b"fixture")
        helper.chmod(0o755)
        self.assertIn("xrdp-sesman", self.configure(True))
        # Deactivation remains possible after erasing the optional package.
        helper.unlink()
        self.configure(False)
        self.assertFalse((self.root / DESKTOP).exists())
        self.assertEqual((self.root / "etc/pam.d/xrdp-sesman").read_bytes(), STACK)

    def test_readiness_failure_and_unrelated_hook_no_changes(self):
        self.ready.side_effect = RuntimeError("not ready")
        with self.assertRaises(RuntimeError):
            self.configure(True)
        self.assertFalse((self.root / PROFILE).exists())
        self.ready.side_effect = None
        (self.root / PROFILE).write_bytes(b"site content")
        with self.assertRaisesRegex(pam_setup.PamSetupError, "Modified or unrelated"):
            self.configure(True)
        self.assertEqual((self.root / "etc/pam.d/sshd").read_bytes(), STACK)
        self.assertFalse((self.root / DESKTOP).exists())

    def test_refuse_altered_duplicate_shared_or_symlinked_stack(self):
        sshd = self.root / "etc/pam.d/sshd"
        for lines in (pam_setup.PAM_LINE * 2, pam_setup.PAM_LINE.replace(b"optional", b"required")):
            sshd.write_bytes(STACK + lines)
            with self.assertRaisesRegex(pam_setup.PamSetupError, "Modified or duplicate"):
                self.configure(True)
            with self.assertRaisesRegex(pam_setup.PamSetupError, "Modified or duplicate"):
                self.configure(False)
        sshd.write_bytes(STACK)
        shared = self.root / "etc/pam.d/system-auth"
        shared.write_bytes(STACK + pam_setup.PAM_LINE)
        with self.assertRaisesRegex(pam_setup.PamSetupError, "outside supported"):
            self.configure(True)
        shared.write_bytes(STACK)
        sshd.unlink()
        sshd.symlink_to(shared)
        with self.assertRaises(OSError):
            self.configure(True)
        self.assertEqual(shared.read_bytes(), STACK)
        self.assertFalse((self.root / PROFILE).exists())

    def test_modified_hook_blocks_deactivation_without_overwrite(self):
        self.configure(True)
        profile = self.root / PROFILE
        profile.write_bytes(b"# site customized hook\n")
        with self.assertRaisesRegex(pam_setup.PamSetupError, "Modified or unrelated"):
            self.configure(False)
        self.assertEqual(profile.read_bytes(), b"# site customized hook\n")
        self.assertEqual((self.root / "etc/pam.d/sshd").read_bytes(), STACK + pam_setup.PAM_LINE)

    def test_failure_before_activation_can_resume(self):
        self.run.side_effect = subprocess.CalledProcessError(1, ["restorecon"])
        with self.assertRaises(subprocess.CalledProcessError):
            self.configure(True)
        self.assertEqual((self.root / "etc/pam.d/login").read_bytes(), STACK)
        self.run.side_effect = None
        self.configure(True)
        self.configure(False)

    def enrolled_fixture(self):
        config = self.root / "etc/rollcall/client.conf"
        config.write_text("[client]\nrepository_origin=https://repository.example:8443\n"
                          "host_id=00000000-0000-4000-8000-000000000001\n"
                          "key_path=/etc/ssh/ssh_host_rsa_key\n")
        config.chmod(0o600)
        defaults = self.root / setup.DEFAULT_CONFIG.relative_to("/")
        defaults.parent.mkdir(parents=True)
        defaults.write_bytes((ROOT / "config/client.conf.example").read_bytes())
        defaults.chmod(0o600)
        state = config.parent / "client-setup"
        state.mkdir(mode=0o700)
        for name in ("state.json", "ca.pem", "host-key", "host-key.pub", "unrelated"):
            path = state / name
            path.write_bytes(b"fixture")
            path.chmod(0o644 if name == "host-key.pub" else 0o600)
        return config, defaults, state

    def test_client_restart_keeps_enrollment_and_pam(self):
        config, _, state = self.enrolled_fixture()
        self.configure(True)
        before = {path: path.read_bytes() for path in (config, *state.iterdir(), self.root / PROFILE,
                                                       self.root / DESKTOP, self.root / "etc/pam.d/sshd")}
        self.run.reset_mock()
        setup.restart_client(root=self.root, run=self.run)
        self.assertEqual(before, {path: path.read_bytes() for path in before})
        self.assertEqual([call.args[0] for call in self.run.call_args_list],
                         [[setup.SYSTEMCTL, "daemon-reload"], [setup.SYSTEMCTL, "restart", setup.SERVICE],
                          [setup.SYSTEMCTL, "is-active", "--quiet", setup.SERVICE]])

    def test_client_lifecycle_respects_setup_lock(self):
        config, _, _ = self.enrolled_fixture()
        with setup.setup_lock(config):
            with self.assertRaises(BlockingIOError):
                setup.restart_client(root=self.root, run=self.run)
            with self.assertRaises(BlockingIOError):
                setup.uninstall_client(root=self.root, run=self.run)
        self.run.assert_not_called()

    def test_client_uninstall_removes_only_owned_enrollment_and_pam(self):
        config, defaults, state = self.enrolled_fixture()
        self.configure(True)
        ssh = self.root / "etc/ssh"
        ssh.mkdir()
        key = ssh / "ssh_host_rsa_key"
        key.write_bytes(b"site key")
        ca = self.root / "etc/site-ca.pem"
        ca.write_bytes(b"site CA")
        self.run.reset_mock()
        self.run.return_value.returncode = 3
        setup.uninstall_client(root=self.root, run=self.run)
        self.assertEqual(config.read_bytes(), defaults.read_bytes())
        self.assertEqual((self.root / "etc/pam.d/sshd").read_bytes(), STACK)
        self.assertFalse((self.root / PROFILE).exists())
        self.assertFalse((self.root / DESKTOP).exists())
        self.assertEqual({p.name for p in state.iterdir()}, {"lock", "unrelated"})
        self.assertEqual(key.read_bytes(), b"site key")
        self.assertEqual(ca.read_bytes(), b"site CA")
        self.assertTrue((self.root / "etc/rollcall/pam-setup").exists())
        commands = [call.args[0] for call in self.run.call_args_list]
        self.assertLess(commands.index([setup.SYSTEMCTL, "stop", setup.SERVICE]),
                        commands.index([setup.SYSTEMCTL, "disable", setup.SERVICE]))
        self.assertFalse(any(cmd[:2] == [setup.SYSTEMCTL, "restart"] for cmd in commands))
        setup.uninstall_client(root=self.root, run=self.run)

    def test_client_uninstall_refuses_unsafe_state_or_modified_pam(self):
        config, _, state = self.enrolled_fixture()
        original = config.read_bytes()
        key = state / "host-key"
        key.unlink()
        key.symlink_to(config)
        with self.assertRaises(setup.SetupError):
            setup.uninstall_client(root=self.root, run=self.run)
        self.assertTrue((state / "state.json").exists())
        self.run.assert_not_called()
        key.unlink()
        self.configure(True)
        (self.root / PROFILE).write_bytes(b"modified site hook")
        self.run.reset_mock()
        with self.assertRaises(pam_setup.PamSetupError):
            setup.uninstall_client(root=self.root, run=self.run)
        self.assertEqual(config.read_bytes(), original)
        self.assertTrue((state / "state.json").exists())
        self.run.assert_not_called()

    def test_client_uninstall_refuses_deletion_if_reporter_still_active(self):
        config, _, state = self.enrolled_fixture()
        original = config.read_bytes()
        self.run.return_value.returncode = 0
        with self.assertRaises(setup.SetupError):
            setup.uninstall_client(root=self.root, run=self.run)
        self.assertEqual(config.read_bytes(), original)
        self.assertTrue((state / "state.json").exists())

    def test_cli_pam_operations_without_enrollment_and_combined(self):
        with patch.object(setup.os, "geteuid", return_value=0), \
                patch.object(setup, "configure", return_value="fixture") as enroll, \
                patch.object(setup, "setup_lock", return_value=nullcontext()), \
                patch.object(pam_setup, "configure_pam", return_value=("login",)) as pam:
            self.assertEqual(setup.main(["--enable-pam"]), 0)
            pam.assert_called_once_with(True)
            enroll.assert_not_called()
            self.assertEqual(setup.main(["--disable-pam"]), 0)
            pam.assert_called_with(False)
            enroll.assert_not_called()
            self.assertEqual(setup.main(["repo.example", "--enable-pam"]), 0)
            enroll.assert_called_once()
            pam.assert_called_with(True)
            for args in ([], ["--enable-pam", "--disable-pam"],
                         ["--disable-pam", "repo.example"], ["--enable-pam", "--ssh-user", "admin"]):
                with self.assertRaises(SystemExit):
                    setup.main(args)


if __name__ == "__main__":
    unittest.main()
