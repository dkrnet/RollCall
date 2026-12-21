# SPDX-License-Identifier: AGPL-3.0-only
"""PAM activation operates only on isolated fixtures, never actual host stacks."""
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
                          "etc/xdg/autostart", "usr/share/doc/rollcall/pam"):
            (self.root / directory).mkdir(parents=True)
        for name in ("login", "sshd", "gdm-password"):
            (self.root / "etc/pam.d" / name).write_bytes(STACK)
        (self.root / "etc/pam.d/system-auth").write_bytes(STACK)
        for _, template in pam_setup.HOOKS.values():
            (self.root / "usr/share/doc/rollcall/pam" / template).write_bytes(
                (ROOT / "config/pam" / template).read_bytes())
        self.ready = Mock()
        self.run = Mock()

    def configure(self, enable):
        return pam_setup.configure_pam(enable, root=self.root, check_ready=self.ready, run=self.run)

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
        self.configure(True)
        self.assertFalse((self.root / DESKTOP).exists())
        self.ready.side_effect = RuntimeError("reporter stopped")
        self.configure(False)
        self.assertFalse((self.root / PROFILE).exists())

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

    def test_cli_pam_operations_without_enrollment_and_combined(self):
        with patch.object(setup.os, "geteuid", return_value=0), \
                patch.object(setup, "configure", return_value="fixture") as enroll, \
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
