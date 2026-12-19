# SPDX-License-Identifier: AGPL-3.0-only
"""Unprivileged installer guards (RT-PKG-001, DEV-PKG-001).

No actual RPM transaction, services, SELinux changes, identities or /etc writes.
Live RHEL acceptance remains separate.
"""
from pathlib import Path
import subprocess
import tempfile
import unittest


SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "install-test.sh"


def shell(code, *args):
    return subprocess.run(
        ["bash", "-c", 'source "$1"; shift; ' + code, "test", str(SCRIPT), *args],
        capture_output=True, text=True, timeout=10,
    )


class TestTemporaryInstaller(unittest.TestCase):
    def test_syntax_and_help(self):
        subprocess.run(["bash", "-n", str(SCRIPT)], check=True)
        result = subprocess.run(["bash", str(SCRIPT), "--help"],
                                capture_output=True, text=True, check=True)
        self.assertIn("NEVER removes RPMs", result.stdout)

    def test_shell_safe_inputs(self):
        result = shell(r'''
            dns_valid repository.example.test
            ip_valid 192.0.2.10
            uuid_valid 4f058d6c-6670-4505-a3d1-f4a2c408ef16
            role_valid both
            for bad in 'server.example; id' 'server.example"$HOME"' '1.2.3.4' 'a..b' 'A.example'; do
                if dns_valid "$bad"; then exit 10; fi
            done
            for bad in 256.0.0.1 192.0.2.01 192.0.2.1/24 '1.2.3.4;id'; do
                if ip_valid "$bad"; then exit 11; fi
            done
            if uuid_valid 'abc;id'; then exit 12; fi
            if role_valid 'server;id'; then exit 13; fi
        ''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_existing_artifact_refused_before_install(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "already-there"
            target.write_text("existing installation")
            result = shell(r'''
                STATE="$1/new-state"
                PATHS=("$1/already-there")
                getenforce() { echo Enforcing; }
                preflight
            ''', tmp)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Existing path not owned", result.stderr)
            self.assertEqual(target.read_text(), "existing installation")
            self.assertFalse((Path(tmp) / "new-state").exists())

    def test_identical_file_resume_and_changed_file_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                owner="$(id -un):$(id -gn)"
                printf original | write_file "$1/config" 0600 "$owner"
                printf original | write_file "$1/config" 0600 "$owner"
                printf changed | write_file "$1/config" 0600 "$owner"
            ''', tmp)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("not overwriting", result.stderr)
            self.assertEqual((Path(tmp) / "config").read_text(), "original")
            self.assertEqual((Path(tmp) / "config").stat().st_mode & 0o777, 0o600)

    def test_uninstall_without_marker_does_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1/nonexistent"
                systemctl() { exit 99; }
                dnf() { exit 98; }
                rpm() { exit 97; }
                uninstall
            ''', tmp)
            self.assertEqual(result.returncode, 1)
            self.assertIn("nothing removed", result.stderr)

    def test_uninstall_archives_only_reserved_test_paths_keeps_rpms(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "state").mkdir()
            (base / "state" / "role").write_text("both\n")
            (base / "test-config").write_text("test")
            (base / "preexisting-rpm").write_text("preserve")
            (base / "site-config").write_text("preserve")
            result = shell(r'''
                STATE="$1/state"
                PATHS=("$1/test-config")
                GROUPS_TEST=(); USERS_TEST=(); UNIT_NAMES=(); FCONTEXTS=()
                check_marker() { :; }
                confirm() { :; }
                saved() { cat "$STATE/$1"; }
                save() { printf '%s\n' "$2" > "$STATE/$1"; }
                mktemp() { command mktemp -d "$BASE/archive.XXXXXXXX"; }
                systemctl() { :; }
                dnf() { echo 'UNEXPECTED DNF' >&2; exit 90; }
                rpm() { echo 'UNEXPECTED RPM' >&2; exit 91; }
                yum() { echo 'UNEXPECTED YUM' >&2; exit 92; }
                BASE="$1"
                uninstall
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((base / "test-config").exists())
            archives = list(base.glob("archive.*"))
            self.assertEqual(len(archives), 1)
            self.assertEqual((archives[0] / str(base).lstrip("/") / "test-config").read_text(), "test")
            self.assertEqual((base / "preexisting-rpm").read_text(), "preserve")
            self.assertEqual((base / "site-config").read_text(), "preserve")
            self.assertTrue((archives[0] / "installer-state" / "role").exists())

    def test_client_preparation_exception_is_not_enrollment_pause(self):
        result = shell(r'''
            client_prepare() { false; echo 'continued after failure'; }
            client_files() { echo 'wrote config after failure'; }
            start_client
        ''')
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("continued", result.stdout)
        self.assertNotIn("wrote config", result.stdout)

    def test_enrollment_pause_does_not_start_reporter(self):
        result = shell(r'''
            client_prepare() { CLIENT_PAUSED=1; }
            client_files() { exit 99; }
            systemctl() { exit 98; }
            start_client
        ''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_generated_configurations_parse_and_sockets_remain_separate(self):
        from rollcall.client.config import load_client_config
        from rollcall.server.config import load_server_config

        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                DEST="$1"
                OPT="$DEST/opt"
                mkdir -p "$OPT/wsgi" "$OPT/empty-www"
                root_dir() { :; }
                write_file() {
                    local target="$DEST$1"
                    mkdir -p "$(dirname "$target")"
                    cat > "$target"
                }
                PY=/usr/bin/python3.9
                PROXY_UID=123
                REPO_DNS=repository.example.test
                ORIGIN=https://repository.example.test
                REPO_IP=192.0.2.10
                HOST_ID=4f058d6c-6670-4505-a3d1-f4a2c408ef16
                KEY=/etc/ssh/ssh_host_rsa_key
                server_files
                client_files
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            base = Path(tmp)
            server = load_server_config(base / "etc/rollcall-test/server.conf")
            client = load_client_config(base / "etc/rollcall-test/client.conf")
            self.assertEqual(str(server.data_directory), "/var/lib/rollcall-test")
            self.assertEqual(client.repository_origin, "https://repository.example.test")
            self.assertEqual(client.discovery_timeout_seconds, 5)
            units = base / "etc/systemd/system"
            proxy = (units / "rollcall-test-proxy.socket").read_text()
            admin = (units / "rollcall-test-admin.socket").read_text()
            self.assertIn("FileDescriptorName=proxy", proxy)
            self.assertIn("SocketGroup=rollcall-test-proxy", proxy)
            self.assertIn("FileDescriptorName=local", admin)
            self.assertIn("SocketGroup=rollcall-test-local", admin)
            self.assertNotIn("SocketGroup=rollcall-test-proxy", admin)
