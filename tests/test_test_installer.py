# SPDX-License-Identifier: AGPL-3.0-only
"""Unprivileged installer guards (RT-PKG-001, DEV-PKG-001).

No actual RPM transaction, services, SELinux changes, identities or /etc writes.
Live RHEL acceptance remains separate.
"""
from pathlib import Path
import subprocess
import sys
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

    def test_enrollment_commands_and_manual_pause(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1"; ROLE=client
                derivative=$(printf '%064d' 1)
                confirm() { return 1; }
                ask() { REPLY=""; }
                choose_enrollment "$derivative" dedicated 'client.example'
                [[ $CLIENT_PAUSED == 1 ]]
                [[ ! -e "$STATE/enrollment-attempted" ]]
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("--machine-derivative " + "0"*63 + "1", result.stdout)
            self.assertIn("--public-key /root/rollcall-enrollment-", result.stdout)
            self.assertIn("--kind dedicated --hostname=client.example --json", result.stdout)

    def test_combined_enrollment_saves_uuid_and_resume_never_enrolls_again(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1"; OPT="$1"; PY="$2"; ROLE=both
                mkdir -p "$OPT/bin"
                cat > "$OPT/bin/rollcall-admin" <<'CLI'
#!/bin/bash
printf '%s\n' "$@" > "$(dirname "$0")/calls"
echo '{"ok":true,"result":{"host_id":"4f058d6c-6670-4505-a3d1-f4a2c408ef16"}}'
CLI
                chmod +x "$OPT/bin/rollcall-admin"
                save() { printf '%s\n' "$2" > "$STATE/$1"; }
                saved() { cat "$STATE/$1"; }
                confirm() { [[ $* == *local* ]]; }
                choose_enrollment "$(printf '%064d' 1)" ssh_host client.example
                [[ $HOST_ID == 4f058d6c-6670-4505-a3d1-f4a2c408ef16 ]]
                mv "$OPT/bin/calls" "$OPT/bin/first-call"
                choose_enrollment "$(printf '%064d' 1)" ssh_host client.example
                [[ ! -e "$OPT/bin/calls" ]]
            ''', tmp, sys.executable)
            self.assertEqual(result.returncode, 0, result.stderr)
            args = (Path(tmp)/"bin/first-call").read_text().splitlines()
            self.assertIn("ssh_host", args)
            self.assertIn(str(Path(tmp)/"enrollment.pub"), args)
            self.assertTrue((Path(tmp)/"host-id").exists())

    def test_remote_enrollment_uses_ssh_admin_and_only_public_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1"; PY="$2"; ROLE=client; REPO_DNS=repository.example.test
                printf 'fixture-public-key\n' > "$STATE/enrollment.pub"
                save() { printf '%s\n' "$2" > "$STATE/$1"; }
                confirm() { [[ $* == *SSH* ]]; }
                ask() { REPLY=admin; }
                timeout() { [[ $1 == 75 ]]; shift; "$@"; }
                sudo() {
                    [[ $1 == -n && $2 == /opt/rollcall-test/bin/rollcall-admin && $3 == enroll ]] || exit 31
                    [[ $4 == --machine-derivative && $6 == --public-key && $8 == --kind && $9 == dedicated ]] || exit 32
                    [[ $(cat "$7") == fixture-public-key ]] || exit 33
                    [[ ${10} == --hostname=client.example ]] || exit 34
                    echo '{"ok":true,"result":{"host_id":"4f058d6c-6670-4505-a3d1-f4a2c408ef16"}}'
                }
                export -f sudo
                ssh() {
                    [[ " $* " == *" BatchMode=yes "* && " $* " == *" StrictHostKeyChecking=yes "* ]] || exit 35
                    [[ ${@: -2:1} == admin@repository.example.test ]] || exit 36
                    bash -c "${@: -1}"
                }
                choose_enrollment "$(printf '%064d' 1)" dedicated client.example
                [[ $HOST_ID == 4f058d6c-6670-4505-a3d1-f4a2c408ef16 ]]
            ''', tmp, sys.executable)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((Path(tmp)/"host-id").exists())

    def test_failed_automatic_enrollment_is_not_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1"; PY="$2"; ROLE=client; REPO_DNS=repository.example.test
                save() { printf '%s\n' "$2" > "$STATE/$1"; }
                ssh_enrollment() { return 4; }
                automatic_enrollment "$(printf '%064d' 1)" ssh_host client.example admin
            ''', tmp, sys.executable)
            self.assertNotEqual(result.returncode, 0)
            self.assertTrue((Path(tmp)/"enrollment-attempted").exists())
            self.assertFalse((Path(tmp)/"host-id").exists())
            result = shell(r'''
                STATE="$1"; ROLE=client
                confirm() { exit 91; }
                ask() { REPLY=""; }
                choose_enrollment "$(printf '%064d' 1)" ssh_host client.example
                [[ $CLIENT_PAUSED == 1 ]]
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Previous automatic enrollment attempted", result.stdout)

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
                REPO_PORT=9000
                ORIGIN=https://repository.example.test:9000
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
            self.assertEqual(client.repository_origin, "https://repository.example.test:9000")
            self.assertEqual(client.discovery_timeout_seconds, 5)
            units = base / "etc/systemd/system"
            proxy = (units / "rollcall-test-proxy.socket").read_text()
            admin = (units / "rollcall-test-admin.socket").read_text()
            self.assertIn("FileDescriptorName=proxy", proxy)
            self.assertIn("SocketGroup=rollcall-test-proxy", proxy)
            self.assertIn("FileDescriptorName=local", admin)
            self.assertIn("SocketGroup=rollcall-test-local", admin)
            self.assertNotIn("SocketGroup=rollcall-test-proxy", admin)
            apache = (base / "etc/httpd/conf/rollcall-test.conf").read_text()
            self.assertIn("IncludeOptional conf.modules.d/*.conf\nTypesConfig /etc/mime.types\n", apache)
            self.assertIn("WSGIDaemonProcess rollcall-test user=rollcall-test-proxy group=rollcall-test-proxy home=/opt/rollcall-test ", apache)
            self.assertIn("Listen 192.0.2.10:9000 https", apache)
            self.assertIn("<VirtualHost 192.0.2.10:9000>", apache)
            directives = [line.strip() for line in apache.splitlines()
                          if line.strip() and not line.lstrip().startswith("#")]
            self.assertEqual(directives[0], 'ServerRoot "/etc/httpd"')
            self.assertEqual(directives[-1], "</VirtualHost>")
            self.assertNotIn("<IfDefine", apache)
            self.assertFalse((base / "etc/httpd/conf.d/rollcall-test.conf").exists())
            unit = (units / "rollcall-test-httpd.service").read_text()
            self.assertIn("ExecStartPre=/usr/sbin/httpd -t -f /etc/httpd/conf/rollcall-test.conf", unit)
            self.assertIn("ExecStart=/usr/sbin/httpd -DFOREGROUND -f /etc/httpd/conf/rollcall-test.conf", unit)
            self.assertIn("RuntimeDirectoryPreserve=yes", unit)
            self.assertEqual((base / "etc/tmpfiles.d/rollcall-test-httpd.conf").read_text(),
                             "d /run/rollcall-test-httpd 0755 root root -\n")
            self.assertIn("--audience https://repository.example.test:9000",
                          (units / "rollcall-test-server.service").read_text())

    def test_port_options_and_saved_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1"
                REPO_DNS=repository.example.test
                parse_options --port 9000 --allow-existing-apache
                [[ $ALLOW_EXISTING_APACHE == 1 ]]
                choose_port
                [[ $ORIGIN == https://repository.example.test:9000 ]]
                printf '9000\n' > "$STATE/port"
                saved() { cat "$STATE/$1"; }
                parse_options
                choose_port
                [[ $REPO_PORT == 9000 ]]
                parse_options --port 8443
                choose_port
            ''', tmp)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("differs from the saved deployment", result.stderr)
        for invalid in ("0", "65536", "08", "1;id", "-2", ""):
            result = shell('parse_options --port "$1"', invalid)
            self.assertNotEqual(result.returncode, 0)

    def test_port_default_and_legacy(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1"
                REPO_DNS=repository.example.test
                ROLE=client
                parse_options
                ask() { REPLY="$2"; }
                semanage() { exit 98; }
                ss() { exit 99; }
                choose_port
                [[ $ORIGIN == https://repository.example.test:8443 ]]
                touch "$STATE/source-hash"
                choose_port
                [[ $REPO_PORT == 443 && $ORIGIN == https://repository.example.test ]]
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_active_apache_requires_opt_in(self):
        for flag in ("", "--allow-existing-apache"):
            result = shell(r'''
                parse_options $1
                REPO_IP=192.0.2.10 REPO_PORT=8443
                systemctl() { [[ "$*" == 'is-active --quiet httpd.service' ]]; }
                ss() { :; }
                check_apache
            ''', flag)
            if flag:
                self.assertEqual(result.returncode, 0, result.stderr)
            else:
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("--allow-existing-apache", result.stderr)

    def test_endpoint_collision_guard(self):
        for address, blocked in (
            ("192.0.2.10", True), ("0.0.0.0", True), ("*", True),
            ("[::]", True), ("[::ffff:192.0.2.10]", True),
            ("192.0.2.20", False),
        ):
            with self.subTest(address=address):
                result = shell(r'''
                    parse_options --allow-existing-apache
                    REPO_IP=192.0.2.10 REPO_PORT=8443
                    ADDRESS="$1"
                    systemctl() { [[ "$*" == 'is-active --quiet httpd.service' ]]; }
                    ss() {
                        [[ "$*" == '-H -ltn sport = :8443' ]] || exit 98
                        printf 'LISTEN 0 128 %s:8443 0.0.0.0:*\n' "$ADDRESS"
                    }
                    check_apache
                ''', address)
                self.assertEqual(result.returncode != 0, blocked, result.stderr)
                if blocked:
                    self.assertIn("conflicts with an existing listener", result.stderr)

    def test_selinux_port_policy_query_only(self):
        for port, allowed in (("8443", True), ("9003", True),
                              ("844", False), ("8080", False), ("9443", False)):
            result = shell(r'''
                REPO_PORT="$1"
                semanage() {
                    [[ "$*" == 'port -l' ]] || exit 98
                    printf '%s\n' 'http_port_t tcp 80, 443, 8443, 9000-9005' 'http_cache_port_t tcp 8080' 'http_port_t udp 9443'
                }
                check_http_port
            ''', port)
            self.assertEqual(result.returncode == 0, allowed, result.stderr)

    def test_active_apache_never_triggers_package_install(self):
        result = shell(r'''
            parse_options --allow-existing-apache
            ROLE=server PY_RPM=python3 CRYPTO=python3-cryptography WSGI=python3-mod_wsgi
            rpm() { return 1; }
            systemctl() { return 0; }
            dnf() { echo unexpected-dnf; exit 99; }
            packages
        ''')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no RPM transaction attempted", result.stderr)
        self.assertIn("Required RPMs: python3 python3-cryptography", result.stdout)
        self.assertIn("Missing RPMs: python3 python3-cryptography", result.stdout)
        self.assertIn("sudo dnf install python3 python3-cryptography", result.stdout)
        self.assertIn("httpd mod_ssl python3-mod_wsgi audit mailcap", result.stdout)
        self.assertNotIn("unexpected-dnf", result.stdout)

    def test_server_port_menu_lists_only_unused_authorized_ports(self):
        result = shell(r'''
            ROLE=server
            REPO_DNS=repository.example.test
            parse_options
            STATE="$1"
            semanage() {
                [[ "$*" == 'port -l' ]] || exit 98
                printf '%s\n' 'http_port_t tcp 80,443, 8008, 8443, 9000-9003' 'http_cache_port_t tcp 8080' 'http_port_t udp 9443'
            }
            ss() {
                [[ "$*" == '-H -ltn' ]] || exit 99
                printf '%s\n' 'LISTEN 0 128 0.0.0.0:80 0.0.0.0:*' \
                    'LISTEN 0 128 [::]:443 [::]:*' \
                    'LISTEN 0 128 192.0.2.20:8008 0.0.0.0:*' \
                    'LISTEN 0 128 [::ffff:192.0.2.10]:9001 [::]:*'
            }
            ask() { [[ "$2" == 8443 ]]; REPLY="$2"; }
            choose_port
            [[ $ORIGIN == https://repository.example.test:8443 ]]
        ''', "/nonexistent-rollcall-test-fixture")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("8443, 9000, 9002-9003", result.stdout)

    def test_server_port_menu_prefers_nonstandard_fallback(self):
        result = shell(r'''
            ROLE=both
            semanage() { printf '%s\n' 'http_port_t tcp 80, 443, 8008, 8443, 9000'; }
            ss() { printf '%s\n' 'LISTEN 0 128 *:8443 *:*'; }
            ask() { [[ "$2" == 8008 ]]; REPLY="$2"; }
            prompt_server_port
            [[ $REPLY == 8008 ]]
        ''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("80, 443, 8008, 9000", result.stdout)

    def test_server_port_menu_fails_closed(self):
        for fixture, message in (
            ("occupied", "No unused SELinux-authorized TCP ports"),
            ("policy-failure", "Unable to determine"),
            ("listener-failure", "Unable to inspect TCP listeners"),
            ("invalid-port", "Select a port from the available list"),
        ):
            result = shell(r'''
                FIXTURE="$1"
                semanage() {
                    if [[ $FIXTURE == policy-failure ]]; then return 1; fi
                    printf '%s\n' 'http_port_t tcp 8443'
                }
                ss() {
                    case "$FIXTURE" in
                        occupied) printf '%s\n' 'LISTEN 0 128 *:8443 *:*';;
                        listener-failure) return 1;;
                        *) :;;
                    esac
                }
                ask() { REPLY=9443; }
                prompt_server_port
            ''', fixture)
            self.assertNotEqual(result.returncode, 0, fixture)
            self.assertIn(message, result.stderr)

    def test_apache_layout_never_adopts_unowned_config(self):
        for previous in ("old", "new"):
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                target = base / previous
                target.write_text("existing Apache config")
                result = shell(r'''
                    STATE="$1"
                    APACHE="$1/new"
                    GUARDED_APACHE="$1/old"
                HTTPD_TMPFILES="$1/httpd-tmpfiles"
                    saved() { cat "$STATE/$1"; }
                    save() { printf '%s\n' "$2" > "$STATE/$1"; }
                    prepare_apache_layout
                ''', tmp)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(target.read_text(), "existing Apache config")
                self.assertFalse((base / "apache-layout").exists())

    def test_apache_layout_resume_uses_only_recorded_new_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1"
                APACHE="$1/new"
                GUARDED_APACHE="$1/old"
                HTTPD_TMPFILES="$1/httpd-tmpfiles"
                saved() { cat "$STATE/$1"; }
                save() { printf '%s\n' "$2" > "$STATE/$1"; }
                prepare_apache_layout
                printf 'installer-owned config\n' > "$APACHE"
                prepare_apache_layout
                check_apache_layout
                [[ $(saved apache-layout) == conf-standalone-v2 ]]
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_httpd_runtime_created_and_labeled_before_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                HTTPD_RUNTIME="$1/runtime"
                HTTPD_TMPFILES="$1/httpd-tmpfiles"
                printf 'fixture\n' > "$HTTPD_TMPFILES"
                systemd-tmpfiles() {
                    [[ "$*" == "--create $HTTPD_TMPFILES" ]]
                    mkdir "$HTTPD_RUNTIME"
                    printf 'created\n'
                }
                root_dir() { [[ -d "$1" && ! -L "$1" ]]; }
                restorecon() {
                    [[ "$*" == "-R $HTTPD_RUNTIME" && -d "$HTTPD_RUNTIME" ]]
                    printf 'labeled\n'
                }
                prepare_httpd_runtime
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, "created\nlabeled\n")

    def test_uninstall_earlier_apache_layout_preserves_new_unowned_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "state").mkdir()
            (base / "state" / "role").write_text("both\n")
            (base / "state" / "source-hash").write_text("old source\n")
            for name, value in (("legacy.conf", "old RollCall"),
                                ("new.conf", "unowned Apache"),
                                ("httpd-tmpfiles.conf", "unowned tmpfiles"),
                                ("test-config", "test")):
                (base / name).write_text(value)
            result = shell(r'''
                STATE="$1/state"
                APACHE="$1/legacy.conf"
                GUARDED_APACHE="$1/new.conf"
                HTTPD_TMPFILES="$1/httpd-tmpfiles.conf"
                PATHS=("$APACHE" "$HTTPD_TMPFILES" "$1/test-config")
                GROUPS_TEST=(); USERS_TEST=(); UNIT_NAMES=(); FCONTEXTS=()
                check_marker() { :; }
                confirm() { :; }
                saved() { cat "$STATE/$1"; }
                save() { printf '%s\n' "$2" > "$STATE/$1"; }
                mktemp() { command mktemp -d "$BASE/archive.XXXXXXXX"; }
                systemctl() { :; }
                dnf() { exit 90; }
                rpm() { exit 91; }
                BASE="$1"
                uninstall
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((base / "legacy.conf").exists())
            self.assertFalse((base / "test-config").exists())
            self.assertEqual((base / "new.conf").read_text(), "unowned Apache")
            self.assertEqual((base / "httpd-tmpfiles.conf").read_text(), "unowned tmpfiles")
            archive = next(base.glob("archive.*"))
            self.assertEqual((archive / str(base).lstrip("/") / "legacy.conf").read_text(),
                             "old RollCall")

    def test_uninstall_layout_current_and_incomplete(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1"
                APACHE="$1/new"
                GUARDED_APACHE="$1/old"
                HTTPD_TMPFILES="$1/httpd-tmpfiles"
                saved() { cat "$STATE/$1"; }
                PATHS=("$APACHE" "$HTTPD_TMPFILES" "$1/common")
                # Marker but no source installed: don't assume old config owned.
                select_uninstall_apache_layout
                [[ "${PATHS[*]}" == "$1/common" ]]
                # Guarded layout keeps its distinct config and dedicated tmpfiles.
                printf 'conf.d-guarded-v1\n' > "$STATE/apache-layout"
                PATHS=("$APACHE" "$HTTPD_TMPFILES" "$1/common")
                select_uninstall_apache_layout
                [[ "${PATHS[*]}" == "$GUARDED_APACHE $HTTPD_TMPFILES $1/common" ]]
                # Current standalone layout retains its own config and tmpfiles.
                printf 'conf-standalone-v2\n' > "$STATE/apache-layout"
                PATHS=("$APACHE" "$HTTPD_TMPFILES" "$1/common")
                select_uninstall_apache_layout
                [[ "${PATHS[*]}" == "$APACHE $HTTPD_TMPFILES $1/common" ]]
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_uninstall_guarded_layout_preserves_standalone_path(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "state").mkdir()
            (base / "state" / "role").write_text("both\n")
            (base / "state" / "apache-layout").write_text("conf.d-guarded-v1\n")
            (base / "standalone.conf").write_text("unowned standalone")
            (base / "guarded.conf").write_text("guarded RollCall")
            (base / "httpd-tmpfiles.conf").write_text("test tmpfiles")
            result = shell(r'''
                STATE="$1/state"
                APACHE="$1/standalone.conf"
                GUARDED_APACHE="$1/guarded.conf"
                HTTPD_TMPFILES="$1/httpd-tmpfiles.conf"
                PATHS=("$APACHE" "$HTTPD_TMPFILES")
                GROUPS_TEST=(); USERS_TEST=(); UNIT_NAMES=(); FCONTEXTS=()
                check_marker() { :; }
                confirm() { :; }
                saved() { cat "$STATE/$1"; }
                save() { printf '%s\n' "$2" > "$STATE/$1"; }
                mktemp() { command mktemp -d "$BASE/archive.XXXXXXXX"; }
                systemctl() { :; }
                dnf() { exit 90; }
                rpm() { exit 91; }
                BASE="$1"
                uninstall
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((base / "standalone.conf").read_text(), "unowned standalone")
            self.assertFalse((base / "guarded.conf").exists())
            self.assertFalse((base / "httpd-tmpfiles.conf").exists())
            archive = next(base.glob("archive.*"))
            self.assertEqual((archive / str(base).lstrip("/") / "guarded.conf").read_text(),
                             "guarded RollCall")
