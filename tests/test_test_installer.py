# SPDX-License-Identifier: AGPL-3.0-only
"""Unprivileged installer guards (RT-PKG-001, DEV-PKG-001).

No actual RPM transaction, services, SELinux changes, identities or /etc writes.
Live RHEL acceptance remains separate.
"""
from pathlib import Path
import hashlib
import os
import select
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

    def test_pam_test_is_explicit_and_uninstall_is_exclusive(self):
        for options, expected in (("", "0"), ("--pam-test", "1"),
                                  ("--client-repository repo.example.test --pam-test", "1")):
            result = shell(f"parse_options {options}; echo $PAM_TEST")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), expected)
        result = shell("parse_options --pam-test --uninstall")
        self.assertNotEqual(result.returncode, 0)

    def test_repeated_combined_install_options_supply_choices_and_confirmations(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r"""
                STATE="$1"
                parse_options --yes --role both --repository repository.example.test \
                    --repository-ip 192.0.2.10 --port 8443 --tls-mode test \
                    --key-choice ssh --ssh-key /etc/ssh/ssh_host_rsa_key --pam-test --activate-pam
                save() { printf '%s\n' "$2" > "$STATE/$1"; }
                saved() { cat "$STATE/$1"; }
                getent() { printf '192.0.2.10 STREAM repository.example.test\n'; }
                ask() { exit 90; }
                configure_endpoint
                choose_port
                [[ $ROLE == both && $REPO_IP == 192.0.2.10 && $REPO_PORT == 8443 ]]
                read_choice pki-mode unused; [[ $REPLY == test ]]
                read_choice key-choice unused; [[ $REPLY == ssh ]]
                read_choice key-path unused; [[ $REPLY == /etc/ssh/ssh_host_rsa_key ]]
                approve test
                [[ $PAM_TEST == 1 && $ACTIVATE_PAM == 1 ]]
                pam_services() { printf 'sshd\ngdm-password\n'; }
                configure_pam_test
                [[ $(saved pam-graphical) == yes ]]
                automatic_enrollment() { save host-id 4f058d6c-6670-4505-a3d1-f4a2c408ef16; }
                choose_enrollment "$(printf '%064d' 1)" ssh_host client.example
                [[ -e $STATE/host-id ]]
                parse_options --uninstall --yes
                [[ $ACTION == uninstall && $ASSUME_YES == 1 ]]
                parse_options --yes --uninstall
                [[ $ACTION == uninstall && $ASSUME_YES == 1 ]]
            """, tmp)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_streamlined_cli_supplies_ssh_account_and_enrollment_method(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r"""
                STATE="$1"; ROLE=client; REPO_DNS=repository.example.test; CA="$1/ca.pem"
                parse_options --client-repository repository.example.test --ssh-user admin@example.test \
                    --sudo-enrollment --pam-test --activate-pam --yes
                save() { printf '%s\n' "$2" > "$STATE/$1"; }
                saved() { cat "$STATE/$1"; }
                write_file() { cat > "$1"; }
                ask() { exit 91; }
                validate_public_ca() { :; }
                fetch_repository_ca() { [[ $1 == admin@example.test ]] || exit 92; printf fixture > "$2"; }
                automatic_enrollment() { [[ $4 == admin@example.test && $5 == sudo ]] || exit 93; }
                client_ca
                choose_enrollment "$(printf '%064d' 1)" ssh_host client.example
                [[ $(cat "$CA") == fixture ]]
            """, tmp)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_installer_options_reject_conflicts_and_preserve_unknown_enrollment_check(self):
        for args in (("--uninstall","--role","both"), ("--activate-pam",),
                     ("--role","bad"), ("--role","client","--role","both"),
                     ("--client-repository","repo.example.test","--role","client"),
                     ("--ssh-user","-bad"), ("--ca-file","/fixture"),
                     ("--tls-cert","/fixture"), ("--key-choice","dedicated","--ssh-key","/etc/ssh/ssh_host_rsa_key")):
            with self.subTest(args=args):
                self.assertNotEqual(shell('parse_options "$@"', *args).returncode, 0)
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r"""
                STATE="$1"; ROLE=both
                parse_options --yes --role both
                touch "$STATE/enrollment-attempted"
                confirm() { [[ $* == *previous* ]] || exit 91; printf 'explicit retry check\n'; return 1; }
                automatic_enrollment() { exit 92; }
                ask() { REPLY=""; }
                choose_enrollment "$(printf '%064d' 1)" ssh_host client.example
                [[ $CLIENT_PAUSED == 1 ]]
            """, tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("explicit retry check",result.stdout)

    def test_supplied_choice_does_not_override_saved_deployment(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp)/"role").write_text("client\n")
            result = shell(r"""
                STATE="$1"; saved() { cat "$STATE/$1"; }
                parse_options --role both
                read_choice role unused
            """,tmp)
            self.assertNotEqual(result.returncode,0)
            self.assertIn("differs from saved",result.stderr)

    def test_pam_service_selection_only_supported_existing_stacks(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("login", "sshd", "gdm-password", "gdm-launch-environment",
                         "xrdp", "xrdp-sesman", "password-auth", "system-auth", "sudo"):
                (Path(tmp)/name).touch()
            result = shell('PAM_DIR="$1"; pam_services', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), ["login","sshd","gdm-password","xrdp-sesman"])

    def test_pam_activation_and_rollback_preserve_site_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base/"pam.d").mkdir()
            (base/"state").mkdir()
            (base/"archive").mkdir()
            original = "#%PAM-1.0\nauth required pam_unix.so\nsession include system-auth\n"
            (base/"pam.d/login").write_text(original)
            (base/"pam.d/system-auth").write_text(original)
            (base/"pam.d/login").chmod(0o640)
            (base/"state/pam-services").write_text("login\n")
            (base/"state/pam-module-path").write_text("/usr/lib64/security/pam_rollcall_test.so\n")
            result = shell(r"""
                STATE="$1/state"; PAM_DIR="$1/pam.d"
                saved() { cat "$STATE/$1"; }
                save() { printf '%s\n' "$2" > "$STATE/$1"; }
                root_dir() { [[ -d $1 && ! -L $1 ]]; }
                pam_regular() { [[ -f $1 && ! -L $1 ]] || die unsafe; }
                write_file() { cat > "$1"; }
                pam_listeners_ready() { :; }
                parse_options --pam-test --activate-pam --yes
                confirm() { exit 94; }
                activate_pam_test
                activate_pam_test
                [[ $(grep -Fc pam_rollcall_test.so "$PAM_DIR/login") == 1 ]]
                grep -Fxq "$(pam_line)" "$PAM_DIR/login"
                printf '# later administrator edit\n' >> "$PAM_DIR/login"
                rollback_pam_test "$1/archive"
                rollback_pam_test "$1/archive"
            """, tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((base/"pam.d/login").read_text(), original+"# later administrator edit\n")
            self.assertEqual((base/"pam.d/login").stat().st_mode & 0o777, 0o640)
            self.assertEqual((base/"pam.d/system-auth").read_text(), original)
            self.assertEqual((base/"state/pam-original-login").read_text(), original)

    def test_pam_refuses_unowned_and_changed_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base/"pam.d").mkdir()
            (base/"state").mkdir()
            (base/"archive").mkdir()
            target = base/"pam.d/login"
            original = "session include system-auth\n"
            target.write_text(original+"session required pam_rollcall_test.so\n")
            (base/"state/pam-services").write_text("login\n")
            (base/"state/pam-module-path").write_text("/usr/lib64/security/pam_rollcall_test.so\n")
            setup = r"""
                STATE="$1/state"; PAM_DIR="$1/pam.d"
                saved() { cat "$STATE/$1"; }
                root_dir() { [[ -d $1 && ! -L $1 ]]; }
                pam_regular() { [[ -f $1 && ! -L $1 ]] || die unsafe; }
            """
            result = shell(setup+'pam_check_stack login "$(pam_line)"', tmp)
            self.assertNotEqual(result.returncode, 0)
            (base/"state/pam-original-login").write_text(original)
            result = shell(setup+'rollback_pam_test "$1/archive"', tmp)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Modified PAM entry", result.stderr)
            self.assertIn("session required pam_rollcall_test.so", target.read_text())

    def test_pam_rollback_refuses_manual_reference_outside_managed_services(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base/"pam.d").mkdir()
            (base/"state").mkdir()
            (base/"archive").mkdir()
            (base/"pam.d/other").write_text("session optional pam_rollcall_test.so\n")
            (base/"state/pam-services").write_text("login\n")
            (base/"state/pam-module-path").write_text("/usr/lib64/security/pam_rollcall_test.so\n")
            result = shell(r"""
                STATE="$1/state"; PAM_DIR="$1/pam.d"
                saved() { cat "$STATE/$1"; }
                root_dir() { [[ -d $1 && ! -L $1 ]]; }
                rollback_pam_test "$1/archive"
            """, tmp)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("still references", result.stderr)

    def run_smoke(self, replies, budget=30, sleep_step=1):
        """Exercise the real JSON check with mocked curl and elapsed time."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "replies").write_text("\n".join(replies) + "\n")
            result = shell(r'''
                STATE="$1"; PY="$2"; budget="$3"; step="$4"
                CA="$STATE/ca.pem"; REPO_DNS=repo.example.test
                REPO_PORT=8443; REPO_IP=192.0.2.10
                ORIGIN=https://repo.example.test:8443
                curl() {
                    local out limit reply count
                    [[ $* == *"--cacert $CA"* && $* == *"--resolve $REPO_DNS:$REPO_PORT:$REPO_IP"* &&
                       $* == *"--noproxy *"* && $* == *"$ORIGIN/v1/challenges"* && $* != *--insecure* ]] || exit 91
                    while (( $# )); do
                        case "$1" in
                            -o) out=$2; shift;;
                            --max-time) limit=$2; shift;;
                        esac
                        shift
                    done
                    printf '%s\n' "$limit" >> "$STATE/attempts"
                    count=$(wc -l < "$STATE/attempts")
                    reply=$(sed -n "${count}p" "$STATE/replies")
                    case "$reply" in
                        curl:*) return "${reply#curl:}";;
                        invalid) printf '{"ok":true}' > "$out"; echo 400;;
                        400) printf '{"error":{"code":"invalid_request"},"ok":false}' > "$out"; echo 400;;
                        *) echo "${reply:-503}";;
                    esac
                }
                sleep() { [[ $1 == 1 ]] || exit 92; SECONDS=$((SECONDS + step)); }
                SECONDS=0
                smoke "$budget"
            ''', tmp, sys.executable, str(budget), str(sleep_step))
            self.assertFalse(list(base.glob(".probe.*")))
            attempts = (base / "attempts").read_text().splitlines()
            return result, [int(limit) for limit in attempts]

    def test_https_readiness_retries_transient_startup_errors(self):
        result, attempts = self.run_smoke(["curl:7", "503", "400"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(attempts), 3)
        self.assertIn("HTTPS/authority smoke test passed", result.stdout)
        self.assertIn("Waiting up to 30 seconds", result.stderr)

    def test_https_readiness_success_does_not_sleep(self):
        result, attempts = self.run_smoke(["400"])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(attempts), 1)
        self.assertNotIn("Waiting", result.stderr)

    def test_https_readiness_deadline_caps_each_request(self):
        result, attempts = self.run_smoke(["503"] * 5, sleep_step=7)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(attempts), 5)
        self.assertTrue(all(0 < limit <= 10 for limit in attempts))
        self.assertLessEqual(attempts[-1], 2)
        self.assertIn("expected 400, got 503", result.stderr)

    def test_https_readiness_nontransient_failures_fail_immediately(self):
        for reply, message in [("curl:60", "curl exit 60"), ("404", "got 404"),
                               ("invalid", "Unexpected challenge response")]:
            with self.subTest(reply=reply):
                result, attempts = self.run_smoke([reply, "400"])
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(len(attempts), 1)
                self.assertIn(message, result.stderr)

    def test_remote_client_probe_remains_single_attempt(self):
        result, attempts = self.run_smoke(["curl:7", "400"], budget=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(attempts), 1)
        self.assertIn("curl exit 7", result.stderr)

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
                FAPOLICYD_TRUST="$1/trust.d/rollcall-test-installer"
                remove_legacy_selinux_module() { :; }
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

    def test_fapolicyd_manifest_only_installed_code_and_wrappers(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            contents = {"src/rollcall/client/cli.py": b"print('test')\n",
                        "src/rollcall/common/__init__.py": b"",
                        "bin/rollcall": b"wrapper",
                        "bin/rollcall-admin": b"admin wrapper",
                        "wsgi/rollcall.wsgi": b"wsgi",
                        "src/rollcall/client/cache.pyc": b"untrusted cache",
                        "bin/unrelated": b"not ours"}
            for name, content in contents.items():
                path = base/name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            for role in ("client", "both", "server"):
                result = shell(r'''
                    OPT="$1"; ROLE="$2"
                    # Exercise manifest selection/hashing in unprivileged CI.
                    trusted_app_file() { [[ -f $1 && ! -L $1 ]] || die "unsafe test path"; }
                    fapolicyd_manifest
                ''', tmp, role)
                self.assertEqual(result.returncode, 0, result.stderr)
                expected = {
                    f"{base/name} {len(content)} {hashlib.sha256(content).hexdigest()}"
                    for name, content in contents.items()
                    if name.endswith(".py") or name == "bin/rollcall"
                    or (name in ("bin/rollcall-admin", "wsgi/rollcall.wsgi") and role != "client")
                }
                self.assertEqual(set(result.stdout.splitlines()), expected)

    def test_admin_wrapper_only_on_repository_roles(self):
        with tempfile.TemporaryDirectory() as tmp:
            for role in ("client", "server", "both"):
                base = Path(tmp)/role
                (base/"bin").mkdir(parents=True)
                result = shell(r'''
                    OPT="$1"; STATE="$1/state"; ROLE="$2"; PY=/usr/bin/python3.9
                    write_file() { [[ $1 == "$OPT/bin/rollcall-admin" && $2 == 0755 ]] || exit 92; cat > "$1"; chmod "$2" "$1"; }
                    role_admin_wrapper
                ''', str(base), role)
                self.assertEqual(result.returncode, 0, result.stderr)
                wrapper = base/"bin/rollcall-admin"
                self.assertEqual(wrapper.exists(), role != "client")
                if wrapper.exists():
                    self.assertIn("rollcall.server.admin_cli", wrapper.read_text())

    def test_existing_client_admin_wrapper_and_trust_migrate(self):
        for variant in ("no-trust", "old", "interrupted", "modified", "changed-wrapper"):
            with self.subTest(variant=variant), tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                for name in ("opt/bin", "opt/src", "state", "trust.d"):
                    (base/name).mkdir(parents=True)
                (base/"opt/bin/rollcall").write_text("client wrapper")
                (base/"opt/src/module.py").write_text("# test source")
                result = shell(r'''
                    OPT="$1/opt"; STATE="$1/state"; ROLE=client; PY=/usr/bin/python3.9
                    FAPOLICYD_TRUST="$1/trust.d/rollcall-test-installer"
                    trusted_app_file() { [[ -f $1 && ! -L $1 ]] || die "unsafe test path"; }
                    private_file() { [[ -f $1 && ! -L $1 ]] || die "unsafe test state"; }
                    restorecon() { :; }
                    wrapper="$OPT/bin/rollcall-admin"
                    admin_wrapper > "$wrapper"; chmod 0755 "$wrapper"
                    new=$(fapolicyd_manifest)
                    hash=$(sha256sum "$wrapper")
                    old="$new"$'\n'"$wrapper $(stat -c %s "$wrapper") ${hash%% *}"
                    if [[ $2 != no-trust ]]; then
                        printf '%s\n' "$old" > "$STATE/fapolicyd-manifest"
                        printf '%s\n' "$old" > "$FAPOLICYD_TRUST"
                        if [[ $2 == interrupted ]]; then printf '%s\n' "$new" > "$FAPOLICYD_TRUST"; fi
                        if [[ $2 == modified ]]; then echo 'site edit' >> "$FAPOLICYD_TRUST"; fi
                        if [[ $2 == changed-wrapper ]]; then echo 'site edit' >> "$wrapper"; fi
                    fi
                    role_admin_wrapper
                    [[ ! -e "$wrapper" && -e "$OPT/bin/rollcall" ]]
                    role_admin_wrapper
                    if [[ $2 != no-trust ]]; then
                        cmp "$STATE/fapolicyd-manifest" "$FAPOLICYD_TRUST"
                        cmp "$STATE/fapolicyd-manifest" <(printf '%s\n' "$new")
                    fi
                ''', tmp, variant)
                wrapper = base/"opt/bin/rollcall-admin"
                if variant in ("modified", "changed-wrapper"):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertTrue(wrapper.exists())
                    self.assertIn("not removing", result.stderr)
                    if variant == "modified":
                        self.assertIn("site edit", (base/"trust.d/rollcall-test-installer").read_text())
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertFalse(wrapper.exists())

    def test_fapolicyd_active_registers_only_owned_manifest_and_removes_it(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base/"state").mkdir()
            (base/"trust.d").mkdir()
            (base/"trust.d"/"manual").write_text("pre-existing trust")
            result = shell(r'''
                STATE="$1/state"; FAPOLICYD_TRUST="$1/trust.d/rollcall-test-installer"
                root_dir() { :; }
                private_file() { :; }
                stat() { if [[ $* == "-c %u $FAPOLICYD_TRUST" ]]; then echo 0; else command stat "$@"; fi; }
                owner="$(id -un):$(id -gn)"
                eval "$(declare -f write_file | sed 's/^write_file /original_write_file /')"
                write_file() { original_write_file "$1" "$2" "$owner"; }
                fapolicyd_manifest() { printf '/opt/rollcall-test/bin/rollcall 7 %064d\n' 1; }
                systemctl() { [[ $* == 'is-active --quiet fapolicyd.service' ]]; }
                fapolicyd-cli() { [[ $1 == --update ]] || exit 91; echo reload >> "$STATE/reloads"; }
                restorecon() { :; }
                ensure_fapolicyd_trust
                cmp "$STATE/fapolicyd-manifest" "$FAPOLICYD_TRUST"
                ensure_fapolicyd_trust
                remove_fapolicyd_trust
                [[ ! -e $FAPOLICYD_TRUST && -e "$STATE/fapolicyd-manifest" ]]
                [[ $(wc -l < "$STATE/reloads") == 3 ]]
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((base/"trust.d"/"manual").read_text(), "pre-existing trust")

    def test_fapolicyd_inactive_or_unowned_is_not_modified(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base/"state").mkdir()
            (base/"trust.d").mkdir()
            trust = base/"trust.d"/"rollcall-test-installer"
            trust.write_text("site trust")
            result = shell(r'''
                STATE="$1/state"; FAPOLICYD_TRUST="$1/trust.d/rollcall-test-installer"
                systemctl() { return 3; }
                fapolicyd-cli() { exit 99; }
                ensure_fapolicyd_trust
                remove_fapolicyd_trust
                [[ ! -e "$STATE/fapolicyd-manifest" ]]
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(trust.read_text(), "site trust")
            result = shell(r'''
                STATE="$1/state"; FAPOLICYD_TRUST="$1/trust.d/rollcall-test-installer"
                systemctl() { :; }
                root_dir() { :; }
                fapolicyd_manifest() { echo fixture; }
                fapolicyd-cli() { exit 99; }
                ensure_fapolicyd_trust
            ''', tmp)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("Existing path not owned", result.stderr)
            self.assertEqual(trust.read_text(), "site trust")

    def test_fapolicyd_changed_trust_file_preserved_on_uninstall(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base/"state").mkdir()
            (base/"trust.d").mkdir()
            (base/"state"/"fapolicyd-manifest").write_text("original trust\n")
            trust = base/"trust.d"/"rollcall-test-installer"
            trust.write_text("original trust\nsite modification\n")
            result = shell(r'''
                STATE="$1/state"; FAPOLICYD_TRUST="$1/trust.d/rollcall-test-installer"
                private_file() { :; }
                stat() { if [[ $* == "-c %u $FAPOLICYD_TRUST" ]]; then echo 0; else command stat "$@"; fi; }
                fapolicyd-cli() { exit 99; }
                remove_fapolicyd_trust
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("trust file changed", result.stderr)
            self.assertEqual(trust.read_text(), "original trust\nsite modification\n")

    def test_legacy_fapolicyd_cleanup_archives_test_only_entries_and_refreshes(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base/"trust.d").mkdir()
            (base/"archive").mkdir()
            trust = base/"trust.d"/"rollcall-test"
            contents = "# legacy file\n/opt/rollcall-test/bin/rollcall 7 " + "1"*64 + "\n"
            trust.write_text(contents)
            (base/"trust.d"/"site").write_text("site trust")
            result = shell(r'''
                FAPOLICYD_TRUST="$1/trust.d/rollcall-test-installer"
                stat() { if [[ $1 == -c && $2 == %u ]]; then echo 0; else command stat "$@"; fi; }
                systemctl() { [[ $* == 'is-active --quiet fapolicyd.service' ]]; }
                fapolicyd-cli() { [[ $1 == --update ]] || exit 90; echo refresh; }
                remove_legacy_fapolicyd_trust "$1/archive"
                remove_legacy_fapolicyd_trust "$1/archive"
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(trust.exists())
            self.assertEqual((base/"archive"/str(trust).lstrip("/")).read_text(), contents)
            self.assertEqual((base/"trust.d"/"site").read_text(), "site trust")
            self.assertEqual(result.stdout.count("refresh"), 2)

    def test_legacy_fapolicyd_cleanup_preserves_mixed_site_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base/"trust.d").mkdir()
            (base/"archive").mkdir()
            trust = base/"trust.d"/"rollcall-test"
            contents = "/opt/rollcall-test/bin/rollcall 7 "+"1"*64+"\n/opt/site/bin/app 1 "+"2"*64+"\n"
            trust.write_text(contents)
            result = shell(r'''
                FAPOLICYD_TRUST="$1/trust.d/rollcall-test-installer"
                stat() { if [[ $1 == -c && $2 == %u ]]; then echo 0; else command stat "$@"; fi; }
                fapolicyd-cli() { exit 90; }
                remove_legacy_fapolicyd_trust "$1/archive"
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("non-test entries", result.stderr)
            self.assertEqual(trust.read_text(), contents)

    def test_pam_selinux_scoped_install_resume_and_conflicting_priority(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1"
                saved() { [[ $1 == pam-services ]] || exit 99; printf 'sshd\ngdm-password\n'; }
                write_file() {
                    if [[ -e $1 ]]; then cmp -s "$1" -; else cat > "$1"; fi
                }
                semodule() {
                    if [[ $* == --list-modules=full ]]; then
                        if [[ -f $STATE/installed ]]; then echo '400 rollcall_test_pam cil'; fi
                        echo '100 ssh cil'
                    else
                        [[ $1 == -X && $2 == 400 && $3 == -i &&
                           $4 == "$STATE/rollcall_test_pam.cil" ]] || exit 90
                        touch "$STATE/installed"
                    fi
                }
                ensure_context() {
                    [[ $1 == 3 || $1 == 4 ]] || exit 91
                    printf '%s %s\n' "${FCONTEXTS[$1]}" "${FTYPES[$1]}"
                }
                ensure_pam_selinux
                ensure_pam_selinux
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.splitlines(), [
                "/var/run/rollcall-test/pam-hint[.]sock rollcall_test_pam_socket_t",
                "/var/run/rollcall-test/pam-login[.]sock rollcall_test_pam_socket_t",
            ] * 2)
            policy = (Path(tmp) / "rollcall_test_pam.cil").read_text()
            self.assertEqual(policy.splitlines(), [
                "(type rollcall_test_pam_socket_t)",
                "(typeattributeset file_type (rollcall_test_pam_socket_t))",
                "(roletype object_r rollcall_test_pam_socket_t)",
                "(allow sshd_t rollcall_test_pam_socket_t (sock_file (write)))",
                "(allow sshd_t unconfined_service_t (unix_dgram_socket (sendto)))",
                "(allow sshd_t unconfined_service_t (unix_stream_socket (connectto)))",
                "(allow xdm_t rollcall_test_pam_socket_t (sock_file (write)))",
                "(allow xdm_t unconfined_service_t (unix_dgram_socket (sendto)))",
                "(allow xdm_t unconfined_service_t (unix_stream_socket (connectto)))",
            ])
            for entry in ("500 rollcall_test_pam cil", "400 rollcall_test_pam pp"):
                result = shell(r'''
                    STATE="$1"
                    semodule() { [[ $* == --list-modules=full ]] || exit 92; echo "$ENTRY"; }
                    ENTRY="$2"
                    ensure_pam_selinux
                ''', tmp, entry)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Conflicting RollCall PAM SELinux module", result.stderr)

    def test_pam_policy_omits_unselected_desktop_domain(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1"
                saved() { printf 'sshd\nlogin\n'; }
                write_file() { cat > "$1"; }
                semodule() { :; }
                ensure_context() { :; }
                ensure_pam_selinux
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            policy = (Path(tmp) / "rollcall_test_pam.cil").read_text()
            self.assertIn("(allow sshd_t unconfined_service_t (unix_stream_socket (connectto)))", policy)
            self.assertNotIn("xdm_t", policy)
            self.assertNotIn("var_run_t", policy)

    def test_pam_policy_does_not_grant_ssh_stream_permission_without_ssh(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r"""
                STATE="$1"
                saved() { printf 'gdm-password\nlogin\n'; }
                write_file() { cat > "$1"; }
                semodule() { :; }
                ensure_context() { :; }
                ensure_pam_selinux
            """, tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            policy = (Path(tmp) / "rollcall_test_pam.cil").read_text()
            self.assertIn("(allow xdm_t unconfined_service_t (unix_dgram_socket (sendto)))", policy)
            self.assertNotIn("sshd_t", policy)
            self.assertIn("(allow xdm_t unconfined_service_t (unix_stream_socket (connectto)))", policy)
            self.assertNotIn("var_run_t", policy)

    def test_pam_console_policy_is_scoped_and_does_not_grant_signull(self):
        for services in ("login", "xrdp-sesman"):
            with self.subTest(services=services), tempfile.TemporaryDirectory() as tmp:
                result = shell(r"""
                    STATE="$1"; SERVICES="$2"
                    saved() { printf '%s\n' "$SERVICES"; }
                    write_file() { cat > "$1"; }
                    semodule() { :; }
                    ensure_context() { :; }
                    ensure_pam_selinux
                """, tmp, services)
                self.assertEqual(result.returncode, 0, result.stderr)
                policy = (Path(tmp) / "rollcall_test_pam.cil").read_text()
                expected = [
                    "(type rollcall_test_pam_socket_t)",
                    "(typeattributeset file_type (rollcall_test_pam_socket_t))",
                    "(roletype object_r rollcall_test_pam_socket_t)",
                ]
                if services == "login":
                    expected += [
                        "(allow local_login_t rollcall_test_pam_socket_t (sock_file (write)))",
                        "(allow local_login_t unconfined_service_t (unix_dgram_socket (sendto)))",
                        "(allow local_login_t unconfined_service_t (unix_stream_socket (connectto)))",
                    ]
                self.assertEqual(policy.splitlines(), expected)
                self.assertNotIn("signull",policy)

    def test_pam_readiness_checks_both_private_socket_types(self):
        result = shell(r'''
            HINT=var_run_t LOGIN=var_run_t
            stat() {
                [[ $1 == -c && $2 == %C ]] || exit 90
                case "$3" in
                    "$RUN/pam-hint.sock") echo "system_u:object_r:$HINT:s0";;
                    "$RUN/pam-login.sock") echo "system_u:object_r:$LOGIN:s0";;
                    *) exit 93;;
                esac
            }
            if pam_socket_labels_ready; then exit 91; fi
            HINT=rollcall_test_pam_socket_t
            if pam_socket_labels_ready; then exit 92; fi
            LOGIN=rollcall_test_pam_socket_t
            pam_socket_labels_ready
        ''')
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_pam_selinux_cleanup_exact_module_and_contexts(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1"
                semodule() {
                    if [[ $* == --list-modules=full ]]; then
                        printf '100 rollcall_test_pam cil\n400 rollcall_test_pam cil\n400 site_other cil\n'
                    else
                        [[ $* == '-X 400 -r rollcall_test_pam' ]] || exit 90
                        printf 'removed PAM module\n'
                    fi
                }
                semanage() {
                    if [[ $* == 'fcontext -l -C' ]]; then
                        printf '%s all files system_u:object_r:rollcall_test_pam_socket_t:s0\n' "${FCONTEXTS[3]}" "${FCONTEXTS[4]}"
                        printf '/var/run/site/pam-login[.]sock all files system_u:object_r:rollcall_test_pam_socket_t:s0\n'
                    else
                        [[ $1 == fcontext && $2 == -d && ( $3 == "${FCONTEXTS[3]}" || $3 == "${FCONTEXTS[4]}" ) ]] || exit 91
                        printf 'removed PAM context\n'
                    fi
                }
                remove_test_contexts
                remove_legacy_selinux_module
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.count("removed PAM context"), 2)
            self.assertEqual(result.stdout.count("removed PAM module"), 1)

    def test_legacy_selinux_module_removes_exact_local_priority_only(self):
        result = shell(r'''
            semodule() {
                if [[ $* == --list-modules=full ]]; then
                    printf '100 local_rollcall_test cil\n400 local_rollcall_test cil\n400 local_rollcall_test_other cil\n'
                else
                    [[ $* == '-X 400 -r local_rollcall_test' ]] || exit 90
                    printf 'removed exact module\n'
                fi
            }
            remove_legacy_selinux_module
            semodule() {
                [[ $* == --list-modules=full ]] || exit 91
                printf '100 local_rollcall_test cil\n400 local_rollcall_test_other cil\n'
            }
            remove_legacy_selinux_module
        ''')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.count("removed exact module"), 1)

    def test_selinux_cleanup_exact_test_contexts_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1"; printf '%s\n' "${FCONTEXTS[0]}" > "$STATE/context-0"
                saved() { cat "$STATE/$1"; }
                semanage() {
                    if [[ $* == 'fcontext -l -C' ]]; then
                        printf '%s all files system_u:object_r:httpd_sys_content_t:s0\n' "${FCONTEXTS[0]}"
                        printf '%s all files system_u:object_r:httpd_var_run_t:s0\n' "${FCONTEXTS[1]}"
                        printf '%s all files system_u:object_r:site_custom_t:s0\n' "${FCONTEXTS[2]}"
                        printf '%s directory system_u:object_r:site_custom_t:s0\n' "${FCONTEXTS[0]}"
                        printf '/opt/site all files system_u:object_r:httpd_sys_content_t:s0\n'
                    else
                        [[ $1 == fcontext && $2 == -d && ( $3 == "${FCONTEXTS[0]}" || $3 == "${FCONTEXTS[1]}" ) ]] || exit 92
                        printf 'removed %s\n' "$3"
                    fi
                }
                remove_test_contexts
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.count("removed "), 2)
            self.assertIn("context differs", result.stderr)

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

    def test_ssh_ca_retrieval_and_streamlined_enrollment_reuse_account(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                            "-keyout", str(base/"fixture.key"), "-out", str(base/"fixture.pem"),
                            "-nodes", "-days", "1", "-subj", "/CN=fixture-ca"],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            result = shell(r'''
                STATE="$1"; CA="$1/ca.pem"; REPO_DNS=repository.example.test; ROLE=client
                QUICK_REPOSITORY=$REPO_DNS; QUICK_SUDO=0
                save() { printf '%s\n' "$2" > "$STATE/$1"; }
                saved() { cat "$STATE/$1"; }
                write_file() { cat > "$1"; }
                ask() { printf '%s\n' "$1" >> "$STATE/prompts"; REPLY=admin@example.test; }
                timeout() { [[ $1 == --foreground && $2 == 300 ]] || exit 31; shift 2; "$@"; }
                ssh() {
                    [[ " $* " == *" -T -n "* && " $* " == *" StrictHostKeyChecking=ask "* &&
                       " $* " == *" -l admin@example.test "* && " $* " == *" ControlMaster=auto "* &&
                       ${@: -2:1} == repository.example.test &&
                       ${@: -1} == 'cat /etc/rollcall-test/ca.pem' ]] || exit 32
                    cat "$STATE/fixture.pem"
                }
                confirm() { exit 33; }
                automatic_enrollment() {
                    [[ $4 == admin@example.test && $5 == direct ]] || exit 34
                    echo "enrollment via same account"
                }
                client_ca
                [[ $(saved ca-hash) == $(sha256sum < "$CA" | cut -d' ' -f1) ]]
                choose_enrollment "$(printf '%064d' 1)" ssh_host client.example
                client_ca
                [[ $(wc -l < "$STATE/prompts") == 1 ]]
                cmp "$CA" "$STATE/fixture.pem"
                [[ -z $(find "$STATE" -name '.ca-retrieval.*' -print) ]]
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("enrollment via same account", result.stdout)
            self.assertEqual((base/"ca.pem").read_bytes(), (base/"fixture.pem").read_bytes())
            (base/"bundled-private.pem").write_bytes((base/"fixture.pem").read_bytes() +
                                                     (base/"fixture.key").read_bytes())
            result = shell('validate_public_ca "$1"', str(base/"bundled-private.pem"))
            self.assertNotEqual(result.returncode, 0)
            result = shell(r'''
                STATE="$1"; REPO_DNS=repository.example.test; BATCH_ENROLLMENT=1
                timeout() { [[ $1 == --foreground && $2 == 75 ]] || exit 31; shift 2; "$@"; }
                ssh() {
                    [[ " $* " == *" BatchMode=yes "* && " $* " == *" StrictHostKeyChecking=yes "* ]] || exit 32
                    cat "$STATE/fixture.pem"
                }
                fetch_repository_ca admin "$STATE/batch.pem"
                cmp "$STATE/batch.pem" "$STATE/fixture.pem"
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_ssh_ca_failure_falls_back_to_independently_verified_manual_ca(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base/"fixture.pem").write_text("fixture-public-certificate")
            result = shell(r'''
                STATE="$1"; CA="$1/ca.pem"; REPO_DNS=repository.example.test; ROLE=client
                save() { printf '%s\n' "$2" > "$STATE/$1"; }
                saved() { cat "$STATE/$1"; }
                write_file() { cat > "$1"; }
                ask() {
                    case "$1" in
                        *retrieval*) REPLY=ssh ;;
                        *account*) REPLY=admin ;;
                        *transferred*) REPLY="$STATE/fixture.pem" ;;
                        *SHA-256*) REPLY=$(sha256sum < "$STATE/fixture.pem" | cut -d' ' -f1) ;;
                        *) exit 35 ;;
                    esac
                }
                fetch_repository_ca() { printf 'partial' > "$2"; return 1; }
                validate_public_ca() { [[ $1 == "$STATE/fixture.pem" ]]; }
                client_ca
                cmp "$CA" "$STATE/fixture.pem"
                [[ -z $(find "$STATE" -name '.ca-retrieval.*' -print) ]]
                printf 'tampered' >> "$CA"
                client_ca
            ''', tmp)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("SSH CA retrieval failed", result.stderr)
            self.assertIn("CA has changed", result.stderr)

    def test_streamlined_endpoint_uses_dns_and_default_port_without_prompts(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1"
                parse_options --client-repository repository.example.test
                save() {
                    if [[ -e $STATE/$1 && $(cat "$STATE/$1") != "$2" ]]; then die "saved value changed"; fi
                    printf '%s\n' "$2" > "$STATE/$1"
                }
                getent() { printf '192.0.2.10 STREAM repository.example.test\n192.0.2.10 DGRAM\n'; }
                ask() { exit 90; }
                configure_endpoint
                choose_port
                [[ $ROLE == client && $REPO_IP == 192.0.2.10 && $ORIGIN == https://repository.example.test:8443 ]]
                parse_options --client-repository repository.example.test --port 9000 --sudo-enrollment
                configure_endpoint
                choose_port
                [[ $REPO_PORT == 9000 && $QUICK_SUDO == 1 ]]
                parse_options --client-repository other.example.test
                configure_endpoint
            ''', tmp)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("saved value changed", result.stderr)
        for args in (("--client-repository", "bad;id"), ("--sudo-enrollment",),
                     ("--client-repository", "repo.example.test", "--allow-existing-apache")):
            result = shell('parse_options "$@"', *args)
            self.assertNotEqual(result.returncode, 0, result.stderr)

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
            self.assertIn("--kind dedicated --hostname=client.example --reason", result.stdout)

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
            self.assertNotIn("Run on the repository:", result.stdout)

    def test_fresh_client_setup_persists_existing_uuid_returned_by_repository(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                STATE="$1"; PY="$2"; ROLE=client
                mkdir -p "$STATE/first" "$STATE/reinstalled"
                BASE="$STATE"
                save() { printf '%s\n' "$2" > "$STATE/$1"; }
                ssh_enrollment() {
                    # The authority has one existing identity and returns the
                    # same successful response on both independent installs.
                    printf '%s\n' '{"ok":true,"result":{"host_id":"4f058d6c-6670-4505-a3d1-f4a2c408ef16","credential_ref":"fixture"}}' > "$6"
                }
                for install in first reinstalled; do
                    STATE="$BASE/$install"
                    automatic_enrollment "$(printf '%064d' 1)" ssh_host client.example admin direct
                    [[ $HOST_ID == 4f058d6c-6670-4505-a3d1-f4a2c408ef16 ]]
                done
                cmp "$BASE/first/host-id" "$BASE/reinstalled/host-id"
            ''', tmp, sys.executable)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Enrollment confirmed", result.stdout)

    def test_remote_enrollment_uses_interactive_or_batch_ssh_and_direct_or_sudo(self):
        for batch, method in ((0, "sudo"), (0, "direct"), (1, "sudo"), (1, "direct")):
            with self.subTest(batch=batch, method=method), tempfile.TemporaryDirectory() as tmp:
                result = shell(r'''
                    STATE="$1"; PY="$2"; ROLE=client; REPO_DNS=repository.example.test
                    BATCH_ENROLLMENT=$3; METHOD=$4
                    printf 'fixture-public-key\n' > "$STATE/enrollment.pub"
                    save() { printf '%s\n' "$2" > "$STATE/$1"; }
                    confirm() { [[ $* == *SSH* ]]; }
                    ask() { if [[ $1 == *authorization* ]]; then REPLY=$METHOD; else REPLY=admin; fi; }
                    timeout() {
                        [[ $1 == --foreground ]] || exit 30
                        if (( BATCH_ENROLLMENT )); then [[ $2 == 75 ]] || exit 30; else [[ $2 == 300 ]] || exit 30; fi
                        shift 2; "$@"
                    }
                    fixture_admin() {
                        [[ $1 == enroll && $2 == --machine-derivative && $4 == --public-key &&
                           $6 == --kind && $7 == dedicated && $8 == --hostname=client.example ]] || exit 32
                        [[ $(cat "$5") == fixture-public-key ]] || exit 33
                        echo '{"ok":true,"result":{"host_id":"4f058d6c-6670-4505-a3d1-f4a2c408ef16"}}'
                    }
                    sudo() {
                        [[ $METHOD == sudo ]] || exit 31
                        if (( BATCH_ENROLLMENT )); then [[ $1 == -n ]] || exit 31; shift; fi
                        [[ $1 == fixture_admin ]] || exit 31
                        printf 'sudo password prompt (mock): ' >&2
                        "$@"
                    }
                    export -f sudo fixture_admin
                    export BATCH_ENROLLMENT METHOD
                    ssh() {
                        if (( BATCH_ENROLLMENT )); then
                            [[ " $* " == *" BatchMode=yes "* && " $* " == *" StrictHostKeyChecking=yes "* && " $* " == *" -T "* ]] || exit 35
                        else
                            [[ " $* " == *" BatchMode=no "* && " $* " == *" StrictHostKeyChecking=ask "* && " $* " == *" -tt "* ]] || exit 35
                        fi
                        [[ ${@: -2:1} == repository.example.test && " $* " == *" -l admin "* ]] || exit 36
                        local remote="${@: -1}"
                        remote=${remote//\/opt\/rollcall-test\/bin\/rollcall-admin/fixture_admin}
                        if [[ $METHOD == direct && $remote == *'sudo '* ]]; then exit 37; fi
                        printf 'SSH banner and password prompt (mock): '
                        bash -c "$remote"
                    }
                    choose_enrollment "$(printf '%064d' 1)" dedicated client.example
                    [[ $HOST_ID == 4f058d6c-6670-4505-a3d1-f4a2c408ef16 ]]
                ''', tmp, sys.executable, str(batch), method)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertTrue((Path(tmp)/"host-id").exists())
                self.assertIn("SSH banner and password prompt (mock): ", result.stdout)
                self.assertNotIn("Run on the repository:", result.stdout)
                self.assertFalse(list(Path(tmp).glob(".enrollment-result.*")))

    def test_enrollment_relay_keeps_only_structured_result_and_rejects_duplicates(self):
        with tempfile.TemporaryDirectory() as tmp:
            result = shell(r'''
                PY="$2"
                printf 'prompt: ' | relay_enrollment_result "$1/result"
            ''', tmp, sys.executable)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "prompt: ")
            self.assertEqual((Path(tmp)/"result").read_text(), "")
            result = shell(r'''
                PY="$2"
                printf 'prompt: \r\nROLLCALL_ENROLLMENT_RESULT={"ok":true}\r\n' | relay_enrollment_result "$1/result"
            ''', tmp, sys.executable)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((Path(tmp)/"result").read_text(), '{"ok":true}')
            result = shell(r'''
                PY="$2"
                printf 'ROLLCALL_ENROLLMENT_RESULT={"ok":true}\nROLLCALL_ENROLLMENT_RESULT={"ok":true}\n' | relay_enrollment_result "$1/result"
            ''', tmp, sys.executable)
            self.assertNotEqual(result.returncode, 0)

    def test_enrollment_relay_shows_password_prompt_before_newline_or_exit(self):
        with tempfile.TemporaryDirectory() as tmp:
            process = subprocess.Popen(
                ["bash", "-c", 'source "$1"; PY="$2"; relay_enrollment_result "$3"',
                 "test", str(SCRIPT), sys.executable, str(Path(tmp)/"result")],
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                process.stdin.write(b"Password: ")
                process.stdin.flush()
                ready, _, _ = select.select([process.stdout], [], [], 3)
                self.assertTrue(ready, "Authentication prompt must be visible before Enter")
                self.assertEqual(os.read(process.stdout.fileno(), 4096), b"Password: ")
                process.stdin.write(b'\r\nROLLCALL_ENROLLMENT_RESULT={"ok":true}\r\n')
                process.stdin.flush()
                process.communicate(timeout=3)
                self.assertEqual(process.returncode, 0)
                self.assertEqual((Path(tmp)/"result").read_text(), '{"ok":true}')
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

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
                confirm() { [[ $* == *previous* ]] || return 91; return 1; }
                ask() { REPLY=""; }
                choose_enrollment "$(printf '%064d' 1)" ssh_host client.example
                [[ $CLIENT_PAUSED == 1 ]]
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("Previous automatic enrollment attempted", result.stdout)
            result = shell(r'''
                STATE="$1"; ROLE=client
                confirm() { return 0; }
                ask() { if [[ $1 == *authorization* ]]; then REPLY=direct; else REPLY=admin; fi; }
                automatic_enrollment() { [[ $4 == admin && $5 == direct ]] || return 1; echo 'confirmed retry'; }
                choose_enrollment "$(printf '%064d' 1)" ssh_host client.example
            ''', tmp)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("confirmed retry", result.stdout)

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
                mv "$DEST/etc/systemd/system/rollcall-test-client.service" "$DEST/client-no-pam.service"
                PAM_TEST=1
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
            self.assertNotIn("--restore-pam-contexts", (base / "client-no-pam.service").read_text())
            self.assertIn("--restore-pam-contexts", (units / "rollcall-test-client.service").read_text())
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
                FAPOLICYD_TRUST="$1/trust.d/rollcall-test-installer"
                remove_legacy_selinux_module() { :; }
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
                FAPOLICYD_TRUST="$1/trust.d/rollcall-test-installer"
                remove_legacy_selinux_module() { :; }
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
