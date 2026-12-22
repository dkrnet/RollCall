# SPDX-License-Identifier: AGPL-3.0-only
"""Static policy boundary guards; compilation and enforcing hosts are separate."""
from pathlib import Path
import re
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
POLICY = ROOT / "packaging/selinux"


class PolicyTests(unittest.TestCase):
    def test_role_file_contexts_and_named_creation(self):
        common = (POLICY / "rollcall_common.fc").read_text()
        self.assertIn("/var/run/rollcall -d", common)
        self.assertNotIn("(/.*)?", common)
        for role, sockets in (
            ("server", {"https-proxy": "proxy", "admin": "admin"}),
            ("client", {"query": "query", "pam-hint": "pam_hint",
                        "pam-login": "pam_login", "pam-notice": "notice"}),
        ):
            rules = (POLICY / f"rollcall_{role}.te").read_text()
            contexts = (POLICY / f"rollcall_{role}.fc").read_text()
            for name, kind in sockets.items():
                label = f"rollcall_{kind}_socket_t"
                self.assertIn(f'/var/run/rollcall/{name}\\.sock -s', contexts)
                self.assertRegex(contexts, rf"{re.escape(name)}\\\.sock -s .*:{label},s0")
                self.assertIn(f'{label}, sock_file, "{name}.sock")', rules)
            self.assertIn(f"init_daemon_domain(rollcall_{role}_t, rollcall_{role}_exec_t)", rules)
            self.assertIn(f"allow init_t rollcall_{role}_t:process2 nnp_transition;", rules)
        self.assertIn("/var/lib/rollcall(/.*)?", (POLICY / "rollcall_server.fc").read_text())

    def test_client_libffi_memfd_is_confined(self):
        rules = (POLICY / "rollcall_client.te").read_text()
        self.assertIn("files_tmp_file(rollcall_client_tmpfs_t)", rules)
        self.assertIn("fs_tmpfs_filetrans(rollcall_client_t, rollcall_client_tmpfs_t, file)", rules)
        self.assertIn("allow rollcall_client_t rollcall_client_tmpfs_t:file { create getattr open read write setattr map execute };", rules)
        active = "\n".join(line for line in rules.splitlines() if not line.startswith("#"))
        self.assertNotRegex(active, r"allow\s+rollcall_client_t\s+tmpfs_t:file\b")
        self.assertNotRegex(active, r"allow\s+rollcall_client_t\s+self:process[^;]*\b(?:execmem|execstack|execheap)\b")
        self.assertNotIn("rollcall_client_tmpfs_t", (POLICY / "rollcall_server.te").read_text())

    def test_graphical_session_cgroup_metadata_and_traversal_only(self):
        client = (POLICY / "rollcall_client.te").read_text()
        active = "\n".join(line for line in client.splitlines() if not line.startswith("#"))
        self.assertEqual(re.findall(r"(?m)^\s*fs_\w*cgroup\w*\([^\n]+", active),
                         ["fs_getattr_cgroup(rollcall_client_t)"])
        self.assertEqual(re.findall(r"allow\s+rollcall_client_t\s+(?:cgroup_t|tmpfs_t):[^;]+;", active), [
            "allow rollcall_client_t tmpfs_t:filesystem getattr;",
            "allow rollcall_client_t cgroup_t:dir search;",
        ])
        for role in ("server", "common"):
            other = (POLICY / f"rollcall_{role}.te").read_text()
            for grant in ("fs_getattr_cgroup", "tmpfs_t:filesystem", "cgroup_t:dir"):
                self.assertNotIn(grant, other)

    def test_client_ip_execution_without_network_administration(self):
        client = (POLICY / "rollcall_client.te").read_text()
        active = "\n".join(line for line in client.splitlines() if not line.startswith("#"))
        self.assertEqual(re.findall(r"(?m)^\s*sysnet_\w*ifconfig\w*\([^\n]+", active),
                         ["sysnet_exec_ifconfig(rollcall_client_t)"])
        self.assertNotIn("net_admin", active)
        self.assertNotIn("nlmsg_write", active)
        self.assertNotIn("ifconfig_t", active)
        for role in ("server", "common"):
            self.assertNotIn("sysnet_exec_ifconfig", (POLICY / f"rollcall_{role}.te").read_text())

    def test_enrollment_pam_audit_messages_only(self):
        # REGRESSION GUARD: PAM audit_open must work without audit administration.
        for role in ("common", "client", "server"):
            policy = (POLICY / f"rollcall_{role}.te").read_text()
            active = "\n".join(line for line in policy.splitlines()
                               if not line.lstrip().startswith("#"))
            expected = (["logging_send_audit_msgs(rollcall_enrollment_auth_t)"]
                        if role == "server" else [])
            self.assertEqual(re.findall(r"(?m)^\s*logging_\w*audit\w*\([^\n]+", active),
                             expected)
            self.assertNotRegex(active, r"\b(?:audit_control|audit_read|netlink_audit_socket)\b")

    def test_no_broad_peer_or_relabel_grants(self):
        for role in ("common", "client", "server"):
            lines = (POLICY / f"rollcall_{role}.te").read_text().splitlines()
            rules = "\n".join(line for line in lines if not line.startswith("#"))
            for forbidden in ("unconfined_service_t", "unconfined_domain", "permissive ",
                              "corenet_tcp_connect_all_ports", "relabelto", "relabelfrom",
                              "sys_ptrace", "sys_admin", "setenforce"):
                self.assertNotIn(forbidden, rules)
            self.assertNotRegex(rules, r"allow\s+\S+\s+(?:init_t|domain):unix_(?:stream|dgram)_socket\s+(?:connectto|sendto)")
        server = (POLICY / "rollcall_server.te").read_text()
        httpd = [line.strip() for line in server.splitlines() if "allow httpd_t " in line]
        self.assertEqual(set(httpd), {
            "allow httpd_t rollcall_runtime_t:dir search_dir_perms;",
            "allow httpd_t rollcall_proxy_socket_t:sock_file write;",
            "allow httpd_t rollcall_server_t:unix_stream_socket connectto;",
        })
        client = (POLICY / "rollcall_client.te").read_text()
        self.assertIn("allow userdomain { rollcall_query_socket_t rollcall_notice_socket_t }:sock_file write;", client)
        self.assertNotRegex(client, r"allow userdomain[^;]*rollcall_pam_(?:hint|login)_socket_t")
        self.assertIn("allow rollcall_client_t sshd_key_t:file read_file_perms;", client)
        for peer in ("local_login_t", "sshd_t", "xdm_t", "xrdp_sesman_t"):
            self.assertIn(f"allow {peer} rollcall_client_t:unix_dgram_socket sendto;", client)
            self.assertIn(f"allow {peer} rollcall_client_t:unix_stream_socket connectto;", client)

    def test_role_payload_and_trust_is_rpm_managed(self):
        spec = (ROOT / "packaging/rollcall.spec").read_text()
        for text in ("selinux-policy-devel", "rollcall_common.pp", "rollcall_server.pp",
                     "rollcall_client.pp"):
            self.assertIn(text, spec)
        for forbidden in ("setenforce", "semanage ",
                          "fapolicyd-cli", "/etc/fapolicyd", "systemctl enable", "systemctl start"):
            self.assertNotIn(forbidden, spec)

    def test_rpm_policy_lifecycle(self):
        spec = (ROOT / "packaging/rollcall.spec").read_text()
        sections = {
            (phase, role): body
            for phase, role, body in re.findall(
                r"(?ms)^%(postun|post) (\w+)\n(.*?)(?=^%[a-z])", spec
            )
        }
        # Mock the actual scriptlet commands; no real policy or filesystem changes.
        mock = """
semodule() { echo "semodule $*"; return "$MODULE_STATUS"; }
restorecon() { echo "restorecon $*"; return "$LABEL_STATUS"; }
selinuxenabled() { return "$SELINUX_STATUS"; }
systemd-tmpfiles() { echo "tmpfiles $*"; }
systemctl() { :; }
"""
        role_paths = {
            "common": {"/run/rollcall"},
            "server": {"/usr/libexec/rollcall/server", "/etc/rollcall/server.conf",
                       "/var/lib/rollcall", "/run/rollcall/https-proxy.sock",
                       "/run/rollcall/admin.sock", "/run/rollcall-httpd",
                       "/usr/libexec/rollcall/enrollment-auth", "/run/rollcall/enrollment-auth.sock",
                       "/usr/libexec/rollcall/wsgi", "/usr/libexec/rollcall/empty-www"},
            "client": {"/usr/libexec/rollcall/reporter", "/etc/rollcall/client.conf",
                       "/etc/rollcall/client-setup", "/run/rollcall/reporter",
                       "/run/rollcall/pam-hint.sock", "/run/rollcall/pam-login.sock",
                       "/run/rollcall/query.sock", "/run/rollcall/pam-notice.sock"},
        }

        def run(phase, role, count, *, enabled=True, module_status=0, label_status=0):
            body = sections[phase, role].replace("%{_datadir}", "/usr/share").replace(
                "%{_tmpfilesdir}", "/usr/lib/tmpfiles.d")
            return subprocess.run(
                ["bash", "-c", mock + body, "scriptlet", str(count)],
                env={"SELINUX_STATUS": str(int(not enabled)), "MODULE_STATUS": str(module_status),
                     "LABEL_STATUS": str(label_status)},
                capture_output=True, text=True,
            )

        for role, paths in role_paths.items():
            for phase, count in (("post", 1), ("post", 2), ("postun", 0)):
                with self.subTest(role=role, phase=phase, count=count):
                    result = run(phase, role, count)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    commands = result.stdout.splitlines()
                    operation = (f"-i /usr/share/selinux/packages/targeted/rollcall_{role}.pp"
                                 if phase == "post" else f"-r rollcall_{role}")
                    self.assertEqual(commands[0], f"semodule -s targeted -X 200 {operation}")
                    labels = [cmd for cmd in commands if cmd.startswith("restorecon ")]
                    self.assertEqual(len(labels), 1)
                    self.assertEqual(set(labels[0].split()[2:]), paths)
                    self.assertEqual(labels[0].split()[1], "-i" if role == "common" else "-Ri")
                    if role == "common" and phase == "post":
                        self.assertTrue(commands[1].startswith("tmpfiles "))
                    disabled = run(phase, role, count, enabled=False)
                    self.assertEqual(disabled.returncode, 0)
                    self.assertNotIn("restorecon", disabled.stdout)
                    failed = run(phase, role, count, module_status=1)
                    self.assertNotEqual(failed.returncode, 0)
                    self.assertNotIn("restorecon", failed.stdout)
                    self.assertNotEqual(run(phase, role, count, label_status=1).returncode, 0)
            # Old RPM's erase scriptlet must not remove the newly installed policy.
            self.assertEqual(run("postun", role, 1).stdout, "")
        self.assertEqual(spec.count("Requires(post): rollcall-common = %{version}-%{release}"), 2)
        self.assertEqual(spec.count("Requires(postun): rollcall-common"), 2)
        self.assertEqual(spec.count("Requires(postun): policycoreutils"), 3)
        self.assertEqual(spec.count("Requires(post): libselinux-utils"), 3)


if __name__ == "__main__":
    unittest.main()
