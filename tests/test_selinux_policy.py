# SPDX-License-Identifier: AGPL-3.0-only
"""Static policy boundary guards; compilation and enforcing hosts are separate."""
from pathlib import Path
import re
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

    def test_role_payload_is_inactive_and_trust_is_rpm_managed(self):
        spec = (ROOT / "packaging/rollcall.spec").read_text()
        for text in ("selinux-policy-devel", "rollcall_common.pp", "rollcall_server.pp",
                     "rollcall_client.pp"):
            self.assertIn(text, spec)
        for forbidden in ("semodule ", "%selinux_modules_install", "setenforce", "semanage ",
                          "fapolicyd-cli", "/etc/fapolicyd", "systemctl enable", "systemctl start"):
            self.assertNotIn(forbidden, spec)


if __name__ == "__main__":
    unittest.main()
