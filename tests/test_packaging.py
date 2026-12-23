# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated checks for the candidate SPEC and staged payload (not RPM builds)."""
import ast
import os
import importlib.util
import re
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = (ROOT / "packaging/rollcall.spec").read_text()
spec = importlib.util.spec_from_file_location("rollcall_rpm_stage", ROOT / "packaging/stage.py")
stage_module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(stage_module)


class PackagingTests(unittest.TestCase):
    def stage(self, root, version, roles=None):
        fake_pam = root / "fake-pam"
        if roles is None or "client" in roles:
            fake_pam.write_bytes(b"fixture only; actual build uses vendor headers")
        policies = root / "policies"
        policies.mkdir()
        for role in ("common", *(roles if roles is not None else ("server", "client"))):
            (policies / f"rollcall_{role}.pp").write_bytes(b"fixture only; vendor policy compiler required")
        payload = root / "payload"
        payload.mkdir()
        lib = f"/usr/lib/python{version}/site-packages"
        stage_module.stage(payload, f"/usr/bin/python{version}", lib,
                           "/usr/lib64", "/usr/lib/systemd/system", "/usr/lib/tmpfiles.d", fake_pam, policies, role=roles)
        return payload, lib.lstrip("/")

    def test_both_interpreters_role_payload_and_permissions(self):
        for version in ("3.9", "3.12"):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as tmp:
                payload, lib = self.stage(Path(tmp), version)
                for role in ("common", "server", "client"):
                    expected = sorted(p.relative_to(ROOT / "src/rollcall")
                                      for p in (ROOT / "src/rollcall" / role).rglob("*.py"))
                    installed = sorted(p.relative_to(payload / lib / "rollcall")
                                       for p in (payload / lib / "rollcall" / role).rglob("*.py"))
                    self.assertEqual(expected, installed)
                    for p in installed:
                        ast.parse((payload / lib / "rollcall" / p).read_text(), feature_version=(3, 9))
                for name in ("usr/bin/rollcall", "usr/sbin/rollcall-admin", "usr/sbin/rollcall-server-setup", "usr/sbin/rollcall-setup",
                             "usr/libexec/rollcall/reporter", "usr/libexec/rollcall/login-notice"):
                    wrapper = payload / name
                    self.assertTrue(wrapper.read_text().startswith(f"#!/usr/bin/python{version} -I\n"))
                    self.assertEqual(stat.S_IMODE(wrapper.stat().st_mode), 0o755)
                for name in ("server", "graphical-notice"):
                    wrapper = payload / "usr/libexec/rollcall" / name
                    self.assertIn(f"exec ", wrapper.read_text())
                    self.assertIn(f"/usr/bin/python{version} -I", wrapper.read_text())
                    subprocess.run(["bash", "-n", str(wrapper)], check=True)
                self.assertEqual(stat.S_IMODE((payload / "etc/rollcall/client.conf").stat().st_mode), 0o600)
                client_default = payload / "usr/libexec/rollcall/client-defaults/client.conf"
                self.assertEqual(client_default.read_bytes(), (payload / "etc/rollcall/client.conf").read_bytes())
                self.assertEqual(stat.S_IMODE(client_default.stat().st_mode), 0o600)
                self.assertEqual(stat.S_IMODE((payload / "etc/rollcall/server.conf").stat().st_mode), 0o640)
                originals = payload / "usr/libexec/rollcall/server-defaults"
                for filename, installed in (("server.conf", "etc/rollcall/server.conf"),
                                            ("rollcall-server", "etc/sysconfig/rollcall-server"),
                                            ("rollcall.conf", "etc/httpd/conf/rollcall.conf")):
                    self.assertEqual((originals / filename).read_bytes(), (payload / installed).read_bytes())
                self.assertEqual(stat.S_IMODE((payload / "var/lib/rollcall").stat().st_mode), 0o700)
                self.assertTrue((payload / "usr/lib64/security/pam_rollcall.so").exists())
                for role in ("common", "server", "client"):
                    policy = payload / "usr/share/selinux/packages/targeted" / f"rollcall_{role}.pp"
                    self.assertEqual(policy.read_bytes(), b"fixture only; vendor policy compiler required")
                    self.assertEqual(stat.S_IMODE(policy.stat().st_mode), 0o644)
                self.assertEqual([p.name for p in (payload / "etc/pam.d").iterdir()], ["rollcall-enrollment"])
                self.assertFalse((payload / "etc/profile.d").exists())
                self.assertFalse((payload / "etc/xdg/autostart").exists())
                self.assertFalse((payload / "etc/httpd/conf.d").exists())
                self.assertFalse((payload / "etc/systemd/system").exists())

    def test_single_role_payload_is_exact_subset_of_combined_payload(self):
        for version in ("3.9", "3.12"):
            for role, other in (("client", "server"), ("server", "client")):
                with self.subTest(version=version, role=role), tempfile.TemporaryDirectory() as tmp:
                    base = Path(tmp)
                    combined_root = base / "combined"
                    single_root = base / "single"
                    other_root = base / "other"
                    for root in (combined_root, single_root, other_root):
                        root.mkdir()
                    combined, lib = self.stage(combined_root, version)
                    single, _ = self.stage(single_root, version, (role,))
                    opposite, _ = self.stage(other_root, version, (other,))
                    def paths(root):
                        return {p.relative_to(root) for p in root.rglob("*")}
                    def files(root):
                        return {p.relative_to(root): (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
                                for p in root.rglob("*") if p.is_file()}
                    self.assertEqual(paths(combined), paths(single) | paths(opposite))
                    self.assertEqual(files(combined), {**files(single), **files(opposite)})
                    self.assertFalse((single / lib / "rollcall" / other).exists())
                    self.assertTrue((single / lib / "rollcall/common").is_dir())
                    self.assertFalse((single / "usr/share/selinux/packages/targeted" /
                                      f"rollcall_{other}.pp").exists())
                    if role == "server":
                        self.assertFalse((single / "usr/lib64/security/pam_rollcall.so").exists())
                        self.assertFalse((single / "etc/rollcall/client.conf").exists())
                        self.assertFalse((single / "usr/share/doc/rollcall/pam").exists())
                    else:
                        self.assertFalse((single / "etc/httpd").exists())
                        self.assertFalse((single / "var/lib/rollcall").exists())
                        self.assertFalse((single / "usr/sbin/rollcall-admin").exists())
                        self.assertFalse((single / "usr/sbin/rollcall-server-setup").exists())

    def test_stage_rejects_empty_or_unknown_roles(self):
        for roles in ((), ("common",), ("bad", "client")):
            with self.subTest(roles=roles), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                with self.assertRaises(ValueError):
                    stage_module.stage(root, "/usr/bin/python3.9", "/usr/lib", "/usr/lib64",
                                       "/usr/lib/systemd/system", "/usr/lib/tmpfiles.d",
                                       Path("unused"), Path("unused"), role=roles)
                self.assertEqual(list(root.iterdir()), [])

    def test_spec_private_temporary_directory_lifecycle(self):
        # REGRESSION GUARD: staging, debug-info extraction and checks must
        # inherit a build-owned TMPDIR even though RPM phases use separate shells.
        macro = re.search(r"(?m)^%define rc_build_tmp_setup (.+)$", SPEC).group(1)
        for phase in ("prep", "build", "install", "check"):
            self.assertIn(f"%{phase}\n%{{rc_build_tmp_setup}}\n", SPEC)
        with tempfile.TemporaryDirectory() as tmp:
            builddir = Path(tmp) / "build tree"
            builddir.mkdir()
            caller_tmp = Path(tmp) / "caller"
            caller_tmp.mkdir()
            setup = macro.replace("%{_builddir}", str(builddir))
            probe = (
                "import os, stat, tempfile; "
                "p = os.environ['TMPDIR']; "
                "assert tempfile.gettempdir() == p; "
                "assert stat.S_IMODE(os.stat(p).st_mode) == 0o700; "
                "print(p); "
                "open(os.path.join(p, 'artifact'), 'w').close()"
            )
            seen = set()
            for status in (0, 1):
                result = subprocess.run(
                    ["bash", "-ec", setup + '\n"$1" -c "$2"\nexit "$3"',
                     "rpm-phase", sys.executable, probe, str(status)],
                    env={**os.environ, "TMPDIR": str(caller_tmp)},
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, status, result.stderr)
                path = Path(result.stdout.strip()).resolve()
                self.assertEqual(path.parent, builddir.resolve())
                self.assertTrue(path.name.startswith(".rollcall-tmp."))
                self.assertNotIn(path, seen)
                seen.add(path)
                self.assertFalse(path.exists())
                self.assertEqual(list(caller_tmp.iterdir()), [])
            self.assertEqual(list(builddir.iterdir()), [])
            # An unavailable build directory must fail, not fall back to /tmp.
            bad_setup = macro.replace("%{_builddir}", str(builddir / "missing"))
            failed = subprocess.run(["bash", "-ec", bad_setup], capture_output=True)
            self.assertNotEqual(failed.returncode, 0)

    def test_spec_role_partition_and_no_implicit_activation(self):
        sections = dict(re.findall(r"(?ms)^%files ([\w-]+)\n(.*?)(?=^%files |^%changelog)", SPEC))
        self.assertEqual(set(sections), {"common", "server", "client", "client-gui"})
        self.assertIn("%{rc_purelib}/rollcall/common", sections["common"])
        for role in sections:
            for other in ("common", "client", "server"):
                module = f"rollcall_{other}.pp"
                if role == other:
                    self.assertIn(module, sections[role])
                else:
                    self.assertNotIn(module, sections[role])
        self.assertIn("selinux-policy-devel", SPEC)
        self.assertIn("%{rc_purelib}/rollcall/server", sections["server"])
        self.assertIn("%{rc_purelib}/rollcall/client", sections["client"])
        self.assertIn("%{_sbindir}/rollcall-admin", sections["server"])
        self.assertNotIn("rollcall-admin", sections["client"])
        self.assertIn("%{_sbindir}/rollcall-server-setup", sections["server"])
        self.assertNotIn("rollcall-server-setup", sections["client"])
        self.assertIn("%{_sbindir}/rollcall-setup", sections["client"])
        self.assertNotIn("rollcall-setup", sections["server"])
        self.assertNotIn("httpd", sections["client"])
        self.assertNotIn("pam_rollcall.so", sections["server"])
        self.assertEqual(SPEC.count("Requires:       rollcall-common = %{version}-%{release}"), 2)
        self.assertNotRegex(SPEC, r"Requires:\s+rollcall-server")
        self.assertEqual(re.findall(r"(?m)^Requires:\s+rollcall-client[^\n]*", SPEC),
                         ["Requires:       rollcall-client = %{version}-%{release}"])
        gui = SPEC.split("%package client-gui\n", 1)[1].split("%description client-gui", 1)[0]
        self.assertIn("Requires:       gtk3", gui)
        self.assertEqual(SPEC.count("Requires:       gtk3"), 1)
        self.assertIn("Supplements:    (rollcall-client = %{version}-%{release} and (gdm or xrdp))", gui)
        for module in ("graphical_notice", "gtk_notice"):
            for path in (f"%{{rc_purelib}}/rollcall/client/{module}.py",
                         f"%{{rc_purelib}}/rollcall/client/__pycache__/{module}.*.pyc"):
                self.assertIn("%exclude " + path, sections["client"])
                self.assertIn(path, sections["client-gui"])
        self.assertNotIn("/rollcall/graphical-notice", sections["client"])
        self.assertIn("%{_libexecdir}/rollcall/graphical-notice", sections["client-gui"])
        self.assertNotIn("graphical_session", sections["client-gui"])
        self.assertNotIn("pam_rollcall.so", sections["client-gui"])
        self.assertIn("python3.12-cryptography", SPEC)
        self.assertIn("python3.12-mod_wsgi", SPEC)
        self.assertIn("python3-mod_wsgi", SPEC)
        self.assertIn("%config(noreplace)", sections["server"])
        self.assertIn("%config(noreplace)", sections["client"])
        self.assertIn("%attr(0700,rollcall,rollcall)", sections["server"])
        for fragment in ("systemctl enable", "systemctl start", "systemctl restart",
                         "firewall-cmd", "setenforce", "semanage", "authselect",
                         "fapolicyd-cli", "dnf remove", "userdel", "groupdel"):
            self.assertNotIn(fragment, SPEC)
        self.assertEqual(SPEC.count('if [ "$1" -eq 0 ]; then'), 5)

    def test_service_boundaries_and_apache_standalone(self):
        units = ROOT / "packaging/systemd"
        proxy = (units / "rollcall-proxy.socket").read_text()
        local = (units / "rollcall-admin.socket").read_text()
        for body, path, name, group in ((proxy, "https-proxy.sock", "proxy", "rollcall_proxy"),
                                        (local, "admin.sock", "local", "rollcall_local")):
            self.assertIn("ListenStream=/run/rollcall/" + path, body)
            self.assertIn("FileDescriptorName=" + name, body)
            self.assertIn("SocketGroup=" + group, body)
            self.assertIn("SocketMode=0660", body)
            self.assertIn("SocketUser=root", body)
        server = (units / "rollcall-server.service").read_text()
        self.assertIn("User=rollcall\n", server)
        self.assertIn("Sockets=rollcall-proxy.socket rollcall-admin.socket", server)
        self.assertIn("NoNewPrivileges=yes", server)
        self.assertIn("SELinuxContext=system_u:system_r:rollcall_server_t:s0", server)
        self.assertNotIn("ConditionSecurity=selinux", server)
        client = (units / "rollcall-client.service").read_text()
        self.assertIn("User=root", client)
        self.assertIn("SELinuxContext=system_u:system_r:rollcall_client_t:s0", client)
        self.assertNotIn("ConditionSecurity=selinux", client)
        self.assertIn("NoNewPrivileges=yes", client)
        self.assertNotIn("rollcall-server", client)
        auth = (units / "rollcall-enrollment-auth@.service").read_text()
        self.assertNotIn("ConditionSecurity=selinux", auth)
        self.assertIn("SELinuxContext=system_u:system_r:rollcall_enrollment_auth_t:s0", auth)
        apache = (units / "rollcall-httpd.service").read_text()
        self.assertIn("-f /etc/httpd/conf/rollcall.conf", apache)
        self.assertNotIn("httpd.service\n", client)
        config = (ROOT / "packaging/apache/rollcall.conf").read_text()
        self.assertIn("Listen 127.0.0.1:8443 https", config)
        self.assertIn("user=rollcall_proxy group=rollcall_proxy", config)
        self.assertNotIn("conf.d/", config)
        self.assertNotIn("/opt/rollcall-test", config)
        wsgi = (ROOT / "packaging/apache/rollcall.wsgi").read_text()
        self.assertIn('"/run/rollcall/https-proxy.sock"', wsgi)
        self.assertNotIn("admin.sock", wsgi)

    def test_stage_rejects_real_root_and_path_escape(self):
        with self.assertRaises(ValueError):
            stage_module.stage("/", "/usr/bin/python3.9", "/usr/lib", "/usr/lib64",
                               "/usr/lib/systemd/system", "/usr/lib/tmpfiles.d", Path("unused"), Path("unused"))
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                stage_module.stage(tmp, "/usr/bin/python3.9", "/../unsafe", "/usr/lib64",
                                   "/usr/lib/systemd/system", "/usr/lib/tmpfiles.d", Path("unused"), Path("unused"))


if __name__ == "__main__":
    unittest.main()
