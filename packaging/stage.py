# SPDX-License-Identifier: AGPL-3.0-only
"""Stage the explicitly partitioned RPM payload, never install into the host."""
import argparse
from pathlib import Path
import shutil

ROOT = Path(__file__).resolve().parents[1]


def stage(root, python, purelib, libdir, unitdir, tmpfilesdir, pam_module, policy_dir, role=None):
    root = Path(root).resolve()
    if root == Path("/") or not root.is_dir():
        raise ValueError("An existing non-root build directory is required")

    def dest(path):
        path = Path(path)
        if not path.is_absolute() or ".." in path.parts:
            raise ValueError("Absolute confined installation path required")
        target = root / path.relative_to("/")
        if not target.resolve().is_relative_to(root):
            raise ValueError("Staging path escapes the build directory")
        return target

    def put(source, target, mode=0o644):
        target = dest(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(mode)

    def write(target, content, mode=0o755):
        target = dest(target)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        target.chmod(mode)

    if python not in ("/usr/bin/python3.9", "/usr/bin/python3.12"):
        raise ValueError("Unsupported target interpreter")
    roles = {"server", "client"} if role is None else set(role)
    if not roles or not roles <= {"server", "client"}:
        raise ValueError("Select at least one valid deployment role")
    package = ROOT / "src/rollcall"
    install_package = Path(purelib) / "rollcall"
    put(package / "__init__.py", install_package / "__init__.py")
    for role in sorted(roles | {"common"}):
        for source in sorted((package / role).rglob("*.py")):
            put(source, install_package / source.relative_to(package))

    def launcher(path, module):
        write(path, f"#!{python} -I\nfrom {module} import main\nraise SystemExit(main())\n")

    units = ROOT / "packaging/systemd"
    if "client" in roles:
        for path, module in {
            "/usr/bin/rollcall": "rollcall.client.cli",
            "/usr/sbin/rollcall-setup": "rollcall.client.setup",
            "/usr/libexec/rollcall/reporter": "rollcall.client.reporter",
            "/usr/libexec/rollcall/login-notice": "rollcall.client.login_notice",
        }.items():
            launcher(path, module)
        write("/usr/libexec/rollcall/graphical-notice",
              f'#!/bin/bash\nexec /usr/bin/timeout -k 1s 140s {python} -I '
              '-m rollcall.client.graphical_notice "$@"\n')
        put(ROOT / "config/client.conf.example", "/etc/rollcall/client.conf", 0o600)
        put(ROOT / "config/client.conf.example", "/usr/libexec/rollcall/client-defaults/client.conf", 0o600)
        put(units / "rollcall-client.service", Path(unitdir) / "rollcall-client.service")
        put(pam_module, Path(libdir) / "security/pam_rollcall.so", 0o755)
        for source in (ROOT / "config/pam").iterdir():
            put(source, Path("/usr/share/doc/rollcall/pam") / source.name)

    if "server" in roles:
        launcher("/usr/sbin/rollcall-admin", "rollcall.server.admin_cli")
        launcher("/usr/sbin/rollcall-server-setup", "rollcall.server.setup")
        launcher("/usr/libexec/rollcall/enrollment-auth", "rollcall.server.pam_auth")
        put(ROOT / "config/server-pam/rollcall-enrollment", "/etc/pam.d/rollcall-enrollment")
        # Exec in-place: systemd LISTEN_PID remains valid.
        write("/usr/libexec/rollcall/server",
              '#!/bin/bash\nset -eu\n'
              ': "${ROLLCALL_AUDIENCE:?Configure the repository HTTPS origin}"\n'
              'proxy_uid=$(id -u rollcall_proxy)\n'
              f'exec {python} -I -m rollcall.server.service '
              '--audience "$ROLLCALL_AUDIENCE" --proxy-uid "$proxy_uid"\n')
        put(ROOT / "config/server.conf.example", "/etc/rollcall/server.conf", 0o640)
        put(ROOT / "packaging/rollcall-server.env", "/etc/sysconfig/rollcall-server", 0o600)
        for name in ("rollcall.conf", "rollcall.wsgi"):
            target = "/etc/httpd/conf/" if name.endswith(".conf") else "/usr/libexec/rollcall/wsgi/"
            put(ROOT / "packaging/apache" / name, target + name)
        # Immutable RPM-owned originals let explicit server uninstall reset
        # its configuration without erasing/reinstalling the packages.
        defaults = Path("/usr/libexec/rollcall/server-defaults")
        for source, name in (("config/server.conf.example", "server.conf"),
                             ("packaging/rollcall-server.env", "rollcall-server"),
                             ("packaging/apache/rollcall.conf", "rollcall.conf")):
            put(ROOT / source, defaults / name)
        for name in ("rollcall-server.service", "rollcall-httpd.service",
                     "rollcall-admin.socket", "rollcall-proxy.socket",
                     "rollcall-enrollment-auth.socket", "rollcall-enrollment-auth@.service"):
            put(units / name, Path(unitdir) / name)
        dest("/usr/libexec/rollcall/empty-www").mkdir(exist_ok=True)
        dest("/var/lib/rollcall").mkdir(parents=True, exist_ok=True, mode=0o700)

    put(ROOT / "packaging/rollcall-tmpfiles.conf", Path(tmpfilesdir) / "rollcall.conf")
    put(ROOT / "README.md", "/usr/share/doc/rollcall/README.md")
    put(ROOT / "docs/rpm-deployment.md", "/usr/share/doc/rollcall/rpm-deployment.md")
    put(ROOT / "docs/selinux-deployment.md", "/usr/share/doc/rollcall/selinux-deployment.md")
    for role in sorted(roles | {"common"}):
        name = f"rollcall_{role}.pp"
        put(Path(policy_dir) / name, "/usr/share/selinux/packages/targeted/" + name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("root", "python", "purelib", "libdir", "unitdir", "tmpfilesdir"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--pam-module", type=Path, default=ROOT / "pam/build/pam_rollcall.so")
    parser.add_argument("--policy-dir", type=Path, required=True)
    parser.add_argument("--role", action="append", choices=("server", "client"),
                        help="Stage only the selected role(s) plus common; default: both")
    stage(**vars(parser.parse_args()))


if __name__ == "__main__":
    main()
