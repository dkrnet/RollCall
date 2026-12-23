# SPDX-License-Identifier: AGPL-3.0-only
"""Explicit, reversible configuration of the RPM-installed PAM integration."""
import fcntl
import hashlib
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile

from rollcall.client.config import load_client_config
from rollcall.client.setup import atomic_write, read_private, safe_directory

SERVICES = ("login", "sshd", "gdm-password", "xrdp-sesman")
PAM_LINE = (b"session optional pam_rollcall.so socket=/run/rollcall/pam-hint.sock "
            b"notice_socket=/run/rollcall/pam-login.sock timeout_ms=1500\n")
HOOKS = {
    "terminal": ("/etc/profile.d/rollcall-terminal.sh", "rollcall-terminal.sh.example"),
    "graphical": ("/etc/xdg/autostart/rollcall-graphical.desktop", "rollcall-graphical.desktop.example"),
}
SOCKETS = {
    "pam-hint.sock": ("rollcall_pam_hint_socket_t", 0o600),
    "pam-login.sock": ("rollcall_pam_login_socket_t", 0o600),
    "pam-notice.sock": ("rollcall_notice_socket_t", 0o666),
}
MAX_FILE = 1048576
MODULE = re.compile(rb"(?:^|[\s/])pam_rollcall\.so(?:\s|$)")


class PamSetupError(ValueError):
    pass


def exists(path):
    return os.path.lexists(path)


def protected_file(path, *, mutate=False):
    """Read a bounded, root-owned regular file; never follow an edit target link."""
    if mutate:
        safe_directory(path.parent)
    else:
        path = path.resolve(strict=True)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022 or (mutate and info.st_nlink != 1)):
            raise PamSetupError(f"Unsafe file: {path.name}")
        data = stream.read(MAX_FILE + 1)
    if len(data) > MAX_FILE:
        raise PamSetupError(f"File exceeds size limit: {path.name}")
    return data, info


def digest(data):
    return hashlib.sha256(data).hexdigest()


def sync_directory(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def identity(info):
    return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode, info.st_nlink)


def replace_stack(path, old, new, info):
    """Atomic sibling replacement retaining the site's owner, mode, ACLs and SELinux label."""
    current, current_info = protected_file(path, mutate=True)
    if current != old or identity(current_info) != identity(info):
        raise PamSetupError(f"PAM stack changed during activation: {path.name}")
    # Linux exposes POSIX ACLs and SELinux labels as xattrs. Treat failures as
    # fatal rather than silently losing site metadata. Non-Linux is test-only.
    attrs = {}
    if sys.platform == "linux":
        attrs = {name: os.getxattr(path, name, follow_symlinks=False)
                 for name in os.listxattr(path, follow_symlinks=False)}
        if {"security.ima", "security.evm"} & attrs.keys():
            raise PamSetupError(f"Integrity-protected PAM stack requires manual editing: {path.name}")
    fd, temporary = tempfile.mkstemp(prefix=".rollcall-pam-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchown(stream.fileno(), info.st_uid, info.st_gid)
            os.fchmod(stream.fileno(), stat.S_IMODE(info.st_mode))
            if sys.platform == "linux":
                for name in set(os.listxattr(stream.fileno())) - attrs.keys():
                    os.removexattr(stream.fileno(), name)
                current_attrs = {name: os.getxattr(stream.fileno(), name)
                                 for name in os.listxattr(stream.fileno())}
                for name, value in attrs.items():
                    if current_attrs.get(name) != value:
                        os.setxattr(stream.fileno(), name, value)
                if stat.S_IMODE(os.fstat(stream.fileno()).st_mode) != stat.S_IMODE(info.st_mode):
                    raise PamSetupError(f"Unable to preserve PAM file mode: {path.name}")
            stream.write(new)
            stream.flush()
            os.fsync(stream.fileno())
        again, again_info = protected_file(path, mutate=True)
        if again != old or identity(again_info) != identity(info):
            raise PamSetupError(f"PAM stack changed during activation: {path.name}")
        if sys.platform == "linux" and attrs != {
                name: os.getxattr(path, name, follow_symlinks=False)
                for name in os.listxattr(path, follow_symlinks=False)}:
            raise PamSetupError(f"PAM stack security metadata changed: {path.name}")
        os.replace(temporary, path)
        sync_directory(path.parent)
    finally:
        if exists(temporary):
            os.unlink(temporary)


def save_backup(state, service, original):
    # Content-addressed private backups preserve multiple rounds of site edits.
    path = state / ("original-" + service + "-" + digest(original))
    if exists(path):
        if read_private(path, MAX_FILE) != original:
            raise PamSetupError("PAM backup has changed")
    else:
        atomic_write(path, original)


def stack_plans(directory, enable):
    """Preflight all service files before writing anything; never edit shared stacks."""
    safe_directory(directory)
    plans = []
    present = set()
    for target in sorted(directory.iterdir()):
        if target.name.startswith(".") or not target.is_file():
            continue
        data, _ = protected_file(target)
        lines = data.splitlines(keepends=True)
        references = [line for line in lines
                      if not line.lstrip().startswith(b"#") and MODULE.search(line)]
        if target.name not in SERVICES:
            if references:
                raise PamSetupError(f"RollCall PAM reference outside supported stacks: {target.name}")
            continue
        if not enable and not references:
            continue
        data, info = protected_file(target, mutate=True)
        lines = data.splitlines(keepends=True)
        references = [line for line in lines
                      if not line.lstrip().startswith(b"#") and MODULE.search(line)]
        if references and references != [PAM_LINE]:
            raise PamSetupError(f"Modified or duplicate RollCall PAM entry: {target.name}")
        present.add(target.name)
        if enable and not references:
            if (not data.endswith(b"\n") or lines[-1].rstrip(b"\r\n").endswith(b"\\")
                    or not any(re.match(rb"^\s*-?session\s+", line) for line in lines)):
                raise PamSetupError(f"Review incomplete or missing session stack: {target.name}")
            plans.append((target, data, data + PAM_LINE, info))
        elif not enable and references:
            plans.append((target, data, b"".join(line for line in lines if line != PAM_LINE), info))
    if enable and not present:
        raise PamSetupError("No supported PAM service stacks found")
    return present, plans


def ready(root):
    config = load_client_config(root / "etc/rollcall/client.conf")
    if (not all((config.repository_origin, config.host_id, config.key_path, config.ca_file))
            or config.runtime_directory != Path("/run/rollcall")):
        raise PamSetupError("Configure the client with the standard runtime path before enabling PAM")
    _, info = protected_file(root / "usr/libexec/rollcall/login-notice")
    if not info.st_mode & 0o111:
        raise PamSetupError("Missing executable helper: login-notice")
    modules = [root / lib / "security/pam_rollcall.so" for lib in ("usr/lib64", "usr/lib")]
    module = next((path for path in modules if exists(path)), None)
    if module is None:
        raise PamSetupError("Install the RollCall client RPM first")
    protected_file(module)
    # Disabled SELinux is supported; permissive mode still has active labels.
    status = subprocess.run(["/usr/sbin/selinuxenabled"], check=False, timeout=5).returncode
    if status not in (0, 1):
        raise PamSetupError("Unable to determine SELinux status")
    selinux_enabled = status == 0
    subprocess.run(["/usr/bin/systemctl", "is-active", "--quiet", "rollcall-client.service"],
                   check=True, timeout=5)
    for name, (label, mode) in SOCKETS.items():
        path = root / "run/rollcall" / name
        info = path.lstat()
        if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != 0
                or stat.S_IMODE(info.st_mode) != mode):
            raise PamSetupError(f"Reporter PAM listener not ready: {name}")
        if selinux_enabled:
            context = os.getxattr(path, "security.selinux", follow_symlinks=False).split(b":", 3)
            if len(context) < 3 or context[2] != label.encode("ascii"):
                raise PamSetupError(f"Reporter PAM listener not correctly labeled: {name}")


def hook_plans(root, state, present, enable):
    plans = []
    for kind, (target_name, template_name) in HOOKS.items():
        target = root / target_name.lstrip("/")
        record = state / ("hook-" + kind + ".sha256")
        wanted = bool(present & ({"login", "sshd"} if kind == "terminal"
                                 else {"gdm-password", "xrdp-sesman"}))
        if enable and not wanted:
            continue
        if not enable and not exists(target):
            continue
        safe_directory(target.parent)
        template = root / "usr/share/doc/rollcall/pam" / template_name
        expected, _ = protected_file(template)
        saved = read_private(record, 128).decode("ascii") if exists(record) else None
        if saved is not None and not re.fullmatch(r"[0-9a-f]{64}", saved):
            raise PamSetupError("Invalid saved PAM hook digest")
        if exists(target):
            old, _ = protected_file(target, mutate=True)
            if digest(old) not in (digest(expected), saved):
                raise PamSetupError(f"Modified or unrelated login hook: {target.name}")
        else:
            old = None
        plans.append((target, record, expected, old))
    return plans


def install_hook(target, content):
    # Write completely before exposing it under the live hook name; link
    # fails if an administrator created a file after the preflight.
    fd, temporary = tempfile.mkstemp(prefix=".rollcall-pam-", dir=target.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchmod(stream.fileno(), 0o644)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, target)
    finally:
        os.unlink(temporary)
    sync_directory(target.parent)


def configure_pam(enable, *, root=Path("/"), check_ready=ready, run=subprocess.run):
    """Apply only exact known directives/hooks; leave enrollment and site edits alone."""
    state = root / "etc/rollcall/pam-setup"
    safe_directory(state.parent)
    state.mkdir(mode=0o700, exist_ok=True)
    safe_directory(state, private=True)
    fd = os.open(state / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    with os.fdopen(fd, "rb") as lock:
        info = os.fstat(lock.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_uid != os.geteuid()
                or info.st_mode & 0o077):
            raise PamSetupError("Unsafe PAM setup lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if enable:
            check_ready(root)
        present, stacks = stack_plans(root / "etc/pam.d", enable)
        # REGRESSION GUARD: headless PAM setup does not need the optional
        # desktop package. Do not silently enable an incomplete GUI login path.
        if enable and present & {"gdm-password", "xrdp-sesman"}:
            helper = root / "usr/libexec/rollcall/graphical-notice"
            if not exists(helper):
                raise PamSetupError("Install rollcall-client-gui before enabling graphical PAM services")
            _, info = protected_file(helper)
            if not info.st_mode & 0o111:
                raise PamSetupError("Missing executable helper: graphical-notice")
        hooks = hook_plans(root, state, present, enable)
        # Install hooks before enabling stacks; remove stacks before hooks.
        for target, record, expected, old in hooks if enable else ():
            atomic_write(record, digest(expected if old is None else old).encode("ascii"))
            if old is None:
                install_hook(target, expected)
            elif protected_file(target, mutate=True)[0] != old:
                raise PamSetupError(f"Login hook changed during activation: {target.name}")
            run(["/usr/sbin/restorecon", str(target)], check=True, timeout=10)
        for target, old, new, info in stacks:
            save_backup(state, target.name, old)
            replace_stack(target, old, new, info)
        if not enable:
            for target, _, _, old in hooks:
                if protected_file(target, mutate=True)[0] != old:
                    raise PamSetupError(f"Login hook changed during deactivation: {target.name}")
                target.unlink()
                sync_directory(target.parent)
    return tuple(sorted(present))
