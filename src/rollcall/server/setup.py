# SPDX-License-Identifier: AGPL-3.0-only
"""Explicit repository initialization for the server RPM; never run by scriptlets."""
import argparse
import configparser
from contextlib import contextmanager
import io
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import resource
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

from rollcall.common import wire
from rollcall.server.config import load_server_config
from rollcall.server.storage import DATABASE_NAME


class SetupError(ValueError):
    pass


MAX_FILE = 1024 * 1024
HTTPD = "rollcall-httpd.service"
SERVER = "rollcall-server.service"
ADMIN_SOCKET = "rollcall-admin.socket"
SERVER_UNITS = (HTTPD, SERVER, ADMIN_SOCKET, "rollcall-proxy.socket", "rollcall-enrollment-auth.socket")
AUTH_INSTANCES = "rollcall-enrollment-auth@*.service"
DEFAULTS_DIRECTORY = "/usr/libexec/rollcall/server-defaults"
GROUP_OPTIONS = {"auditors": "auditors_group", "admins": "admins_group",
                 "enrollment": "enrollment_group", "local_access": "local_group"}
DROPIN_HEADER = "# Managed by rollcall-server-setup; do not edit.\n"
OPENSSL = "/usr/bin/openssl"
SYSTEMCTL = "/usr/bin/systemctl"
CURL = "/usr/bin/curl"
TLS_PATHS = ("/etc/pki/tls/certs/rollcall.crt", "/etc/pki/tls/private/rollcall.key",
             "/etc/rollcall/repository-ca.pem")
CA_MARKER = "# RollCall setup external CA: "


def run(args, *, timeout=20, check=True):
    """Only fixed executables, bounded execution, and no inherited user config."""
    # Regular temp files and a child file-size limit cap stdout and stderr
    # even if a broken local endpoint streams a response without Content-Length.
    def limit():
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_FILE, MAX_FILE))

    with tempfile.TemporaryFile() as stdout, tempfile.TemporaryFile() as stderr:
        result = subprocess.run(
            args, timeout=timeout, stdin=subprocess.DEVNULL, stdout=stdout, stderr=stderr,
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/root"},
            preexec_fn=limit,
        )
        stdout.seek(0)
        stderr.seek(0)
        result.stdout = stdout.read(MAX_FILE)
        result.stderr = stderr.read(MAX_FILE)
    if check and result.returncode:
        message = f"{Path(args[0]).name} failed (exit {result.returncode})"
        if args[0] == OPENSSL:
            # Preserve a bounded vendor diagnostic without logging key material
            # or outputs from unrelated commands (e.g. local admin queries).
            diagnostic = result.stderr[-2048:].decode("utf-8", errors="replace")
            diagnostic = "".join(c if c.isprintable() or c in "\n\t" else " " for c in diagnostic).strip()
            if diagnostic:
                message += f" during {args[1]}: {diagnostic}"
        raise SetupError(message + "; inspect host configuration")
    return result


def endpoint(host, port, address, *, command=run):
    if (not isinstance(host, str) or len(host) > 253 or
            not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", part)
                    for part in host.split(".")) or not 1 <= port <= 65535):
        raise SetupError("Supply a repository DNS hostname and valid HTTPS port")
    host = host.lower()
    if host == "localhost":
        raise SetupError("Use the repository network DNS name")
    # Bounded NSS lookup, IPv4 only for this standalone Apache configuration.
    result = command(["/usr/bin/getent", "ahostsv4", host], timeout=10)
    try:
        addresses = {str(ipaddress.IPv4Address(line.split()[0]))
                     for line in result.stdout.decode("ascii").splitlines() if line.split()}
        addresses = {a for a in addresses if not (ipaddress.IPv4Address(a).is_loopback
                     or ipaddress.IPv4Address(a).is_unspecified
                     or ipaddress.IPv4Address(a).is_multicast)}
        if address is None:
            if len(addresses) != 1:
                raise SetupError("Specify --listen-address for an ambiguous or missing IPv4 DNS result")
            address = next(iter(addresses))
        address = str(ipaddress.IPv4Address(address))
        if address not in addresses:
            raise SetupError("Listen address must be a non-loopback IPv4 address resolved by the hostname")
    except (UnicodeError, ipaddress.AddressValueError):
        raise SetupError("Invalid IPv4 listen address or DNS result") from None
    return host, address, "https://" + host + ("" if port == 443 else f":{port}")


def protected_dir(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise SetupError(f"Unprotected directory: {path}")


def read_file(path, *, private=False, optional=False):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        if optional:
            return None
        raise
    with os.fdopen(fd, "rb") as file:
        info = os.fstat(file.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & (0o077 if private else 0o022)):
            raise SetupError(f"Unprotected file: {path}")
        data = file.read(MAX_FILE + 1)
        if not data or len(data) > MAX_FILE:
            raise SetupError(f"Invalid file size: {path}")
        return data


def atomic_write(path, data, mode, *, group=None):
    protected_dir(path.parent)
    fd, name = tempfile.mkstemp(prefix=".rollcall-setup-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as file:
            if group is not None:
                os.fchown(file.fileno(), -1, group)
            os.fchmod(file.fileno(), mode)
            file.write(data)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name, path)
        dirfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def external_path(path, *, root=Path("/")):
    """Validate literal Apache-safe paths and root-controlled symlink targets."""
    if not path.is_absolute() or not re.fullmatch(r"/[A-Za-z0-9_./+-]+", str(path)) or ".." in path.parts:
        raise SetupError("TLS paths must be absolute, without whitespace or Apache metacharacters")
    # Check each link and its parents before following it; no untrusted
    # directory may control what Apache opens after setup or renewal.
    current = path
    for _ in range(16):
        for parent in current.parents:
            protected_dir(parent)
            if parent == root:
                break
        info = current.lstat()
        if info.st_uid != os.geteuid():
            raise SetupError("TLS files and links must be root-owned")
        if not stat.S_ISLNK(info.st_mode):
            return current
        target = Path(os.readlink(current))
        # Only leading relative '..' components are safe to normalize: an
        # interior '..' could conceal a symlinked directory traversal.
        parts = list(target.parts)
        if not target.is_absolute():
            while parts and parts[0] == "..":
                parts.pop(0)
        if ".." in parts:
            raise SetupError("Unsafe TLS symlink target")
        current = Path(os.path.abspath(current.parent / target))
    raise SetupError("Too many TLS symlinks")


def selected_external(apache, sources):
    text = apache.decode("utf-8")
    markers = re.findall(r"^" + re.escape(CA_MARKER) + r"([^\s]+)$", text, re.MULTILINE)
    if not markers:
        if CA_MARKER in text:
            raise SetupError("Invalid existing TLS CA path; use manual maintenance")
        return sources if all(sources) else None
    cert = re.findall(r"^[ \t]*SSLCertificateFile ([^\s]+)$", text, re.MULTILINE)
    key = re.findall(r"^[ \t]*SSLCertificateKeyFile ([^\s]+)$", text, re.MULTILINE)
    if text.count(CA_MARKER) != 1 or len(markers) != 1 or len(cert) != 1 or len(key) != 1:
        raise SetupError("Invalid existing TLS paths; use manual maintenance")
    existing = tuple(map(Path, (cert[0], key[0], markers[0])))
    if any(sources) and sources != existing:
        raise SetupError("Existing external TLS paths differ; use manual maintenance")
    return existing


def configure(apache, env, host, address, port, origin, *, external=None):
    """Change only untouched RPM defaults or accept the exact same settings."""
    def replace_lines(text, pattern, old, new, count):
        matches = re.findall(pattern, text, re.MULTILINE)
        if len(matches) != count or any(value not in (old, new) for value in matches):
            raise SetupError("Existing endpoint configuration differs; use manual maintenance")
        return re.sub(pattern, lambda m: m.group(0).replace(m.group(1), new, 1),
                      text, flags=re.MULTILINE)

    text = apache.decode("utf-8")
    text = replace_lines(text, r"^Listen ([^\s]+) https$", "127.0.0.1:8443",
                         f"{address}:{port}", 1)
    text = replace_lines(text, r"^<VirtualHost ([^\s]+)>$", "127.0.0.1:8443",
                         f"{address}:{port}", 1)
    text = replace_lines(text, r"^[ \t]*ServerName ([^\s]+)$",
                         "repository.example.invalid", host, 2)
    for i, directive in enumerate(("SSLCertificateFile", "SSLCertificateKeyFile")):
        path = str(external[i]) if external else TLS_PATHS[i]
        text = replace_lines(text, r"^[ \t]*" + directive + r" ([^\s]+)$",
                             TLS_PATHS[i], path, 1)
    if external and CA_MARKER not in text:
        text = CA_MARKER + str(external[2]) + "\n" + text
    env_text = env.decode("utf-8")
    matches = re.findall(r"^ROLLCALL_AUDIENCE=(.*)$", env_text, re.MULTILINE)
    if matches not in ([""], [origin]):
        raise SetupError("Existing repository audience differs; use manual maintenance")
    env_text = re.sub(r"^ROLLCALL_AUDIENCE=.*$", "ROLLCALL_AUDIENCE=" + origin,
                      env_text, flags=re.MULTILINE)
    return text.encode(), env_text.encode()


def authorization_config(config_path, original, args, *, command):
    """Resolve configured NSS groups before any writes or service start."""
    existing = load_server_config(config_path)
    names = {key: getattr(args, option) if getattr(args, option) is not None else getattr(existing, option)
             for key, option in GROUP_OPTIONS.items()}
    def group_id(name):
        if not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.@-]{0,254}", name):
            raise SetupError("Use a canonical NSS group name (letters, digits, _, ., @, -)")
        def lookup(key):
            result = command(["/usr/bin/getent", "group", key], timeout=5)
            fields = result.stdout.decode("utf-8").splitlines()
            if len(fields) != 1 or len(fields[0].split(":")) != 4:
                raise SetupError("Ambiguous NSS group lookup")
            group, _, gid, _ = fields[0].split(":")
            if group != name or not gid.isascii() or not gid.isdecimal() or not 0 <= int(gid) < 4294967295:
                raise SetupError("NSS group name or GID mismatch")
            return int(gid)
        gid = lookup(name)
        if lookup(str(gid)) != gid:
            raise SetupError("NSS group reverse lookup mismatch")
        return gid
    gids = {key: group_id(name) for key, name in names.items()}
    proxy = command(["/usr/bin/id", "-G", "rollcall_proxy"], timeout=5)
    try:
        proxy_groups = {int(gid) for gid in proxy.stdout.split()}
    except ValueError:
        raise SetupError("Cannot verify proxy group separation") from None
    if not proxy_groups or proxy_groups.intersection(gids.values()):
        raise SetupError("Authorization groups must not include the dedicated proxy account")
    ini = configparser.ConfigParser(interpolation=None)
    ini.read_string(original.decode("utf-8"))
    if not ini.has_section("groups"):
        ini.add_section("groups")
    changed = False
    for key, name in names.items():
        if getattr(existing, GROUP_OPTIONS[key]) != name or not ini.has_option("groups", key):
            ini.set("groups", key, name)
            changed = True
    if args.enable_api_enrollment and not existing.api_enrollment:
        if not ini.has_section("authorization"):
            ini.add_section("authorization")
        ini.set("authorization", "api_enrollment", "true")
        changed = True
    if changed:
        output = io.StringIO()
        ini.write(output)
        data = output.getvalue().encode()
    else:
        data = original
    # Use validated GIDs so socket creation does not depend on SSSD startup
    # ordering. The server still resolves names and membership for every request.
    local_gid = gids["local_access"]
    role_gids = sorted(set(gids.values()) - {local_gid})
    acl = ",".join(["u::rw", "g::rw", *(f"g:{gid}:rw" for gid in role_gids),
                    "m::rw", "o::---"])
    dropin = (DROPIN_HEADER + "[Socket]\n"
              f"SocketGroup={local_gid}\n"
              f"ExecStartPost=/usr/bin/setfacl --set={acl} /run/rollcall/admin.sock\n").encode()
    return data, dropin


def validate_tls(bundle, host, *, command=run):
    _, _, ca = bundle
    # Standard RHEL trust bundles include comment lines outside PEM blocks.
    pem = ca.decode("utf-8")
    pattern = r"(?m)^-----BEGIN CERTIFICATE-----[ \t]*\r?\n[A-Za-z0-9+/= \t\r\n]+?^-----END CERTIFICATE-----[ \t]*\r?$"
    blocks = re.findall(pattern, pem)
    if not blocks or re.sub(r"(?m)^[ \t]*#[^\r\n]*", "", re.sub(pattern, "", pem)).strip():
        raise SetupError("Expected a public CA certificate bundle only")
    ssl.create_default_context(cadata="\n".join(blocks) + "\n")
    with tempfile.TemporaryDirectory(prefix="rollcall-tls-") as tmp:
        paths = [Path(tmp) / name for name in ("cert.pem", "key.pem", "ca.pem")]
        for path, data in zip(paths, bundle):
            atomic_write(path, data, 0o600)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(paths[0]), str(paths[1]), password="")
        command([OPENSSL, "verify", "-no-CApath", "-CAfile", str(paths[2]), "-untrusted", str(paths[0]),
                 "-purpose", "sslserver", "-verify_hostname", host, str(paths[0])])
        san = command([OPENSSL, "x509", "-in", str(paths[0]), "-noout", "-ext",
                       "subjectAltName"]).stdout
        if b"DNS:" not in san:
            raise SetupError("Server certificate requires a DNS subject alternative name")


def test_bundle(directory, host, *, command=run):
    """Persist a complete test bundle for interrupted setup; discard CA signing key."""
    protected_dir(directory.parent)
    if directory.exists():
        protected_dir(directory)
        if directory.stat().st_mode & 0o077:
            raise SetupError("Test PKI directory must be root-only")
    else:
        with tempfile.TemporaryDirectory(prefix=".rollcall-test-pki-", dir=directory.parent) as tmp:
            tmp = Path(tmp)
            ca, ca_key, cert, key, csr, ext = [tmp / n for n in
                                                  ("ca.pem", "ca.key", "cert.pem", "key.pem", "leaf.csr", "leaf.ext")]
            # BUGFIX: OpenSSL 1.1.1 can duplicate CA extensions from its
            # system req configuration when -x509 and -addext are combined.
            # Sign a CSR with exactly one extension file instead. Keep the
            # vendor OpenSSL configuration and crypto policy in effect.
            ca_csr, ca_ext = tmp / "ca.csr", tmp / "ca.ext"
            command([OPENSSL, "req", "-new", "-newkey", "rsa:3072", "-nodes", "-sha256",
                     "-subj", "/CN=RollCall isolated test CA",
                     "-keyout", str(ca_key), "-out", str(ca_csr)])
            ca_ext.write_text("basicConstraints=critical,CA:TRUE,pathlen:0\n"
                              "keyUsage=critical,keyCertSign,cRLSign\n"
                              "subjectKeyIdentifier=hash\n")
            command([OPENSSL, "x509", "-req", "-in", str(ca_csr), "-signkey", str(ca_key),
                     "-set_serial", str(secrets.randbits(127) or 1), "-days", "30",
                     "-sha256", "-extfile", str(ca_ext), "-out", str(ca)])
            command([OPENSSL, "req", "-new", "-newkey", "rsa:3072", "-nodes", "-sha256",
                     "-subj", "/CN=" + (host if len(host) <= 64 else "RollCall test repository"), "-keyout", str(key), "-out", str(csr)])
            ext.write_text("basicConstraints=critical,CA:FALSE\n"
                           "keyUsage=critical,digitalSignature,keyEncipherment\n"
                           "extendedKeyUsage=serverAuth\nsubjectKeyIdentifier=hash\n"
                           "authorityKeyIdentifier=keyid:always\nsubjectAltName=DNS:" + host + "\n")
            command([OPENSSL, "x509", "-req", "-in", str(csr), "-CA", str(ca),
                     "-CAkey", str(ca_key), "-CAcreateserial", "-days", "30",
                     "-sha256", "-extfile", str(ext), "-out", str(cert)])
            key.chmod(0o600)
            bundle = (read_file(cert), read_file(key, private=True), read_file(ca))
            validate_tls(bundle, host, command=command)
            # Publish the complete bundle together, never the CA signing key.
            ready = tmp / "ready"
            ready.mkdir(mode=0o700)
            for name, data in zip(("cert.pem", "key.pem", "ca.pem"), bundle):
                atomic_write(ready / name, data, 0o600)
            os.rename(ready, directory)
    return tuple(read_file(directory / name, private=True)
                 for name in ("cert.pem", "key.pem", "ca.pem"))


def check_bind(address, port):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((address, port))


def verify_startup(host, address, port, ca, *, command=run, sleep=time.sleep):
    # A structurally invalid challenge is nonmutating but exercises the actual
    # verified HTTPS -> WSGI -> central proxy path (not merely Apache listening).
    with tempfile.TemporaryDirectory(prefix="rollcall-empty-capath-") as capath:
        return _probe(host, address, port, ca, capath, command, sleep)


def _probe(host, address, port, ca, capath, command, sleep):
    for attempt in range(6):
        result = command([CURL, "-q", "--noproxy", "*", "--resolve", f"{host}:{port}:{address}",
                          "--cacert", str(ca), "--capath", capath, "--max-time", "4", "--max-filesize", "65536",
                          "-sS", "-H", "Content-Type: application/json", "--data", "{}",
                          "--write-out", "\n%{http_code}", f"https://{host}:{port}/v1/challenges"],
                         timeout=6, check=False)
        if result.returncode == 0:
            raw, _, status = result.stdout.rpartition(b"\n")
            if status == b"400" and json.loads(raw) == wire.error(400):
                return
            if status not in (b"502", b"503"):
                raise SetupError("Unexpected verified HTTPS response")
        elif result.returncode not in (7, 28, 52, 56):
            raise SetupError("HTTPS verification failed; verify certificate, hostname and Apache logs")
        if attempt != 5:
            sleep(1)
    raise SetupError("Repository HTTPS endpoint did not become ready")


@contextmanager
def setup_lock(root):
    """Serialize setup, restart and destructive maintenance on the same host."""
    lock_path = root / "etc/rollcall/.server-setup.lock"
    protected_dir(lock_path.parent)
    fd = os.open(lock_path, os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDWR, 0o600)
    with os.fdopen(fd, "rb") as lock:
        info = os.fstat(lock.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
            raise SetupError("Unprotected setup lock")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield


def stop_server(command):
    # Stop sockets in the same transaction as their consumers so incoming
    # requests cannot reactivate the repository during offline maintenance.
    command([SYSTEMCTL, "stop", *SERVER_UNITS], timeout=60)
    # The listener is now stopped, so no new Accept=yes helper can appear
    # between glob expansion and stopping the remaining instances.
    command([SYSTEMCTL, "stop", AUTH_INSTANCES], timeout=20)
    for unit in SERVER_UNITS:
        result = command([SYSTEMCTL, "is-active", "--quiet", unit], check=False)
        if result.returncode not in (3, 4):
            raise SetupError("RollCall server unit may still be active: " + unit)


def restart_server(*, root=Path("/"), command=run):
    """Cycle the complete repository stack, retaining data and enablement."""
    with setup_lock(root):
        env = read_file(root / "etc/sysconfig/rollcall-server", private=True).decode("utf-8")
        matches = re.findall(r"^ROLLCALL_AUDIENCE=(.*)$", env, re.MULTILINE)
        if len(matches) != 1 or not matches[0]:
            raise SetupError("Repository is not configured")
        wire.https_origin(matches[0])
        command(["/usr/sbin/selinuxenabled"])
        stop_server(command)
        command([SYSTEMCTL, "daemon-reload"])
        command([SYSTEMCTL, "start", HTTPD], timeout=60)
        for unit in SERVER_UNITS:
            command([SYSTEMCTL, "is-active", "--quiet", unit])
        command(["/usr/sbin/rollcall-admin", "status", "--all", "--json"])


def remove_database(directory, *, root, repository_uid):
    """Erase only the offline SQLite repository and its exact sidecar files."""
    if not directory.is_absolute() or ".." in directory.parts or directory == Path("/"):
        raise SetupError("Unsafe repository data directory")
    directory = root / directory.relative_to("/")
    for parent in directory.parents:
        protected_dir(parent)
        if parent == root:
            break
    try:
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except FileNotFoundError:
        return
    try:
        info = os.fstat(fd)
        if info.st_uid != repository_uid or info.st_mode & 0o077:
            raise SetupError("Repository directory must be private and service-owned")
        names = (DATABASE_NAME, DATABASE_NAME + "-wal", DATABASE_NAME + "-shm",
                 DATABASE_NAME + "-journal")
        existing = []
        # Validate every member before deleting any; preserve backups and
        # unrelated files. Never follow symlinks or remove hard-linked files.
        for name in names:
            try:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            except FileNotFoundError:
                continue
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != repository_uid
                    or info.st_mode & 0o077 or info.st_nlink != 1):
                raise SetupError("Unsafe repository database file: " + name)
            existing.append(name)
        for name in existing:
            os.unlink(name, dir_fd=fd)
        os.fsync(fd)
    finally:
        os.close(fd)


def uninstall_server(*, root=Path("/"), command=run, repository_uid=None):
    """Explicit offline repository reset; RPMs, all TLS and client state remain."""
    with setup_lock(root):
        config = root / "etc/rollcall/server.conf"
        env = root / "etc/sysconfig/rollcall-server"
        apache = root / "etc/httpd/conf/rollcall.conf"
        dropin = root / "etc/systemd/system/rollcall-admin.socket.d/60-rollcall-setup.conf"
        defaults = root / DEFAULTS_DIRECTORY.lstrip("/")
        protected_dir(defaults)
        replacements = []
        # Keep the configured data directory until the final reset write so
        # interrupted cleanup retries still address the same database.
        for file in (env, apache, config):
            protected_dir(file.parent)
            old = read_file(file, private=file == env)
            new = read_file(defaults / file.name)
            info = file.stat()
            replacements.append((file, old, new, info.st_mode & 0o777, info.st_gid))
        data_directory = load_server_config(config).data_directory
        if repository_uid is None:
            result = command(["/usr/bin/id", "-u", "rollcall"], timeout=5)
            try:
                repository_uid = int(result.stdout.strip())
            except ValueError:
                raise SetupError("Cannot establish repository service UID") from None
            if not 0 < repository_uid < 4294967295:
                raise SetupError("Invalid repository service UID")
        managed_dropin = False
        if dropin.parent.exists():
            protected_dir(dropin.parent)
            old_dropin = read_file(dropin, optional=True)
            if old_dropin is not None:
                if not old_dropin.startswith(DROPIN_HEADER.encode()):
                    raise SetupError("Existing admin socket override is not setup-managed")
                managed_dropin = True
        stop_server(command)
        command([SYSTEMCTL, "disable", *SERVER_UNITS], timeout=60)
        # A completed uninstall is a no-op for storage, even if a separate
        # older database happens to exist at the now-reset default path.
        if managed_dropin or any(old != new for _, old, new, _, _ in replacements):
            remove_database(data_directory, root=root, repository_uid=repository_uid)
        # Restore only the three server RPM configuration files from the
        # matching installed pristine defaults. No TLS path is touched,
        # including generated test certificates and their retained PKI state.
        if managed_dropin:
            dropin.unlink()
        for file, old, new, mode, group in replacements:
            if old != new:
                atomic_write(file, new, mode, group=group)
        command(["/usr/sbin/restorecon", *map(str, (config, env, apache))])
        command([SYSTEMCTL, "daemon-reload"])


def setup(args, *, root=Path("/"), command=run, bind=check_bind, verify=verify_startup):
    if args.port is None:
        args.port = 8443
    host, address, origin = endpoint(args.hostname, args.port, args.listen_address, command=command)
    path = lambda name: root / name.lstrip("/")
    apache = path("/etc/httpd/conf/rollcall.conf")
    env = path("/etc/sysconfig/rollcall-server")
    config = path("/etc/rollcall/server.conf")
    dropin = path("/etc/systemd/system/rollcall-admin.socket.d/60-rollcall-setup.conf")
    tls = tuple(path(name) for name in TLS_PATHS)
    for file in (apache, env, *tls):
        protected_dir(file.parent)
    with setup_lock(root):
        command(["/usr/sbin/selinuxenabled"])
        old_config = read_file(config)
        auth_requested = any(getattr(args, name) is not None for name in GROUP_OPTIONS.values()) or args.enable_api_enrollment
        active = any(command([SYSTEMCTL, "is-active", "--quiet", unit],
                             check=False).returncode == 0 for unit in (SERVER, HTTPD))
        socket_active = command([SYSTEMCTL, "is-active", "--quiet", ADMIN_SOCKET],
                                check=False).returncode == 0
        old_dropin = None
        if dropin.parent.exists():
            protected_dir(dropin.parent)
            if any(file != dropin for file in dropin.parent.glob("*.conf")):
                raise SetupError("Existing admin socket overrides require manual maintenance")
            old_dropin = read_file(dropin, optional=True)
            if old_dropin is not None and not old_dropin.startswith(DROPIN_HEADER.encode()):
                raise SetupError("Existing admin socket override is not setup-managed")
        # Preserve an already running legacy setup when no new settings were requested.
        manage_groups = auth_requested or not (active or socket_active) or old_dropin is not None
        new_config, new_dropin = (authorization_config(config, old_config, args, command=command)
                                  if manage_groups else (old_config, old_dropin))
        if (active or socket_active) and (old_config != new_config or old_dropin != new_dropin):
            raise SetupError("Authorization changes require stopped RollCall services and admin socket")
        old = (read_file(apache), read_file(env, private=True))
        sources = (args.cert, args.key, args.ca)
        if any(sources) and (not all(sources) or args.generate_test_tls):
            raise SetupError("Specify all three TLS paths, or --generate-test-tls")
        external = selected_external(old[0], sources)
        if external and args.generate_test_tls:
            raise SetupError("Existing external TLS configuration cannot use --generate-test-tls")
        if external:
            bundle = tuple(read_file(external_path(file, root=root), private=i == 1)
                           for i, file in enumerate(external))
            new = configure(*old, host, address, args.port, origin, external=external)
            if active and old != new:
                raise SetupError("Stop the RollCall services before changing endpoint configuration")
            bind(address, 0)
            if not active:
                bind(address, args.port)
            validate_tls(bundle, host, command=command)
            # Never copy, chmod, relabel or replace a site-managed TLS file.
            ca_path = external[2]
            managed_tls = ()
        else:
            new = configure(*old, host, address, args.port, origin)
            existing = tuple(read_file(file, private=i == 1, optional=True) for i, file in enumerate(tls))
            if active and (old != new or any(part is None for part in existing)):
                raise SetupError("Stop the RollCall services before changing endpoint configuration")
            bind(address, 0)
            if not active:
                bind(address, args.port)
            if all(part is not None for part in existing):
                bundle = existing
            elif args.generate_test_tls:
                state = path("/etc/rollcall/server-setup-test-pki")
                if any(part is not None for part in existing) and not state.exists():
                    raise SetupError("Incomplete existing TLS set; recover manually")
                bundle = test_bundle(state, host, command=command)
            else:
                raise SetupError("Supply --cert, --key and --ca, install all three TLS files, or use --generate-test-tls for isolated testing")
            validate_tls(bundle, host, command=command)
            if any(old_part is not None and old_part != new_part for old_part, new_part in zip(existing, bundle)):
                raise SetupError("Existing TLS material differs; no automatic certificate replacement")
            ca_path = tls[2]
            managed_tls = tls
        if managed_tls:
            for file, previous, data, mode in zip(tls, existing, bundle, (0o644, 0o600, 0o644)):
                if previous is None:
                    atomic_write(file, data, mode)
            # This is validated public CA material, not a private key.
            ca_fd = os.open(ca_path, os.O_RDONLY | os.O_NOFOLLOW)
            try:
                os.fchmod(ca_fd, 0o644)
            finally:
                os.close(ca_fd)
        for file, previous, data in zip((apache, env), old, new):
            if previous != data:
                original = file.stat()
                atomic_write(file, data, original.st_mode & 0o777, group=original.st_gid)
        if old_config != new_config:
            original = config.stat()
            atomic_write(config, new_config, original.st_mode & 0o777, group=original.st_gid)
        if old_dropin != new_dropin:
            protected_dir(dropin.parent.parent)
            dropin.parent.mkdir(mode=0o755, exist_ok=True)
            atomic_write(dropin, new_dropin, 0o644)
            command(["/usr/sbin/restorecon", "-R", str(dropin.parent)])
        if manage_groups and not (active or socket_active):
            command([SYSTEMCTL, "daemon-reload"])
        command(["/usr/sbin/restorecon", *map(str, (apache, env, config, *managed_tls))])
        # The unit creates /run/rollcall-httpd and checks Apache in ExecStartPre.
        # A premature standalone httpd -t can fail on a fresh installation.
        command([SYSTEMCTL, "start", HTTPD], timeout=60)
        verify(host, address, args.port, ca_path, command=command)
        command(["/usr/sbin/rollcall-admin", "status", "--all", "--json"])
        if args.firewall_zone:
            for flags in ([], ["--permanent"]):
                command(["/usr/bin/firewall-cmd", *flags, "--zone=" + args.firewall_zone,
                         f"--add-port={args.port}/tcp"])
        if args.enable:
            command([SYSTEMCTL, "enable", HTTPD])
    return origin


def parser():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("hostname", nargs="?")
    operation = p.add_mutually_exclusive_group()
    operation.add_argument("--restart", action="store_true", help="Restart all repository services and sockets; preserve data")
    operation.add_argument("--uninstall", action="store_true", help="Reset server configuration and DELETE repository data; preserve RPMs and TLS")
    p.add_argument("--yes", action="store_true", help="Confirm irreversible --uninstall database deletion")
    p.add_argument("--port", type=int)
    p.add_argument("--listen-address")
    p.add_argument("--cert", type=Path, help="Absolute site-managed server certificate/chain path")
    p.add_argument("--key", type=Path, help="Absolute site-managed server private key path")
    p.add_argument("--ca", type=Path, help="Absolute site-managed public CA bundle path")
    p.add_argument("--generate-test-tls", action="store_true", help="Generate short-lived isolated-test TLS if absent")
    p.add_argument("--auditors-group", help="NSS group for all-session reads")
    p.add_argument("--admins-group", help="NSS group for session administration")
    p.add_argument("--enrollment-group", help="NSS group for host enrollment and credential management")
    p.add_argument("--local-group", help="Additional NSS group allowed to connect to local admin socket")
    p.add_argument("--enable-api-enrollment", action="store_true", help="Enable HTTPS password-authenticated enrollment")
    p.add_argument("--enable", action="store_true", help="Enable RollCall at boot after verification")
    p.add_argument("--firewall-zone", help="Explicitly open the selected TCP port in this existing firewalld zone")
    return p


def main(argv=None):
    p = parser()
    args = p.parse_args(argv)
    if args.restart or args.uninstall:
        if (args.hostname is not None or args.port is not None or args.listen_address is not None
                or any((args.cert, args.key, args.ca, args.generate_test_tls, args.enable,
                        args.enable_api_enrollment, args.firewall_zone))
                or any(getattr(args, name) is not None for name in GROUP_OPTIONS.values())):
            p.error("--restart and --uninstall are standalone operations")
        if args.uninstall and not args.yes:
            p.error("--uninstall permanently deletes the repository database (including enrollments); specify --yes to confirm")
    elif args.hostname is None:
        p.error("A repository hostname is required for setup")
    if args.yes and not args.uninstall:
        p.error("--yes requires --uninstall")
    if args.port is None:
        args.port = 8443
    supplied = (args.cert, args.key, args.ca)
    if (any(supplied) and not all(supplied)) or (any(supplied) and args.generate_test_tls):
        p.error("Supply all of --cert, --key, --ca together, or --generate-test-tls")
    if args.firewall_zone and not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", args.firewall_zone):
        p.error("Invalid firewall zone")
    if os.geteuid() != 0:
        p.error("Repository setup requires root")
    os.umask(0o077)
    try:
        if args.restart:
            restart_server()
            print("RollCall repository services and sockets restarted.")
            return 0
        if args.uninstall:
            uninstall_server()
            print("RollCall repository removed; RPMs, all TLS files and client state preserved.")
            return 0
        origin = setup(args)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"RollCall server setup failed: {exc}", file=sys.stderr)
        return 1
    print(f"RollCall repository is ready at {origin}")
    if args.generate_test_tls:
        print("Test TLS is only for isolated testing; it is not automatically renewed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
