# SPDX-License-Identifier: AGPL-3.0-only
"""Explicit RPM client setup; no package transaction invokes this command."""
import argparse
import configparser
from contextlib import contextmanager
import fcntl
import getpass
import warnings
import hashlib
import io
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import subprocess
import sys
import tempfile

MAX_CA = 1048576
MAX_RESULT = 65536
CONFIG = Path("/etc/rollcall/client.conf")
SERVICE = "rollcall-client.service"
SYSTEMCTL = "/usr/bin/systemctl"
DEFAULT_CONFIG = Path("/usr/libexec/rollcall/client-defaults/client.conf")


class SetupError(ValueError):
    pass


def origin_for(host, port):
    # DNS names only: no userinfo, URL syntax, shell or SSH option injection.
    if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?", host):
        raise SetupError("Specify the repository DNS name, not a URL")
    if any(not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
           for label in host.split(".")) or not 1 <= port <= 65535:
        raise SetupError("Invalid repository name or HTTPS port")
    return "https://" + host.lower() + ("" if port == 443 else ":" + str(port))


def read_private(path, maximum):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise SetupError("Setup requires protected regular files")
        data = stream.read(maximum + 1)
    if len(data) > maximum:
        raise SetupError("Setup file exceeds size limit")
    return data


def atomic_write(path, data):
    fd, name = tempfile.mkstemp(prefix=".setup-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        dirfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dirfd)
        finally:
            os.close(dirfd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def safe_directory(path, *, private=False):
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & (0o077 if private else 0o022)):
        raise SetupError("Setup directory is not protected")


def validate_ca(data):
    if not 0 < len(data) <= MAX_CA:
        raise SetupError("Invalid CA size")
    # Accept public PEM certificates and RHEL trust-store comment lines only.
    try:
        pem = data.decode("utf-8")
        pattern = r"(?m)^-----BEGIN CERTIFICATE-----[ \t]*\r?\n[A-Za-z0-9+/= \t\r\n]+?^-----END CERTIFICATE-----[ \t]*\r?$"
        blocks = re.findall(pattern, pem)
        if not blocks or re.sub(r"(?m)^[ \t]*#[^\r\n]*", "", re.sub(pattern, "", pem)).strip():
            raise ValueError()
        ssl.create_default_context(cadata="\n".join(blocks) + "\n")
    except (ValueError, ssl.SSLError):
        raise SetupError("Expected public CA certificates only") from None


def system_ca():
    # Export only certificates from the administrator-maintained platform trust store.
    context = ssl.create_default_context()
    return "".join(ssl.DER_cert_to_PEM_cert(cert)
                   for cert in context.get_ca_certs(binary_form=True)).encode("ascii")


def read_password_file(path):
    # Check the opened file, not a separate pathname lookup (no check/open race).
    # Nonblocking open prevents a substituted FIFO from hanging root setup.
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) not in (0o400, 0o600)):
                raise SetupError("Password file must be a root-owned regular file with mode 0400 or 0600 and no hard links")
            raw = stream.read(1026)
    except OSError:
        raise SetupError("Unable to open protected password file") from None
    # One UTF-8 line, optionally terminated by LF; do not strip password spaces.
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    if not 0 < len(raw) <= 1024 or b"\n" in raw or b"\r" in raw or b"\x00" in raw:
        raise SetupError("Password file must contain one nonempty UTF-8 password line of at most 1024 bytes")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        raise SetupError("Password file must contain valid UTF-8") from None


def enrollment_credentials(args):
    username = args.user or input("Repository enrollment account: ").strip()
    if args.password is not None:
        password = args.password
    elif args.password_file is not None:
        password = read_password_file(args.password_file)
    elif args.password_stdin:
        raw = sys.stdin.buffer.readline(1026)
        if len(raw) > 1025:
            raise SetupError("Enrollment password exceeds limit")
        password = raw.rstrip(b"\n").decode("utf-8")
    else:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                password = getpass.getpass("Repository enrollment password: ")
            except getpass.GetPassWarning:
                raise SetupError("No secure password prompt; use --password-stdin or --password-file") from None
    if not username or not password or "\x00" in password or len(password.encode("utf-8")) > 1024:
        raise SetupError("Invalid enrollment credentials")
    return username, password


def enroll_api(origin, ca, args, derivative, kind, public):
    from rollcall.client.enrollment import enroll
    from rollcall.common import wire
    from rollcall.common.auth_protocol import uuid_id
    username, password = enrollment_credentials(args)
    body = {"username": username, "password": password,
            "derived_machine_id": derivative, "kind": kind, "public_key": public.canonical_key,
            "attributes": {"hostname": socket.gethostname(), "fqdn": None, "addresses": []}}
    try:
        result = wire.object_fields(enroll(origin, ca, body), ("host_id", "credential_ref"))
        if result["credential_ref"] != public.credential_ref:
            raise SetupError("Enrollment acknowledgement has a different key binding")
        return uuid_id(result["host_id"])
    except wire.RemoteError as exc:
        if exc.status == 403:
            raise SetupError("Enrollment denied: check credentials, enrollment group, API enablement or host identity conflict") from None
        if exc.status == 429:
            raise SetupError("Enrollment authentication busy or rate limited; retry later") from None
        raise SetupError("Enrollment unavailable; retry with the same saved identity") from None


def select_key(state, saved):
    from rollcall.common.host_keys import HostSigner, CryptoPolicy
    policy = CryptoPolicy.system()
    dedicated = state / "host-key"
    candidates = ([Path(saved["key_path"])] if saved else
                  [Path("/etc/ssh/ssh_host_" + name + "_key")
                   for name in ("rsa", "ecdsa", "ed25519")] + [dedicated])
    for path in candidates:
        if path == dedicated and not os.path.lexists(path) and not saved:
            if os.path.lexists(Path(str(path) + ".pub")):
                raise SetupError("Unexpected existing dedicated public key")
            subprocess.run(["/usr/bin/ssh-keygen", "-q", "-t", "rsa", "-b", "3072",
                            "-N", "", "-f", str(path)], check=True, timeout=60)
        try:
            signer = HostSigner.from_private_file(path, policy)
        except (PermissionError, OSError, ValueError):
            continue
        return path, "dedicated" if path == dedicated else "ssh_host", signer.public
    raise SetupError("No compatible protected enrollment key; use manual recovery")


def check_tls(origin, ca):
    # Total subprocess timeout also bounds DNS resolution. No signing or writes.
    subprocess.run([sys.executable, "-I", "-c",
                    "import socket,ssl,sys,urllib.parse; u=urllib.parse.urlsplit(sys.argv[1]); "
                    "c=ssl.create_default_context(cafile=sys.argv[2]); "
                    "c.minimum_version=ssl.TLSVersion.TLSv1_2; "
                    "s=socket.create_connection((u.hostname,u.port or 443),timeout=5); "
                    "c.wrap_socket(s,server_hostname=u.hostname).close()",
                    origin, str(ca)], timeout=15, check=True)


def start_reporter():
    subprocess.run(["/usr/sbin/restorecon", "-R", str(CONFIG), str(CONFIG.parent / "client-setup")],
                   check=True, timeout=15)
    subprocess.run(["/usr/bin/systemctl", "restart", SERVICE], check=True, timeout=45)
    subprocess.run(["/usr/bin/systemctl", "is-active", "--quiet", SERVICE],
                   check=True, timeout=10)


@contextmanager
def setup_lock(config):
    """Serialize enrollment, PAM changes and lifecycle maintenance."""
    safe_directory(config.parent)
    state = config.parent / "client-setup"
    state.mkdir(mode=0o700, exist_ok=True)
    safe_directory(state, private=True)
    fd = os.open(state / "lock", os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDWR, 0o600)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_mode & 0o077):
            raise SetupError("Unsafe client setup lock")
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield state


def restart_client(*, root=Path("/"), run=subprocess.run):
    """Restart only the client reporter, including its in-process listeners."""
    from rollcall.client.config import load_client_config
    config = root / CONFIG.relative_to("/")
    with setup_lock(config):
        read_private(config, MAX_CA)
        existing = load_client_config(config)
        if not (existing.repository_origin and existing.host_id and existing.key_path):
            raise SetupError("Enrolled client configuration required")
        run([SYSTEMCTL, "daemon-reload"], check=True, timeout=15)
        run([SYSTEMCTL, "restart", SERVICE], check=True, timeout=45)
        run([SYSTEMCTL, "is-active", "--quiet", SERVICE], check=True, timeout=10)


def enable_client(*, root=Path("/"), run=subprocess.run):
    """Enable the already-configured, active reporter at boot, without restarting it."""
    from rollcall.client.config import load_client_config
    config = root / CONFIG.relative_to("/")
    with setup_lock(config):
        read_private(config, MAX_CA)
        existing = load_client_config(config)
        if not (existing.repository_origin and existing.host_id and existing.key_path and existing.ca_file):
            raise SetupError("Enrolled client configuration required")
        # Verify readiness before changing persistent service startup.
        run([SYSTEMCTL, "is-active", "--quiet", SERVICE], check=True, timeout=10)
        run([SYSTEMCTL, "enable", SERVICE], check=True, timeout=30)
        run([SYSTEMCTL, "is-enabled", "--quiet", SERVICE], check=True, timeout=10)


def cleanup_candidates(state):
    """Identify only known, protected RollCall-owned enrollment files."""
    candidates = []
    for name in ("state.json", "ca.pem", "host-key", "host-key.pub"):
        path = state / name
        try:
            info = path.lstat()
        except FileNotFoundError:
            continue
        # ssh-keygen's public key may be world-readable, but never writable
        # by another identity; all remaining setup artifacts are private.
        mask = 0o022 if name == "host-key.pub" else 0o077
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & mask):
            raise SetupError("Unsafe client enrollment file: " + name)
        candidates.append(path)
    return candidates


def uninstall_client(*, root=Path("/"), run=subprocess.run):
    """Reset the local client only; the repository's host record is untouched."""
    from rollcall.client.pam_setup import configure_pam
    config = root / CONFIG.relative_to("/")
    defaults = root / DEFAULT_CONFIG.relative_to("/")
    with setup_lock(config) as state:
        original = read_private(config, MAX_CA)
        safe_directory(defaults.parent)
        pristine = read_private(defaults, MAX_CA)
        candidates = cleanup_candidates(state)
        # Refuse ambiguous/modified PAM entries before stopping the reporter
        # or deleting enrollment state. PAM backups remain for recovery.
        configure_pam(False, root=root, run=run)
        run([SYSTEMCTL, "stop", SERVICE], check=True, timeout=45)
        stopped = run([SYSTEMCTL, "is-active", "--quiet", SERVICE], check=False, timeout=10)
        if stopped.returncode not in (3, 4):
            raise SetupError("Client reporter may still be active")
        run([SYSTEMCTL, "disable", SERVICE], check=True, timeout=30)
        if read_private(config, MAX_CA) != original or cleanup_candidates(state) != candidates:
            raise SetupError("Client setup changed during uninstall; retry after inspection")
        # Reset configuration before removing the key and saved binding, so
        # interrupted cleanup never leaves an enrolled config with missing keys.
        if original != pristine:
            atomic_write(config, pristine)
        for path in candidates:
            path.unlink()
        fd = os.open(state, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        run(["/usr/sbin/restorecon", str(config)], check=True, timeout=15)


def configure(args, config=CONFIG):
    from rollcall.client.config import load_client_config
    from rollcall.client.host_identity import local_identifiers
    from rollcall.common.auth_protocol import uuid_id
    origin = origin_for(args.repository, args.port)
    with setup_lock(config) as state:
        original = read_private(config, MAX_CA)
        existing = load_client_config(config)
        record = state / "state.json"
        saved = json.loads(read_private(record, MAX_RESULT)) if os.path.lexists(record) else None
        _, derivative = local_identifiers()
        if saved and (saved["origin"] != origin or saved["derivative"] != derivative):
            raise SetupError("Saved setup belongs to another origin or machine; use manual recovery")
        ca = state / "ca.pem"
        if existing.repository_origin or existing.host_id or existing.key_path or existing.ca_file:
            if (existing.repository_origin != origin or not existing.host_id
                    or not existing.key_path or not existing.ca_file
                    or args.ca_file):
                raise SetupError("Existing enrollment configuration: use manual recovery; no change made")
            # Never overwrite existing identity or issue another enrollment.
            if (not saved or saved.get("host_id") != existing.host_id
                    or existing.key_path != Path(saved["key_path"]) or existing.ca_file != ca
                    or hashlib.sha256(read_private(ca, MAX_CA)).hexdigest() != saved["ca_sha256"]):
                raise SetupError("Existing configuration or pinned CA differs from saved setup; use manual recovery")
            _, kind, public = select_key(state, saved)
            if public.credential_ref != saved["credential"] or kind != saved["kind"]:
                raise SetupError("Saved enrollment key binding changed; use manual recovery")
            check_tls(origin, ca)
            start_reporter()
            return existing.host_id
        if args.ca_file:
            if not args.ca_sha256 or not re.fullmatch(r"[0-9a-fA-F]{64}", args.ca_sha256):
                raise SetupError("Manual CA requires independently verified --ca-sha256")
            with open(args.ca_file, "rb") as source:
                data = source.read(MAX_CA + 1)
            if hashlib.sha256(data).hexdigest() != args.ca_sha256.lower():
                raise SetupError("Manual CA fingerprint mismatch")
        elif os.path.lexists(ca):
            data = read_private(ca, MAX_CA)
        else:
            data = system_ca()
        validate_ca(data)
        digest = hashlib.sha256(data).hexdigest()
        if (saved and digest != saved["ca_sha256"]) or (
                os.path.lexists(ca) and read_private(ca, MAX_CA) != data):
            raise SetupError("Pinned repository CA mismatch; use manual recovery")
        if not os.path.lexists(ca):
            # Do not pin an unusable CA on first setup. Verify a private temporary
            # bundle before publishing it, and before collecting credentials.
            with tempfile.NamedTemporaryFile(dir=state, prefix=".ca-") as candidate:
                candidate.write(data)
                candidate.flush()
                check_tls(origin, candidate.name)
            atomic_write(ca, data)
        else:
            check_tls(origin, ca)
        key, kind, public = select_key(state, saved)
        binding = dict(origin=origin, derivative=derivative, ca_sha256=digest,
                       key_path=str(key), credential=public.credential_ref, kind=kind,
                       attempted=False)
        if saved and any(saved[name] != binding[name] for name in binding if name != "attempted"):
            raise SetupError("Saved enrollment key binding changed; use manual recovery")
        def persist():
            atomic_write(record, json.dumps(binding, sort_keys=True).encode())
        if saved:
            binding.update(saved)
        if binding.get("host_id"):
            host_id = uuid_id(binding["host_id"])
        else:
            # Exact-binding retries are idempotent on the repository. No password is persisted.
            binding["attempted"] = True
            persist()
            host_id = enroll_api(origin, ca, args, derivative, kind, public)
        binding["host_id"] = host_id
        persist()
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(original.decode("utf-8"))
        if not parser.has_section("client"):
            parser.add_section("client")
        for name, value in (("repository_origin", origin), ("host_id", host_id),
                            ("key_path", str(key)), ("ca_file", str(ca))):
            parser.set("client", name, value)
        output = io.StringIO()
        parser.write(output)
        if read_private(config, MAX_CA) != original:
            raise SetupError("Client configuration changed during setup; use manual recovery")
        atomic_write(config, output.getvalue().encode("utf-8"))
        load_client_config(config)
        start_reporter()
        return host_id


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("repository", nargs="?", help="Repository DNS hostname (not required for standalone maintenance)")
    pam = parser.add_mutually_exclusive_group()
    pam.add_argument("--enable-pam", action="store_true", help="Explicitly activate installed PAM integration")
    pam.add_argument("--disable-pam", action="store_true", help="Deactivate installed PAM integration without reenrollment")
    pam.add_argument("--restart", action="store_true", help="Restart the reporter without changing enrollment or PAM")
    pam.add_argument("--uninstall", action="store_true", help="Reset local enrollment and PAM; preserve RPMs, system trust and SSH keys")
    parser.add_argument("--enable", action="store_true", help="Enable the active RollCall reporter at boot after setup, or standalone")
    parser.add_argument("--yes", action="store_true", help="Confirm deletion of local RollCall enrollment state with --uninstall")
    parser.add_argument("--port", type=int)
    parser.add_argument("--user", help="Repository enrollment account (otherwise prompt)")
    passwords = parser.add_mutually_exclusive_group()
    passwords.add_argument("--password", help="Enrollment password (visible in process arguments; prefer prompt, stdin or a protected file); requires --user")
    passwords.add_argument("--password-stdin", action="store_true", help="Read password from stdin for automation; requires --user")
    passwords.add_argument("--password-file", type=Path, help="Read a root-owned regular password file (mode 0400 or 0600); requires --user")
    parser.add_argument("--ca-file", type=Path)
    parser.add_argument("--ca-sha256")
    args, unknown = parser.parse_known_args(argv)
    # Do not echo unrecognized tokens: malformed invocations may contain a secret.
    if unknown:
        parser.error("Unrecognized arguments; see --help")
    if os.geteuid() != 0:
        print("Run rollcall-setup as local root.", file=sys.stderr)
        return 3
    if args.yes and not args.uninstall:
        parser.error("--yes requires --uninstall")
    if args.enable and (args.restart or args.uninstall or args.disable_pam):
        parser.error("--enable cannot be combined with --restart, --uninstall or --disable-pam")
    if args.restart or args.uninstall:
        if args.repository is not None:
            parser.error("--restart and --uninstall are standalone operations")
        if args.uninstall and not args.yes:
            parser.error("--uninstall deletes local RollCall enrollment credentials; specify --yes to confirm")
    if args.disable_pam and args.repository:
        parser.error("--disable-pam is a standalone operation")
    if not args.repository:
        if not (args.enable or args.enable_pam or args.disable_pam or args.restart or args.uninstall):
            parser.error("Specify the repository hostname or a standalone maintenance operation")
        if (args.user is not None or args.password is not None or args.password_stdin or args.password_file is not None
                or args.ca_file is not None or args.ca_sha256 is not None or args.port is not None):
            parser.error("Enrollment options require a repository hostname")
    if args.port is None:
        args.port = 8443
    if (args.password is not None or args.password_stdin or args.password_file is not None) and not args.user:
        parser.error("--password, --password-stdin and --password-file require --user")
    if args.password is not None:
        print("Warning: --password may expose credentials through process arguments or command logging; prefer --password-stdin, --password-file or the prompt.", file=sys.stderr)
    if bool(args.ca_file) != bool(args.ca_sha256):
        parser.error("Use manual CA file and digest together")
    if args.enable_pam and args.repository:
        print("PAM activation requested. Keep an independent root recovery session open.")
    if args.restart or args.uninstall:
        try:
            if args.restart:
                restart_client()
                print("RollCall client reporter restarted.")
            else:
                uninstall_client()
                print("RollCall client reset; repository host record, RPMs, system trust and SSH keys unchanged.")
        except SetupError as error:
            print("Client maintenance incomplete: " + str(error), file=sys.stderr)
            return 4
        except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt):
            print("Client maintenance incomplete. Check PAM, configuration and reporter status; retry after inspection.", file=sys.stderr)
            return 4
        return 0
    try:
        host_id = configure(args) if args.repository else None
    except SetupError as error:
        print("Setup incomplete: " + str(error), file=sys.stderr)
        return 4
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, EOFError, KeyboardInterrupt):
        print("Setup incomplete. Check repository authorization, HTTPS/TLS and service status; retry with the same saved identity.", file=sys.stderr)
        return 4
    if host_id is not None:
        print("Reporter active; confirm inventory at repository. Host UUID: " + host_id)
    if args.enable_pam or args.disable_pam:
        from rollcall.client.pam_setup import configure_pam, PamSetupError
        if args.enable_pam and not args.repository:
            print("Keep an independent root recovery session open while testing PAM.")
        try:
            with setup_lock(CONFIG):
                services = configure_pam(args.enable_pam)
        except (PamSetupError, SetupError) as error:
            print("PAM setup incomplete: " + str(error), file=sys.stderr)
            return 4
        except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt):
            print("PAM setup incomplete. Check reporter readiness and permissions; rerun or disable PAM.",
                  file=sys.stderr)
            return 4
        if args.enable_pam:
            print("PAM enabled: " + ", ".join(services) + ". Test a new login.")
        else:
            print("PAM disabled. Client enrollment and reporter are unchanged.")
    if args.enable:
        try:
            enable_client()
        except SetupError as error:
            print("Client boot enablement incomplete: " + str(error), file=sys.stderr)
            return 4
        except (OSError, ValueError, subprocess.SubprocessError, KeyboardInterrupt):
            print("Client boot enablement incomplete. Check reporter status; restart if needed and retry --enable.", file=sys.stderr)
            return 4
        print("RollCall client reporter enabled at boot.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
