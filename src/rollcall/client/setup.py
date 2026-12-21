# SPDX-License-Identifier: AGPL-3.0-only
"""Explicit RPM client setup; no package transaction invokes this command."""
import argparse
import base64
import configparser
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import socket
import ssl
import stat
import subprocess
import sys
import tempfile
import time

MAX_CA = 1048576
MAX_RESULT = 65536
CONFIG = Path("/etc/rollcall/client.conf")
CA_REMOTE = "/etc/rollcall/repository-ca.pem"
SSH = "/usr/bin/ssh"
SERVICE = "rollcall-client.service"
SUDO_PROMPT = b"RollCall repository sudo password: "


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


def ssh_args(host, account, batch, *, enrollment=False, control_path=None, close=False, identity_file=None):
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.@-]{0,127}", account):
        raise SetupError("Invalid repository SSH account")
    if identity_file is not None and not Path(identity_file).is_absolute():
        raise SetupError("SSH identity file must be an absolute path")
    return [SSH, "-F", "/dev/null", "-o", "ConnectTimeout=10",
            "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=2",
            "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
            "-o", "ClearAllForwardings=yes",
            "-o", "ControlMaster=" + ("auto" if control_path and not close else "no"),
            "-o", "ControlPath=" + (str(control_path) if control_path else "none"),
            *(["-o", "ControlPersist=300"] if control_path and not close else []),
            *(["-O", "exit"] if close else []),
            *(["-i", str(identity_file)] if identity_file is not None else []),
            "-o", "BatchMode=" + ("yes" if batch else "no"),
            "-o", "StrictHostKeyChecking=" + ("yes" if batch else "ask"),
            *(["-tt"] if enrollment and not batch else ["-T", "-n"]),
            "-l", account, "--", host]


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
    # Accept a public PEM certificate bundle only, not arbitrary accompanying data.
    try:
        pem = data.decode("ascii")
        blocks = re.findall(r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----", pem)
        if not blocks or re.sub(r"-----BEGIN CERTIFICATE-----\s+[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----", "", pem).strip():
            raise ValueError()
        ssl.create_default_context(cadata=pem)
    except (ValueError, ssl.SSLError):
        raise SetupError("Expected public CA certificates only") from None


class SSHConnection:
    """One private, short-lived OpenSSH multiplexing socket per setup attempt."""
    def __init__(self, args):
        self.args = args
        self.directory = None
        self.control = None

    def __enter__(self):
        return self

    def prepare(self):
        if self.directory is not None:
            return
        if not self.args.ssh_user:
            if self.args.batch:
                raise SetupError("Batch setup requires --ssh-user")
            self.args.ssh_user = input("Repository enrollment administrator SSH account: ").strip()
        ssh_args(self.args.repository, self.args.ssh_user, self.args.batch,
                 identity_file=self.args.identity_file)
        if not self.args.batch:
            print("Independently verify any first-use SSH host fingerprint before accepting.")
        # A short, randomly named 0700 directory avoids sockaddr length limits
        # and prevents reuse of a control socket owned by another invocation.
        self.directory = tempfile.TemporaryDirectory(prefix="rollcall-ssh-", dir="/tmp")
        self.control = Path(self.directory.name) / "control"

    def command(self, *, enrollment=False):
        self.prepare()
        return ssh_args(self.args.repository, self.args.ssh_user, self.args.batch,
                        enrollment=enrollment, control_path=self.control,
                        identity_file=self.args.identity_file)

    def __exit__(self, *_):
        if self.directory is not None:
            try:
                if self.control.exists():
                    subprocess.run(ssh_args(self.args.repository, self.args.ssh_user, True,
                                            control_path=self.control, close=True),
                                   stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL, timeout=5, check=False)
            except (OSError, subprocess.SubprocessError):
                # ControlPersist is finite even if a failed connection cannot
                # be explicitly shut down. Never mask the enrollment outcome.
                pass
            finally:
                self.directory.cleanup()


def capture_ssh(command, *, timeout, maximum, stage, sudo_prompt=False, show_output=False,
                show_stderr=False):
    """Bound both output streams; leave authentication input to SSH and sudo."""
    deadline = time.monotonic() + timeout
    output = bytearray()
    stderr_count = 0
    tail = b""
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(child.stdout, selectors.EVENT_READ, "stdout")
                selector.register(child.stderr, selectors.EVENT_READ, "stderr")
                while selector.get_map():
                    remaining = deadline - time.monotonic()
                    ready = selector.select(remaining) if remaining > 0 else []
                    if not ready:
                        raise SetupError(f"SSH {stage} deadline exceeded")
                    for key, _ in ready:
                        block = os.read(key.fileobj.fileno(), 4096)
                        if not block:
                            selector.unregister(key.fileobj)
                            continue
                        if key.data == "stderr":
                            stderr_count += len(block)
                            if stderr_count > MAX_RESULT:
                                raise SetupError(f"SSH {stage} output exceeds limit")
                            if show_output or show_stderr:
                                sys.stderr.buffer.write(block)
                                sys.stderr.buffer.flush()
                            continue
                        output.extend(block)
                        if len(output) > maximum:
                            raise SetupError(f"SSH {stage} output exceeds limit")
                        if show_output:
                            sys.stdout.buffer.write(block)
                            sys.stdout.buffer.flush()
                        elif sudo_prompt:
                            # A remote PTY merges sudo's stderr into stdout.
                            # Relay only the known prompt, including split reads,
                            # without reading or forwarding the user's password.
                            combined = tail + block
                            for _ in range(combined.count(SUDO_PROMPT)):
                                print(SUDO_PROMPT.decode("ascii"), end="", file=sys.stderr, flush=True)
                            tail = combined[-(len(SUDO_PROMPT) - 1):]
            if child.wait(timeout=max(.001, deadline - time.monotonic())) != 0:
                raise SetupError(f"SSH {stage} failed")
            return bytes(output)
        except subprocess.TimeoutExpired:
            raise SetupError(f"SSH {stage} deadline exceeded") from None
        finally:
            if child.poll() is None:
                child.kill()
                child.wait()


def fetch_ca(connection):
    args = connection.args
    return capture_ssh(connection.command() + ["cat " + CA_REMOTE],
                       timeout=75 if args.batch else 300, maximum=MAX_CA,
                       stage="CA retrieval", show_stderr=args.show_ssh_output)


def remote_command(derivative, kind, hostname, public, sudo, batch):
    if not re.fullmatch(r"[0-9a-f]{64}", derivative) or kind not in ("ssh_host", "dedicated"):
        raise SetupError("Invalid local enrollment identity")
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", hostname):
        raise SetupError("Invalid local hostname; use manual enrollment")
    encoded = base64.b64encode(public.encode("ascii")).decode("ascii")
    privilege = ""
    if sudo:
        privilege = "sudo -n " if batch else "sudo -p " + shlex.quote(SUDO_PROMPT.decode("ascii")) + " "
    return (
        "umask 077; key=$(mktemp /tmp/rollcall-enrollment.XXXXXXXX) || exit 1; "
        "trap 'rm -f \"$key\"' EXIT; "
        f"printf '%s' {shlex.quote(encoded)} | base64 -d > \"$key\" || exit 1; "
        f"result=$({privilege}/usr/sbin/rollcall-admin enroll --machine-derivative "
        f"{derivative} --public-key \"$key\" --kind {kind} --hostname={shlex.quote(hostname)} --json); "
        'status=$?; printf "\\nROLLCALL_ENROLLMENT_RESULT=%s\\n" "$result"; exit "$status"'
    )


def result_id(raw):
    from rollcall.common.auth_protocol import uuid_id
    prefix = b"ROLLCALL_ENROLLMENT_RESULT="
    results = [line[len(prefix):] for line in raw.splitlines() if line.startswith(prefix)]
    if len(results) != 1:
        raise SetupError("Missing or ambiguous enrollment acknowledgement")
    try:
        value = json.loads(results[0])
        if value["ok"] is not True or type(value["version"]) is not int or value["version"] != 1:
            raise ValueError()
        return uuid_id(value["result"]["host_id"])
    except (ValueError, KeyError, TypeError, PermissionError):
        raise SetupError("Enrollment was not confirmed") from None


def enroll_ssh(connection, command):
    args = connection.args
    interactive_sudo = args.sudo and not args.batch
    data = capture_ssh(connection.command(enrollment=interactive_sudo) + [command],
                       timeout=75 if args.batch else 300, maximum=MAX_RESULT,
                       stage="enrollment", sudo_prompt=interactive_sudo,
                       show_output=args.show_ssh_output)
    return result_id(data)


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


def configure(args, config=CONFIG):
    from rollcall.client.config import load_client_config
    from rollcall.client.host_identity import local_identifiers
    from rollcall.common.auth_protocol import uuid_id
    origin = origin_for(args.repository, args.port)
    safe_directory(config.parent)
    state = config.parent / "client-setup"
    state.mkdir(mode=0o700, exist_ok=True)
    safe_directory(state, private=True)
    lock = os.open(state / "lock", os.O_CREAT | os.O_NOFOLLOW | os.O_RDWR, 0o600)
    with os.fdopen(lock, "rb") as stream, SSHConnection(args) as connection:
        fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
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
                    or not existing.key_path or not existing.ca_file or args.host_id
                    or args.ca_file or args.retry_confirmed):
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
        # An uncertain write must be resolved before any second remote mutation.
        if saved and saved["attempted"] and not saved.get("host_id") and not (
                args.host_id or args.retry_confirmed):
            raise SetupError("Previous enrollment outcome uncertain. Verify repository state, then use --host-id or --retry-confirmed")
        if args.ca_file:
            if not args.ca_sha256 or not re.fullmatch(r"[0-9a-fA-F]{64}", args.ca_sha256):
                raise SetupError("Manual CA requires independently verified --ca-sha256")
            with open(args.ca_file, "rb") as source:
                data = source.read(MAX_CA + 1)
            if hashlib.sha256(data).hexdigest() != args.ca_sha256.lower():
                raise SetupError("Manual CA fingerprint mismatch")
        else:
            if not args.batch:
                print("Retrieving repository CA...")
            data = fetch_ca(connection)
        validate_ca(data)
        digest = hashlib.sha256(data).hexdigest()
        if (saved and digest != saved["ca_sha256"]) or (
                os.path.lexists(ca) and read_private(ca, MAX_CA) != data):
            raise SetupError("Pinned repository CA mismatch; use manual recovery")
        if not os.path.lexists(ca):
            atomic_write(ca, data)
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
        if args.host_id:
            # An operator must have verified exact identity/key binding independently.
            host_id = uuid_id(args.host_id)
            if binding.get("host_id") and host_id != binding["host_id"]:
                raise SetupError("Requested UUID differs from confirmed enrollment")
        elif binding.get("host_id"):
            host_id = uuid_id(binding["host_id"])
        else:
            connection.prepare()
            command = remote_command(derivative, kind, socket.gethostname(), public.canonical_key,
                                     args.sudo, args.batch)
            if not args.batch:
                print("Enrolling host...")
            binding["attempted"] = True
            persist()
            host_id = enroll_ssh(connection, command)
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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", nargs="?", help="Repository DNS hostname (not required for standalone PAM changes)")
    pam = parser.add_mutually_exclusive_group()
    pam.add_argument("--enable-pam", action="store_true", help="Explicitly activate installed PAM integration")
    pam.add_argument("--disable-pam", action="store_true", help="Deactivate installed PAM integration without reenrollment")
    parser.add_argument("--port", type=int, default=8443)
    parser.add_argument("--ssh-user")
    parser.add_argument("--identity-file", type=Path, help="Optional absolute path to an SSH login key")
    parser.add_argument("--sudo", action="store_true", help="Use repository-side sudo instead of direct enrollment")
    parser.add_argument("--batch", action="store_true", help="Require already trusted SSH host key and noninteractive authentication")
    parser.add_argument("--show-ssh-output", action="store_true",
                        help="Show SSH diagnostics and remote enrollment output (for unusual auth prompts)")
    parser.add_argument("--ca-file", type=Path)
    parser.add_argument("--ca-sha256")
    parser.add_argument("--host-id", help="Independently verified existing host UUID (manual recovery)")
    parser.add_argument("--retry-confirmed", action="store_true",
                        help="Operator verified prior uncertain attempt did not enroll a host")
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print("Run rollcall-setup as local root.", file=sys.stderr)
        return 3
    if args.disable_pam and args.repository:
        parser.error("--disable-pam is a standalone operation")
    if not args.repository:
        if not (args.enable_pam or args.disable_pam):
            parser.error("Specify the repository hostname or a standalone PAM operation")
        if (args.ssh_user or args.identity_file or args.sudo or args.batch or args.show_ssh_output
                or args.ca_file or args.ca_sha256 or args.host_id or args.retry_confirmed or args.port != 8443):
            parser.error("Enrollment options require a repository hostname")
    if args.identity_file is not None and not args.identity_file.is_absolute():
        parser.error("--identity-file requires an absolute path")
    if args.batch and args.show_ssh_output:
        parser.error("--show-ssh-output is for interactive setup")
    if bool(args.ca_file) != bool(args.ca_sha256) or (args.host_id and args.retry_confirmed):
        parser.error("Use manual CA file and digest together; choose one recovery method")
    if args.enable_pam and args.repository:
        print("PAM activation requested. Keep an independent root recovery session open.")
    try:
        host_id = configure(args) if args.repository else None
    except SetupError as error:
        print("Setup incomplete: " + str(error), file=sys.stderr)
        return 4
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, EOFError, KeyboardInterrupt):
        print("Setup incomplete. Check SSH, repository authorization, TLS and service status; verify any uncertain enrollment before retry.", file=sys.stderr)
        return 4
    if host_id is not None:
        print("Reporter active (not enabled); confirm inventory at repository. Host UUID: " + host_id)
    if args.enable_pam or args.disable_pam:
        from rollcall.client.pam_setup import configure_pam, PamSetupError
        if args.enable_pam and not args.repository:
            print("Keep an independent root recovery session open while testing PAM.")
        try:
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
