# SPDX-License-Identifier: AGPL-3.0-only
"""Trusted host-helper HTTPS client. No server imports and no unrestricted signing IPC."""
import http.client
import signal
import socket
import ssl
import subprocess
import sys
from dataclasses import asdict
from pathlib import Path

from rollcall.common import wire
from rollcall.common.worker import worker_command
from rollcall.common.auth_protocol import AuthenticationError, RequestClaim, GENERATION_DIGEST
from rollcall.common.host_keys import CryptoPolicy, HostSigner


def _post(origin, route, body, *, context, deadline, connection_timeout):
    host, port = wire.https_origin(origin)
    if route not in wire.NETWORK_ROUTES:
        raise wire.WireError("Invalid endpoint")
    data = wire.encode(body)
    connection = http.client.HTTPSConnection(host, port, context=context,
                                            timeout=min(connection_timeout, deadline.remaining()))
    try:
        # Independent connection budget (including DNS and TLS) inside the child.
        # Parent also bounds the whole child, including resolver stalls.
        signal.setitimer(signal.ITIMER_REAL, min(connection_timeout, deadline.remaining()))
        try:
            connection.connect()
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
        connection.sock.settimeout(deadline.remaining())
        connection.request("POST", route, body=data,
                           headers={"Content-Type": "application/json", "Accept": "application/json",
                                    "Connection": "close"})
        response = connection.getresponse()
        if response.status not in wire.STATUS or response.getheader("Content-Type") != "application/json":
            raise wire.RemoteError(503)
        lengths = response.headers.get_all("Content-Length", [])
        if (len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdecimal()
                or len(lengths[0]) > 16 or response.getheader("Transfer-Encoding") is not None):
            raise wire.WireError("Invalid response framing")
        size = int(lengths[0])
        if not 0 < size <= wire.MAX_BODY:
            raise wire.LimitExceeded("Response limit")
        raw = response.read(size)
        if len(raw) != size:
            raise wire.WireError("Truncated response")
        deadline.remaining()
        return wire.result_of({"status": response.status, "body": wire.decode(raw)})
    except socket.timeout:
        # Python 3.9 distinguishes socket.timeout from built-in TimeoutError.
        raise wire.DeadlineExceeded("HTTPS socket deadline") from None
    finally:
        connection.close()


def _perform(request, deadline):
    wire.object_fields(request, ("origin", "ca_file", "key_path", "host_id", "boot_id",
                                 "machine_derivative", "purpose", "body", "connection_ms"))
    origin, purpose, body = request["origin"], request["purpose"], request["body"]
    wire.https_origin(origin)
    if type(request["connection_ms"]) is not int or not 1 <= request["connection_ms"] <= 60000:
        raise wire.WireError("Invalid connection timeout")
    if purpose == "generation":
        if body != {"action": "open_generation"}:
            raise wire.WireError("Invalid generation intent")
        digest = GENERATION_DIGEST
    elif purpose == "report":
        report = wire.report(body)
        if (report.host_id, report.boot_id) != (request["host_id"], request["boot_id"]):
            raise AuthenticationError("Invalid report scope")
        digest = report.digest()
    elif purpose == "read":
        digest = wire.attested_query(body).digest()
    elif purpose == "attributes":
        digest = wire.attributes(body).digest()
    else:
        raise wire.WireError("Invalid request intent")
    signer = HostSigner.from_private_file(Path(request["key_path"]), CryptoPolicy.system())
    claim = RequestClaim(request["host_id"], signer.public.credential_ref, request["machine_derivative"],
                         request["boot_id"], purpose, digest)
    context = ssl.create_default_context(cafile=request["ca_file"])
    if context.minimum_version < ssl.TLSVersion.TLSv1_2:
        context.minimum_version = ssl.TLSVersion.TLSv1_2
    # No client option disables either verification check.
    if not context.check_hostname or context.verify_mode != ssl.CERT_REQUIRED:
        raise AuthenticationError("TLS verification required")
    kwargs = {"context": context, "deadline": deadline, "connection_timeout": request["connection_ms"] / 1000}
    issued = wire.challenge(_post(origin, "/v1/challenges", asdict(claim), **kwargs))
    signature = signer.sign(issued, expected=claim, audience=origin)
    route = next(path for path, intent in wire.NETWORK_ROUTES.items() if intent == purpose)
    return _post(origin, route, wire.proof_body(issued.nonce, signature, body), **kwargs)


def authenticated_call(*, origin, key_path, host_id, boot_id, machine_derivative, purpose, body,
                       ca_file=None, connection_timeout=2, timeout=5):
    """Call from trusted privileged helper only; one attempt within a total deadline.

    No transparent retries or arbitrary-data signing endpoint. Report callers may
    retry exact normalized reports with fresh proof, or recover with a new generation
    and authoritative inventory. Never blindly retry local administrative writes.
    """
    deadline = wire.Deadline(timeout)
    wire.Deadline(connection_timeout)
    if connection_timeout > timeout:
        raise ValueError("Connection timeout exceeds total timeout")
    request = {"origin": origin, "ca_file": str(ca_file) if ca_file else None, "key_path": str(key_path),
               "host_id": host_id, "boot_id": boot_id, "machine_derivative": machine_derivative,
               "purpose": purpose, "body": body, "connection_ms": int(connection_timeout * 1000)}
    # Worker bounds entire exchange, even if DNS, TLS, a slow response or local key I/O stalls.
    try:
        child = subprocess.run(worker_command("rollcall.client.https"),
                               input=wire.encode(request, maximum=wire.MAX_FRAME),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=deadline.remaining(), check=True)
        deadline.remaining()
        return wire.result_of(wire.decode(child.stdout, maximum=wire.MAX_FRAME))
    except (TimeoutError, subprocess.TimeoutExpired):
        raise wire.RemoteError(408) from None
    except (OSError, subprocess.SubprocessError, wire.WireError):
        raise wire.RemoteError(503) from None


def _alarm(_signum, _frame):
    raise wire.DeadlineExceeded("Connection deadline")


def main():
    signal.signal(signal.SIGALRM, _alarm)
    try:
        request = wire.decode(sys.stdin.buffer.read(wire.MAX_FRAME + 1), maximum=wire.MAX_FRAME)
        result = _perform(request, wire.Deadline(60))
        response = {"status": 200, "body": wire.success(result)}
    except wire.RemoteError as exc:
        status = exc.status if exc.status in wire.ERRORS else 503
        response = {"status": status, "body": wire.error(status)}
    except (TimeoutError, subprocess.TimeoutExpired):
        response = {"status": 408, "body": wire.error(408)}
    except (AuthenticationError, ssl.SSLError):
        response = {"status": 403, "body": wire.error(403)}
    except (ValueError, OSError, http.client.HTTPException):
        response = {"status": 503, "body": wire.error(503)}
    sys.stdout.buffer.write(wire.encode(response, maximum=wire.MAX_FRAME))


if __name__ == "__main__":
    main()
