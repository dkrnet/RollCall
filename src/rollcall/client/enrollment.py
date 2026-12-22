# SPDX-License-Identifier: AGPL-3.0-only
"""Bounded HTTPS enrollment; password is sent only after verified TLS."""
import http.client
import signal
import ssl
import subprocess
import sys

from rollcall.client.https import _alarm, _post
from rollcall.common import wire
from rollcall.common.worker import worker_command


def enroll(origin, ca, body):
    request = {"origin": origin, "ca_file": str(ca), "body": body}
    try:
        child = subprocess.run(worker_command("rollcall.client.enrollment"),
                               input=wire.encode(request, maximum=32768),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=15, check=True)
        return wire.result_of(wire.decode(child.stdout, maximum=wire.MAX_FRAME))
    except (TimeoutError, subprocess.TimeoutExpired):
        raise wire.RemoteError(408) from None
    except (OSError, subprocess.SubprocessError, wire.WireError):
        raise wire.RemoteError(503) from None


def main():
    signal.signal(signal.SIGALRM, _alarm)
    try:
        request = wire.object_fields(wire.decode(sys.stdin.buffer.read(32769), maximum=32768),
                                     ("origin", "ca_file", "body"))
        context = ssl.create_default_context(cafile=request["ca_file"])
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        result = _post(request["origin"], "/v1/enrollments", request["body"], context=context,
                       deadline=wire.Deadline(12), connection_timeout=5)
        response = {"status": 200, "body": wire.success(result)}
    except wire.RemoteError as exc:
        status = exc.status if exc.status in wire.ERRORS else 503
        response = {"status": status, "body": wire.error(status)}
    except TimeoutError:
        response = {"status": 408, "body": wire.error(408)}
    except (ValueError, OSError, http.client.HTTPException):
        response = {"status": 503, "body": wire.error(503)}
    sys.stdout.buffer.write(wire.encode(response, maximum=wire.MAX_FRAME))


if __name__ == "__main__":
    main()
