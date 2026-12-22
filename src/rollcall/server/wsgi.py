# SPDX-License-Identifier: AGPL-3.0-only
"""Apache mod_wsgi adapter. No authority, SQLite, signing keys or local admin routing."""
from rollcall.common import wire
from rollcall.common.auth_protocol import AuthenticationError, uid
from rollcall.common.ipc import exchange


def create_application(proxy_socket, *, listener_uid, timeout=5):
    uid(listener_uid)
    wire.Deadline(timeout)

    def application(environ, start_response):
        status = 503
        body = wire.error(status)
        try:
            deadline = wire.Deadline(timeout)
            # Use the server-controlled WSGI scheme, never a caller's forwarding header.
            if environ.get("wsgi.url_scheme") != "https":
                status = 403
            elif environ.get("PATH_INFO") not in wire.NETWORK_ROUTES or environ.get("QUERY_STRING"):
                status = 404
            elif environ.get("REQUEST_METHOD") != "POST":
                status = 405
            elif environ.get("CONTENT_TYPE") != "application/json":
                status = 415
            else:
                length = environ.get("CONTENT_LENGTH", "")
                if type(length) is not str or not length.isascii() or not length.isdecimal() or len(length) > 16:
                    raise wire.WireError("Content length required")
                count = int(length)
                limit = 32768 if environ["PATH_INFO"] == "/v1/enrollments" else wire.MAX_BODY
                if not 0 < count <= limit:
                    raise wire.LimitExceeded("Body limit")
                # Apache bounds incoming body time/rate; WSGI must not read unbounded input.
                raw = environ["wsgi.input"].read(count)
                if len(raw) != count:
                    raise wire.WireError("Incomplete body")
                payload = wire.decode(raw)
                try:
                    status, body = exchange(proxy_socket, {"route": environ["PATH_INFO"], "body": payload},
                                            listener_uid=listener_uid, deadline=deadline)
                except wire.WireError:
                    status = 503
            if status != 200:
                body = wire.error(status)
            data = wire.encode(body)
        except wire.LimitExceeded:
            status = 413
        except (ValueError, TypeError, KeyError):
            status = 400
        except TimeoutError:
            status = 408
        except (OSError, AuthenticationError):
            status = 503
        if status != 200:
            data = wire.encode(wire.error(status))
        headers = [("Content-Type", "application/json"), ("Content-Length", str(len(data))),
                   ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff")]
        if status == 405:
            headers.append(("Allow", "POST"))
        start_response(str(status) + " " + wire.STATUS[status], headers)
        return [data]

    return application
