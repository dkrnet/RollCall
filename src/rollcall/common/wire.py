# SPDX-License-Identifier: AGPL-3.0-only
"""Version-1 wire schema and bounded local framing, shared by both RPMs."""

import base64
import binascii
import json
import math
import socket
import struct
import time
from dataclasses import asdict, fields
from urllib.parse import urlsplit

from rollcall.common.auth_protocol import Challenge, RequestClaim, UserIdentity, canonical, hex_digest
from rollcall.common.models import AttestedQuery, HostAttributes, Position, QuerySpec, Report, SessionObservation

MAX_BODY = 8 * 1024 * 1024
MAX_FRAME = MAX_BODY + 4096  # only small IPC envelope overhead
MAX_SESSIONS = 10000
MAX_SIGNATURE = 16384
NETWORK_ROUTES = {
    "/v1/challenges": None,
    "/v1/generations": "generation",
    "/v1/reports": "report",
    "/v1/queries": "read",
    "/v1/attributes": "attributes",
    "/v1/enrollments": "enrollment",
}
STATUS = {
    200: "OK", 400: "Bad Request", 403: "Forbidden", 404: "Not Found",
    405: "Method Not Allowed", 408: "Request Timeout", 409: "Conflict", 413: "Payload Too Large",
    415: "Unsupported Media Type", 429: "Too Many Requests", 500: "Internal Server Error", 503: "Service Unavailable",
}
ERRORS = {
    400: "invalid_request", 403: "not_authorized", 404: "not_found",
    405: "method_not_allowed", 408: "deadline_exceeded", 409: "ambiguous_host", 413: "limit_exceeded",
    415: "unsupported_media_type", 429: "rate_limited", 500: "internal_error", 503: "unavailable",
}


class WireError(ValueError):
    pass


class LimitExceeded(WireError):
    pass


class DeadlineExceeded(TimeoutError):
    pass


class RemoteError(RuntimeError):
    """An explicit error is never a successful empty result."""

    def __init__(self, status):
        self.status = status
        self.code = ERRORS.get(status, "unavailable")
        super().__init__(self.code)


def success(value):
    return {"ok": True, "result": value}


def error(status):
    return {"ok": False, "error": {"code": ERRORS[status]}}


def object_fields(value, required):
    if type(value) is not dict or set(value) != set(required):
        raise WireError("Unexpected or missing fields")
    return value


def construct(cls, value):
    return cls(**object_fields(value, (field.name for field in fields(cls))))


def _pairs(pairs):
    result = {}
    for k, v in pairs:
        if k in result:
            raise WireError("Duplicate JSON field")
        result[k] = v
    return result


def _integer(value):
    if len(value) > 20:
        raise WireError("Oversized integer")
    return int(value)


def _invalid_number(value):
    raise WireError("Unsupported JSON number")


def decode(data, *, maximum=MAX_BODY):
    if len(data) > maximum:
        raise LimitExceeded("Body limit")
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_pairs,
                          parse_int=_integer, parse_float=_invalid_number,
                          parse_constant=_invalid_number)
    except (UnicodeError, ValueError, RecursionError):
        raise WireError("Invalid JSON") from None


def encode(value, *, maximum=MAX_BODY):
    try:
        data = canonical(value)
    except (TypeError, ValueError, RecursionError):
        raise WireError("Cannot encode JSON") from None
    if len(data) > maximum:
        raise LimitExceeded("Body limit")
    return data


def report(value):
    data = dict(object_fields(value, (field.name for field in fields(Report))))
    if type(data["sessions"]) is not list:
        raise WireError("Invalid inventory")
    if len(data["sessions"]) > MAX_SESSIONS:
        raise LimitExceeded("Inventory row limit")
    data["sessions"] = tuple(construct(SessionObservation, item) for item in data["sessions"])
    data["position"] = construct(Position, data["position"])
    result = Report(**data)
    result.validate(MAX_SESSIONS)
    return result


def query(value):
    if type(value) is dict and set(value) == {"all_sessions", "host_id", "username", "uid"}:
        return QuerySpec(**value)  # legacy v1 query, legacy signed digest
    if type(value) is dict and set(value) == {"all_sessions", "host_id", "username", "uid", "view", "host_name"}:
        return QuerySpec(**value)  # pre-age-filter v1 query
    return construct(QuerySpec, value)


def attested_query(value):
    data = object_fields(value, ("identity", "query"))
    return AttestedQuery(construct(UserIdentity, data["identity"]), query(data["query"]))


def attributes(value):
    data = dict(object_fields(value, ("hostname", "fqdn", "addresses")))
    addresses = data["addresses"]
    if type(addresses) is not list or len(addresses) > 128:
        raise WireError("Invalid address list")
    if any(type(pair) is not list or len(pair) != 2 for pair in addresses):
        raise WireError("Invalid address")
    data["addresses"] = tuple(tuple(pair) for pair in addresses)
    return HostAttributes(**data)


def challenge(value):
    data = dict(object_fields(value, ("audience", "epoch", "nonce", "claim")))
    data["claim"] = construct(RequestClaim, data["claim"])
    return Challenge(**data)


def proof(value):
    data = object_fields(value, ("nonce", "signature", "body"))
    hex_digest(data["nonce"])
    signature = data["signature"]
    if type(signature) is not str or not 1 <= len(signature) <= MAX_SIGNATURE:
        raise WireError("Invalid signature encoding")
    try:
        raw = base64.b64decode(signature, validate=True)
        if not raw or base64.b64encode(raw).decode("ascii") != signature:
            raise ValueError
    except (ValueError, binascii.Error):
        raise WireError("Invalid signature encoding") from None
    return data["nonce"], raw, data["body"]


def proof_body(nonce, signature, body):
    return {"nonce": nonce, "signature": base64.b64encode(signature).decode("ascii"), "body": body}


def https_origin(value):
    """One explicit canonical HTTPS origin; no path, credentials, redirects or fragments."""
    if type(value) is not str or len(value) > 512 or not value.isascii() or any(c.isspace() for c in value):
        raise WireError("Invalid HTTPS origin")
    try:
        url = urlsplit(value)
        port = url.port
        if (url.scheme != "https" or not url.hostname or url.username is not None
                or url.password is not None or url.path or url.query or url.fragment):
            raise ValueError
        host = url.hostname
        canonical_host = "[" + host + "]" if ":" in host else host
        expected = "https://" + canonical_host + (":" + str(port) if port else "")
        if value != expected or port == 0:
            raise ValueError
        return host, port or 443
    except (ValueError, TypeError):
        raise WireError("Invalid HTTPS origin") from None


class Deadline:
    def __init__(self, seconds):
        if type(seconds) not in (int, float) or not math.isfinite(seconds) or not 0 < seconds <= 60:
            raise ValueError("Invalid transport deadline")
        self.end = time.monotonic() + seconds

    def remaining(self):
        remaining = self.end - time.monotonic()
        if remaining <= 0:
            raise DeadlineExceeded("Deadline expired")
        return remaining


def _read_exact(connection, count, deadline):
    data = bytearray()
    while len(data) < count:
        connection.settimeout(deadline.remaining())
        try:
            block = connection.recv(min(65536, count - len(data)))
        except socket.timeout:
            # REGRESSION GUARD: Python 3.9 socket.timeout is not TimeoutError.
            raise DeadlineExceeded("Frame read deadline") from None
        if not block:
            raise WireError("Truncated frame")
        data.extend(block)
    deadline.remaining()
    return bytes(data)


def receive_frame(connection, deadline, *, maximum=MAX_FRAME):
    count, = struct.unpack("!I", _read_exact(connection, 4, deadline))
    if not 0 < count <= maximum:
        raise LimitExceeded("Frame limit")
    return decode(_read_exact(connection, count, deadline), maximum=maximum)


def send_frame(connection, value, deadline, *, maximum=MAX_FRAME):
    data = encode(value, maximum=maximum)
    connection.settimeout(deadline.remaining())
    # Python sendall applies timeout to the entire send, not each chunk.
    try:
        connection.sendall(struct.pack("!I", len(data)) + data)
    except socket.timeout:
        raise DeadlineExceeded("Frame write deadline") from None
    deadline.remaining()


def unpack_response(response):
    object_fields(response, ("status", "body"))
    status = response["status"]
    if type(status) is not int or status not in STATUS:
        raise WireError("Invalid response status")
    body = response["body"]
    if status == 200:
        object_fields(body, ("ok", "result"))
        if body["ok"] is not True:
            raise WireError("Invalid success response")
    elif body != error(status):
        raise WireError("Invalid error response")
    return status, body


def result_of(response):
    status, body = unpack_response(response)
    if status != 200:
        raise RemoteError(status)
    return body["result"]


def normalized(value):
    """Canonical JSON-compatible value for a normalized dataclass."""
    if type(value) is QuerySpec:
        data = value.wire_fields()
    elif type(value) is AttestedQuery:
        data = asdict(value)
        data["query"] = value.query.wire_fields()
    else:
        data = asdict(value)
    return decode(encode(data))
