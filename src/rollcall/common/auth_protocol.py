# SPDX-License-Identifier: AGPL-3.0-only
"""Internal versioned, domain-separated host-signature contract."""

import hashlib
import hmac
import json
import re
import uuid
from dataclasses import asdict, dataclass

DOMAIN = b"RollCall host request signature v1\x00"
MACHINE_DOMAIN = b"org.rollcall.machine-id.v1"
PURPOSES = frozenset(("report", "generation", "read", "attributes"))


class AuthenticationError(PermissionError):
    """A protected operation lacks valid authority."""


def identifier(value, *, maximum=1024):
    if (type(value) is not str or not value.strip() or len(value) > maximum
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise AuthenticationError("Invalid identity or request field")
    try:
        if len(value.encode("utf-8")) > maximum:
            raise AuthenticationError("Invalid identity or request field")
    except UnicodeError:
        raise AuthenticationError("Invalid identity or request field") from None
    return value


def uid(value):
    if type(value) is not int or not 0 <= value <= 4294967294:
        raise AuthenticationError("Invalid numeric user identity")
    return value


def uuid_id(value):
    try:
        if type(value) is not str or str(uuid.UUID(value)) != value:
            raise ValueError
    except (ValueError, TypeError, AttributeError):
        raise AuthenticationError("Invalid host or boot identifier") from None
    return value


def hex_digest(value):
    if type(value) is not str or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise AuthenticationError("Invalid digest")
    return value


def fingerprint(value):
    if type(value) is not str or re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", value) is None:
        raise AuthenticationError("Invalid credential reference")
    return value


def machine_derivative(machine_id: str) -> str:
    """Application-specific HMAC; never transmit the raw Linux machine ID."""
    if type(machine_id) is not str or re.fullmatch(r"[0-9a-f]{32}", machine_id) is None or machine_id == "0" * 32:
        raise AuthenticationError("Invalid local machine identity")
    return hmac.new(bytes.fromhex(machine_id), MACHINE_DOMAIN, hashlib.sha256).hexdigest()


def canonical(value) -> bytes:
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
                      allow_nan=False).encode("ascii")


def payload_digest(value) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


@dataclass(frozen=True)
class UserIdentity:
    username: str
    uid: int

    def __post_init__(self):
        identifier(self.username, maximum=256)
        uid(self.uid)


@dataclass(frozen=True)
class RequestClaim:
    host_id: str
    credential_ref: str
    derived_machine_id: str
    boot_id: str
    purpose: str
    body_digest: str

    def __post_init__(self):
        uuid_id(self.host_id)
        fingerprint(self.credential_ref)
        hex_digest(self.derived_machine_id)
        uuid_id(self.boot_id)
        if type(self.purpose) is not str or self.purpose not in PURPOSES:
            raise AuthenticationError("Unknown request purpose")
        hex_digest(self.body_digest)


@dataclass(frozen=True)
class Challenge:
    audience: str
    epoch: str
    nonce: str
    claim: RequestClaim

    def __post_init__(self):
        identifier(self.audience, maximum=512)
        hex_digest(self.epoch)
        hex_digest(self.nonce)
        if type(self.claim) is not RequestClaim:
            raise AuthenticationError("Invalid challenge claim")

    def signing_bytes(self) -> bytes:
        return DOMAIN + canonical(asdict(self))


GENERATION_DIGEST = payload_digest({"action": "open_generation"})
