# SPDX-License-Identifier: AGPL-3.0-only
"""Normalized, shared protocol value types; no repository or host privilege dependency."""
import hashlib
import ipaddress
import json
import re
from dataclasses import asdict, dataclass
from typing import Optional, Tuple

from rollcall.common.auth_protocol import AuthenticationError, UserIdentity, identifier, payload_digest, uid, uuid_id

@dataclass(frozen=True)
class SessionKey:
    host_id: str
    boot_id: str
    session_id: str


@dataclass(frozen=True, order=True)
class Position:
    generation: int
    sequence: int

    def __post_init__(self) -> None:
        for value in (self.generation, self.sequence):
            if type(value) is not int or not 0 <= value <= 2**63 - 1:
                raise ValueError("Observation position must use nonnegative SQLite integers")


@dataclass(frozen=True)
class SessionRecord:
    key: SessionKey
    username: str
    uid: int
    last_verified_us: int
    received_us: int
    state_observed_us: Optional[int] = None
    transition_us: Optional[int] = None
    started_us: Optional[int] = None
    session_type: Optional[str] = None
    login_service: Optional[str] = None
    remote_host: Optional[str] = None
    remote_address: Optional[str] = None
    terminal: Optional[str] = None
    display: Optional[str] = None
    os_state: Optional[str] = None
    idle_hint: Optional[bool] = None
    idle_since_us: Optional[int] = None

    def __post_init__(self) -> None:
        for value in (self.key.host_id, self.key.boot_id, self.key.session_id, self.username):
            if not isinstance(value, str) or not value:
                raise ValueError("Host, boot, session and username must be nonempty strings")
        if type(self.uid) is not int or not 0 <= self.uid <= 4294967294:
            raise ValueError("UID must be a numeric Linux UID")
        if self.idle_hint is not None and type(self.idle_hint) is not bool:
            raise ValueError("Idle hint must be boolean or unknown")
        for value in (self.last_verified_us, self.received_us):
            if type(value) is not int or not -(2**63) <= value <= 2**63 - 1:
                raise ValueError("Verification and receipt timestamps must be integer microseconds")
        for value in (self.state_observed_us, self.transition_us, self.started_us, self.idle_since_us):
            if value is not None and (type(value) is not int or not -(2**63) <= value <= 2**63 - 1):
                raise ValueError("Optional timestamps must be integer microseconds or unknown")


class ReportError(ValueError):
    """Malformed, contradictory or fenced report; no changes committed."""


def _text(value, *, limit=1024, optional=False, nonempty=True):
    if value is None and optional:
        return
    if not isinstance(value, str) or (nonempty and not value.strip()):
        raise ReportError("Invalid text field")
    try:
        valid = len(value.encode("utf-8")) <= limit
    except UnicodeError:
        valid = False
    if not valid or any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ReportError("Invalid text field")


def _timestamp(value, *, optional=False):
    if value is None and optional:
        return
    if type(value) is not int or not -(2**63) <= value <= 2**63 - 1:
        raise ReportError("Invalid timestamp")


def _uid(value):
    if type(value) is not int or not 0 <= value <= 4294967294:
        raise ReportError("Invalid UID")


@dataclass(frozen=True)
class SessionObservation:
    session_id: str
    username: str
    uid: int
    last_verified_us: int
    state_observed_us: int
    transition_us: Optional[int] = None
    started_us: Optional[int] = None
    session_type: Optional[str] = None
    login_service: Optional[str] = None
    remote_host: Optional[str] = None
    remote_address: Optional[str] = None
    terminal: Optional[str] = None
    display: Optional[str] = None
    os_state: Optional[str] = None
    idle_hint: Optional[bool] = None
    idle_since_us: Optional[int] = None

    def __post_init__(self):
        _text(self.session_id, limit=256)
        _text(self.username, limit=256)
        _uid(self.uid)
        _timestamp(self.last_verified_us)
        _timestamp(self.state_observed_us)
        for value in (self.transition_us, self.started_us, self.idle_since_us):
            _timestamp(value, optional=True)
        for value in (self.session_type, self.login_service, self.remote_host,
                      self.remote_address, self.terminal, self.display, self.os_state):
            _text(value, optional=True, nonempty=False)
        if self.idle_hint is not None and type(self.idle_hint) is not bool:
            raise ReportError("Invalid idle hint")

    def to_record(self, host_id: str, boot_id: str, received_us: int) -> SessionRecord:
        fields = asdict(self)
        fields.pop("session_id")
        return SessionRecord(SessionKey(host_id, boot_id, self.session_id),
                             received_us=received_us, **fields)


@dataclass(frozen=True)
class Report:
    """Normalized internal full observations, following the Phase 3 report contract."""

    host_id: str
    boot_id: str
    position: Position
    kind: str
    sessions: Tuple[SessionObservation, ...] = ()
    complete: Optional[bool] = None
    termination_id: Optional[str] = None
    verified_absence: bool = False

    def validate(self, max_sessions: int) -> None:
        _text(self.host_id)
        _text(self.boot_id)
        if type(self.position) is not Position or self.position.sequence < 1 or self.position.generation < 1:
            raise ReportError("Invalid reporting position")
        if (type(self.sessions) is not tuple or len(self.sessions) > max_sessions
                or any(type(item) is not SessionObservation for item in self.sessions)):
            raise ReportError("Invalid or oversized session collection")
        if len({item.session_id for item in self.sessions}) != len(self.sessions):
            raise ReportError("Duplicate session IDs in one report")
        if type(self.verified_absence) is not bool:
            raise ReportError("Invalid absence flag")
        if self.kind in ("established", "changed"):
            if (len(self.sessions) != 1 or self.complete is not None
                    or self.termination_id is not None or self.verified_absence):
                raise ReportError("Invalid positive event")
        elif self.kind == "terminated":
            _text(self.termination_id, limit=256)
            if self.sessions or self.complete is not None or not self.verified_absence:
                raise ReportError("Termination requires verified OS absence")
        elif self.kind == "inventory":
            if (type(self.complete) is not bool or self.termination_id is not None
                    or self.verified_absence):
                raise ReportError("Inventory must explicitly indicate completeness")
        else:
            raise ReportError("Unknown report kind")

    def digest(self) -> str:
        content = asdict(self)
        # Inventory order is not meaningful; retries may serialize the same set differently.
        content["sessions"] = sorted(content["sessions"], key=lambda row: row["session_id"])
        return hashlib.sha256(json.dumps(content, sort_keys=True, separators=(",", ":"),
                                         ensure_ascii=True).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class HostAttributes:
    hostname: Optional[str] = None
    fqdn: Optional[str] = None
    addresses: Tuple[Tuple[str, str], ...] = ()

    def __post_init__(self):
        for value in (self.hostname, self.fqdn):
            if value is not None:
                identifier(value, maximum=256)
        if type(self.addresses) is not tuple or len(self.addresses) > 128:
            raise AuthenticationError("Invalid host address list")
        for pair in self.addresses:
            if type(pair) is not tuple or len(pair) != 2:
                raise AuthenticationError("Invalid host address")
            kind, address = pair
            identifier(address, maximum=128)
            try:
                if kind == "ip":
                    ipaddress.ip_address(address)
                elif kind != "mac" or re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", address) is None:
                    raise ValueError
            except ValueError:
                raise AuthenticationError("Invalid host address") from None

    def digest(self):
        fields = asdict(self)
        fields["addresses"] = sorted(set(self.addresses))
        return payload_digest(fields)


MAX_AGE_SECONDS = (2**63 - 1) // 1_000_000


@dataclass(frozen=True)
class QuerySpec:
    all_sessions: bool = False
    host_id: Optional[str] = None
    username: Optional[str] = None
    uid: Optional[int] = None
    view: str = "sessions"
    host_name: Optional[str] = None
    min_age_seconds: Optional[int] = None

    def __post_init__(self):
        if type(self.all_sessions) is not bool:
            raise AuthenticationError("Invalid query scope")
        if self.view not in ("sessions", "list", "hosts", "status"):
            raise AuthenticationError("Invalid query view")
        if self.min_age_seconds is not None:
            if (self.view != "list" or type(self.min_age_seconds) is not int
                    or not 0 <= self.min_age_seconds <= MAX_AGE_SECONDS):
                raise AuthenticationError("Invalid minimum session age")
        if self.host_name is not None:
            identifier(self.host_name, maximum=256)
            if self.host_id is not None:
                raise AuthenticationError("Conflicting host filters")
        if self.host_id is not None:
            uuid_id(self.host_id)
        if self.username is not None:
            identifier(self.username, maximum=256)
        if self.uid is not None:
            uid(self.uid)

    def wire_fields(self):
        data = asdict(self)
        # Preserve the exact pre-filter v1 shape when no minimum is requested.
        if self.min_age_seconds is None:
            data.pop("min_age_seconds")
        return data


@dataclass(frozen=True)
class AttestedQuery:
    identity: UserIdentity
    query: QuerySpec = QuerySpec()

    def __post_init__(self):
        if type(self.identity) is not UserIdentity or type(self.query) is not QuerySpec:
            raise AuthenticationError("Invalid attested query")

    def digest(self):
        data = asdict(self)
        data["query"] = self.query.wire_fields()
        # Retain the Phase 4/5 digest for legacy session-only requests.
        if self.query.view == "sessions" and self.query.host_name is None:
            data["query"].pop("view")
            data["query"].pop("host_name")
        return payload_digest(data)
