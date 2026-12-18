# SPDX-License-Identifier: AGPL-3.0-only
"""Internal repository value objects. No I/O, authentication or wire format."""

from dataclasses import dataclass
from typing import Optional


@dataclass(frozen=True)
class HostRecord:
    host_id: str
    derived_machine_id: str
    hostname: Optional[str] = None
    fqdn: Optional[str] = None
    enabled: bool = True
    current_boot_id: Optional[str] = None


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


@dataclass(frozen=True)
class SessionOrder:
    position: Position
    disposition: str


@dataclass(frozen=True)
class HostReporting:
    last_report_us: int
    last_complete_inventory_us: Optional[int]


@dataclass(frozen=True)
class AuditEntry:
    action: str
    at_us: int
    actor_username: Optional[str]
    actor_uid: Optional[int]
    reason: Optional[str]
    keys: tuple[SessionKey, ...]
    boot_id: Optional[str] = None
    prior_boot_id: Optional[str] = None


@dataclass(frozen=True)
class TrustedKey:
    credential_ref: str
    public_key: str
    algorithm: str
    kind: str


@dataclass(frozen=True)
class IdentityHold:
    credential_ref: str
    candidate_boot_id: str
    candidate_machine_id: str
    observed_us: int
    reason: str


@dataclass(frozen=True)
class BootApproval:
    credential_ref: str
    boot_id: str
    prior_boot_id: Optional[str]
    approved_us: int
    expires_us: int


@dataclass(frozen=True)
class EnrollmentAuditEntry:
    action: str
    at_us: int
    actor_username: Optional[str]
    actor_uid: Optional[int]
    credential_ref: Optional[str]
    boot_id: Optional[str]
    reason: str
