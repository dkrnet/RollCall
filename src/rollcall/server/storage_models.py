# SPDX-License-Identifier: AGPL-3.0-only
"""Internal repository value objects. No I/O, authentication or wire format."""

from dataclasses import dataclass
from typing import Optional

from rollcall.common.models import Position, SessionKey, SessionRecord


@dataclass(frozen=True)
class HostRecord:
    host_id: str
    derived_machine_id: str
    hostname: Optional[str] = None
    fqdn: Optional[str] = None
    enabled: bool = True
    current_boot_id: Optional[str] = None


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
