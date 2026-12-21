# SPDX-License-Identifier: AGPL-3.0-only
"""Local read-only logind collection, supervised worker and diagnostic CLI.

For diagnostics: python -m rollcall.client.discovery [--watch SECONDS] [--details] [--changes-only] [--table] [--no-anonymize]
No repository connection, PAM change, login manipulation or persistent inventory.
"""
import argparse
import ipaddress
import json
import math
import os
import re
import subprocess
import sys
import time
from collections import Counter
from dataclasses import dataclass, fields
from typing import Optional, Tuple

from rollcall.client.diagnostic_format import render_table
from rollcall.client.diagnostic_privacy import DiagnosticAliases, LocalDiagnosticValues, PrivacyLimit
from rollcall.client.sd_bus import BusError, ListedSession, LogindBus, MAX_SESSIONS
from rollcall.common import wire
from rollcall.common.worker import worker_command
from rollcall.common.models import SessionObservation

REASONS = frozenset(("unavailable", "deadline", "inconsistent", "property_failure", "limit"))
MAX_TIMEOUT = 60
MAX_WATCH = 3600
SIGNALS = frozenset(("session_new", "session_removed", "property_changed", "source_changed"))


@dataclass(frozen=True)
class DiscoveredSession:
    observation: SessionObservation
    session_class: Optional[str] = None
    seat: Optional[str] = None
    remote: Optional[bool] = None
    leader: Optional[int] = None


@dataclass(frozen=True)
class Inventory:
    complete: bool
    sessions: Tuple[DiscoveredSession, ...] = ()
    failure: Optional[str] = None
    epoch: Optional[Tuple[str, str]] = None
    triggered: bool = False
    signals: Tuple[str, ...] = ()

    def __post_init__(self):
        if (type(self.complete) is not bool or type(self.triggered) is not bool
                or type(self.signals) is not tuple or len(self.signals) > len(SIGNALS)
                or any(type(kind) is not str or kind not in SIGNALS for kind in self.signals)
                or len(set(self.signals)) != len(self.signals)
                or type(self.sessions) is not tuple or len(self.sessions) > MAX_SESSIONS
                or any(type(row) is not DiscoveredSession for row in self.sessions)
                or len({row.observation.session_id for row in self.sessions}) != len(self.sessions)
                or (self.complete and (self.failure is not None or self.epoch is None))
                or (not self.complete and self.failure not in REASONS)):
            raise ValueError("Invalid inventory")
        if self.epoch is not None and (type(self.epoch) is not tuple or len(self.epoch) != 2
                or not all(type(value) is str for value in self.epoch)
                or not re.fullmatch(r"[0-9a-f]{32}", self.epoch[0])
                or not re.fullmatch(r":[0-9]+\.[0-9]+", self.epoch[1])):
            raise ValueError("Invalid source epoch")

    @property
    def observations(self):
        return tuple(row.observation for row in self.sessions)


@dataclass(frozen=True)
class DiscoveryEvent:
    kind: str
    session_id: str
    observation: Optional[SessionObservation] = None
    verified_absence: bool = False


@dataclass(frozen=True)
class Changes:
    events: Tuple[DiscoveryEvent, ...] = ()
    reliable: bool = False


def _optional_text(value):
    if value is None or value == "":
        return None
    if (type(value) is not str or len(value.encode("utf-8")) > 1024
            or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise ValueError("Invalid session text")
    return value


def _timestamp(value):
    # logind returns 0 for an unavailable timestamp; don't fabricate epoch time.
    if value is None or (type(value) is int and value == 0):
        return None
    if type(value) is not int or not 0 < value <= 2**63 - 1:
        raise ValueError("Invalid logind timestamp")
    return value


def _boolean(value):
    if value is not None and type(value) is not bool:
        raise ValueError("Invalid logind boolean")
    return value


def _leader(value):
    if value is None or (type(value) is int and value == 0):
        return None
    if type(value) is not int or not 0 < value <= 2**32 - 1:
        raise ValueError("Invalid logind leader")
    return value


def normalize(row: ListedSession, properties, observed_us: int):
    """Map only source-established values. No NSS, environment or DNS inference."""
    owner = properties.get("User")
    if (properties.get("Id") != row.session_id or properties.get("Name") != row.username
            or type(owner) is not tuple or len(owner) != 2 or type(owner[0]) is not int
            or owner[0] != row.uid):
        raise ValueError("Session identity changed during discovery")
    remote_host = _optional_text(properties.get("RemoteHost"))
    remote_address = None
    if remote_host is not None:
        try:
            ipaddress.ip_address(remote_host)
            remote_address = remote_host
        except ValueError:
            pass
    observation = SessionObservation(
        session_id=row.session_id, username=row.username, uid=row.uid,
        last_verified_us=observed_us, state_observed_us=observed_us,
        # State is sampled, not an OS-reported transition timestamp.
        transition_us=None, started_us=_timestamp(properties.get("Timestamp")),
        session_type=_optional_text(properties.get("Type")), login_service=_optional_text(properties.get("Service")),
        remote_host=remote_host, remote_address=remote_address,
        terminal=_optional_text(properties.get("TTY")), display=_optional_text(properties.get("Display")),
        os_state=_optional_text(properties.get("State")), idle_hint=_boolean(properties.get("IdleHint")),
        idle_since_us=_timestamp(properties.get("IdleSinceHint")),
    )
    return DiscoveredSession(observation, _optional_text(properties.get("Class")), _optional_text(row.seat),
                             _boolean(properties.get("Remote")), _leader(properties.get("Leader")))


def _list_map(rows):
    if len(rows) > MAX_SESSIONS:
        raise ValueError("Inventory limit")
    result = {row.session_id: row for row in rows}
    if len(result) != len(rows) or len({row.path for row in rows}) != len(rows):
        raise ValueError("Ambiguous session IDs")
    return result


def collect(bus, deadline, *, wait=0, clock=lambda: time.time_ns() // 1000):
    """Single serialized capture. Verify the source epoch and membership twice.

    Successful per-row observations may be preserved in an incomplete inventory;
    never derive removal or absence from it. Source change discards all rows.
    """
    sessions = []
    epoch = None
    triggered = False
    failed_properties = False
    try:
        if wait:
            triggered = bus.wait_for_change(wait)
        bus.drain()
        change_count = bus.changes
        source_count = bus.source_changes
        epoch = bus.epoch()
        first = _list_map(bus.list_sessions(epoch[1]))
        # Retain ListSessions enumeration order (as loginctl does) to
        # simplify side-by-side diagnostics. Membership comparison is
        # order-independent, and event candidates remain ID-correlated.
        for row in first.values():
            deadline.remaining()
            try:
                properties = bus.properties(epoch[1], row.path)
                sessions.append(normalize(row, properties, clock()))
            except (ValueError, TypeError, AttributeError, BusError):
                failed_properties = True
        second = _list_map(bus.list_sessions(epoch[1]))
        end_epoch = bus.epoch()
        bus.drain()
        deadline.remaining()
        if epoch != end_epoch or bus.source_changes != source_count:
            return Inventory(False, failure="inconsistent", triggered=triggered)
        if first != second or bus.changes != change_count:
            # REGRESSION GUARD: a raced capture is not even positive proof for
            # an ID that may have disappeared or been recycled during collection.
            return Inventory(False, failure="inconsistent", epoch=epoch, triggered=triggered)
        if failed_properties:
            return Inventory(False, tuple(sessions), "property_failure", epoch, triggered)
        return Inventory(True, tuple(sessions), epoch=epoch, triggered=triggered)
    except TimeoutError:
        return Inventory(False, failure="deadline", triggered=triggered)
    except (BusError, OSError, ValueError, TypeError):
        return Inventory(False, failure="unavailable", triggered=triggered)


def _semantic(row):
    # Verification and observation fields advance on each capture, but that is
    # not a state change. Idle/attributes change independently of OS state.
    return tuple(getattr(row, field.name) for field in fields(SessionObservation)
                 if field.name not in ("last_verified_us", "state_observed_us", "transition_us"))


def changes_between(previous: Inventory, current: Inventory):
    """Compute individual event candidates only from two complete, same-source captures.

    Different source epoch or owner/start conflicts are not proof of absence.
    A reporter must additionally serialize capture/sequence assignment, enforce
    its host/boot/generation authority and use fresh inventories on recovery.
    """
    if not previous.complete or not current.complete or previous.epoch != current.epoch:
        return Changes()
    before = {row.session_id: row for row in previous.observations}
    after = {row.session_id: row for row in current.observations}
    for key in before.keys() & after.keys():
        a, b = before[key], after[key]
        if ((a.username, a.uid) != (b.username, b.uid)
                or (a.started_us is not None and b.started_us is not None and a.started_us != b.started_us)):
            return Changes()
    events = []
    for key in sorted(after.keys() - before.keys()):
        events.append(DiscoveryEvent("established", key, after[key]))
    for key in sorted(before.keys() & after.keys()):
        if _semantic(before[key]) != _semantic(after[key]):
            events.append(DiscoveryEvent("changed", key, after[key]))
    for key in sorted(before.keys() - after.keys()):
        events.append(DiscoveryEvent("terminated", key, verified_absence=True))
    return Changes(tuple(events), reliable=True)


def _inventory_from_json(data):
    data = dict(wire.object_fields(data, ("complete", "sessions", "failure", "epoch", "triggered", "signals")))
    if type(data["sessions"]) is not list or len(data["sessions"]) > MAX_SESSIONS:
        raise ValueError("Invalid inventory rows")
    sessions = []
    for row in data["sessions"]:
        row = dict(wire.object_fields(row, ("observation", "session_class", "seat", "remote", "leader")))
        row["observation"] = wire.construct(SessionObservation, row["observation"])
        for key in ("session_class", "seat"):
            row[key] = _optional_text(row[key])
        row["remote"] = _boolean(row["remote"])
        row["leader"] = _leader(row["leader"])
        sessions.append(DiscoveredSession(**row))
    data["sessions"] = tuple(sessions)
    if type(data["signals"]) is not list:
        raise ValueError("Invalid signal hints")
    data["signals"] = tuple(data["signals"])
    if data["epoch"] is not None:
        if type(data["epoch"]) is not list:
            raise ValueError("Invalid source epoch")
        data["epoch"] = tuple(data["epoch"])
    return Inventory(**data)


def _capture_timeout(timeout, wait):
    if (type(timeout) not in (int, float) or type(wait) not in (int, float)
            or not math.isfinite(timeout) or not math.isfinite(wait)
            or not 0.1 <= timeout <= MAX_TIMEOUT or not 0 <= wait < timeout or timeout - wait < 0.05):
        raise ValueError("Invalid discovery timing")


def discover(*, timeout=5, wait=0):
    """Supervise all native work, including library load, bus setup and signal wait.

    The caller must be trusted; the system bus grants no new OS privileges.
    Parent timeout kills and reaps the single child, with no retries or queue.
    """
    _capture_timeout(timeout, wait)
    deadline = wire.Deadline(timeout)
    env = dict(os.environ)
    # Do not honor potentially substituted system-bus addresses.
    env.pop("DBUS_SYSTEM_BUS_ADDRESS", None)
    request = {"timeout_ms": int(timeout * 1000), "wait_ms": int(wait * 1000)}
    try:
        child = subprocess.run(worker_command("rollcall.client.discovery_worker"),
                               input=wire.encode(request), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               env=env, timeout=deadline.remaining(), check=True)
        deadline.remaining()
        return _inventory_from_json(wire.decode(child.stdout))
    except (subprocess.TimeoutExpired, TimeoutError):
        return Inventory(False, failure="deadline")
    except (subprocess.SubprocessError, OSError, ValueError, TypeError):
        return Inventory(False, failure="unavailable")


def _diagnostic(inventory, changes, *, details, aliases):
    result = {
        "anonymized": aliases.anonymized, "complete": inventory.complete, "failure": inventory.failure,
        "observed_count": len(inventory.sessions), "signal_triggered": inventory.triggered,
        "signal_hints": list(inventory.signals),
        "changes_reliable": changes.reliable,
        "event_counts": dict(Counter(aliases.event_kind(event) for event in changes.events)),
    }
    if details:
        result["sessions"] = [aliases.session(row) for row in inventory.sessions]
        result["events"] = [aliases.event(event) for event in changes.events]
    else:
        # Category values use the same selected privacy projection as details.
        by_category = Counter(aliases.categories(row) for row in inventory.sessions)
        result["categories"] = [{"service": service, "type": kind, "state": state,
                                 "class": session_class, "count": count}
                                for (service, kind, state, session_class), count in sorted(
                                    by_category.items(), key=lambda pair: tuple(v or "" for v in pair[0]))]
    return result


def _watch_changed(previous, current, changes):
    # Keep initial and resynchronizing inventories, every incomplete capture,
    # and signal hints even if the sampled sessions have not changed.
    if (previous is None or not current.complete or not changes.reliable
            or changes.events or current.triggered or current.signals):
        return True

    def metadata(inventory):
        return {row.observation.session_id: (row.session_class, row.seat, row.remote, row.leader)
                for row in inventory.sessions}

    # Class/seat/remote/leader are diagnostic-only, not report event fields.
    return metadata(previous) != metadata(current)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Read-only local logind diagnostic (no services or PAM changes)")
    parser.add_argument("--details", action="store_true", help="include individual session and event details (root only; anonymized by default)")
    parser.add_argument("--watch", metavar="SECONDS", type=float, default=0,
                        help="finite observation window (0 for one capture, max 3600)")
    parser.add_argument("--table", action="store_true",
                        help="print a human-readable table instead of JSON")
    parser.add_argument("--no-anonymize", action="store_true",
                        help="show actual sensitive OS values for local comparison (root only; do not share)")
    parser.add_argument("--changes-only", action="store_true",
                        help="with --watch, omit unchanged successful captures (keep events, signals and failures)")
    parser.add_argument("--interval", metavar="SECONDS", type=float, default=2,
                        help="maximum wait for a signal before polling again, default 2")
    parser.add_argument("--timeout", metavar="SECONDS", type=float, default=5,
                        help="overall deadline per collection/wait, default 5 (max 60)")
    options = parser.parse_args(argv)
    if options.no_anonymize and os.geteuid() != 0:
        parser.error("--no-anonymize requires local root")
    if options.details and os.geteuid() != 0:
        parser.error("--details requires local root")
    if (not math.isfinite(options.watch) or not 0 <= options.watch <= MAX_WATCH
            or not math.isfinite(options.interval) or not 0.1 <= options.interval <= 30):
        parser.error("invalid watch duration or interval")
    if options.changes_only and not options.watch:
        parser.error("--changes-only requires a positive --watch duration")
    try:
        _capture_timeout(options.timeout, 0)
        if options.watch:
            _capture_timeout(options.timeout, options.interval)
    except ValueError:
        parser.error("invalid timeout (watch interval must leave collection time)")
    if options.no_anonymize:
        print("WARNING: unredacted diagnostic contains sensitive local OS values; keep it local.",
              file=sys.stderr, flush=True)
        aliases = LocalDiagnosticValues()
    else:
        aliases = DiagnosticAliases()
    previous = None
    failed = False
    end = time.monotonic() + options.watch
    try:
        while True:
            iteration_started = time.monotonic()
            if previous is None:
                budget, wait = options.timeout, 0
                if options.watch:
                    budget = min(budget, end - time.monotonic())
                    if budget < 0.1:
                        return 2
            else:
                remaining = end - time.monotonic()
                if remaining < 0.1:
                    break
                budget = min(options.timeout, remaining)
                # Shorten final signal waits before sacrificing the configured
                # collection allowance. A real timeout is still reported.
                collection_allowance = max(0.1, options.timeout - options.interval)
                wait = min(options.interval, max(0, budget - collection_allowance))
            current = discover(timeout=budget, wait=wait)
            delta = changes_between(previous, current) if previous is not None else Changes()
            if not options.changes_only or _watch_changed(previous, current, delta):
                try:
                    output = _diagnostic(current, delta, details=options.details, aliases=aliases)
                except PrivacyLimit:
                    # No partial, raw or ambiguously re-aliased diagnostic on exhaustion.
                    output = {"anonymized": True, "complete": False,
                              "failure": "diagnostic_privacy_limit"}
                    print(render_table(output) if options.table else json.dumps(output), flush=True)
                    return 2
                print(render_table(output) if options.table else json.dumps(output, ensure_ascii=True), flush=True)
                if options.table and options.watch:
                    print(flush=True)
            failed |= not current.complete
            # An incomplete or restarted source breaks comparison continuity.
            previous = current
            if not options.watch or time.monotonic() >= end:
                break
            # On immediate bus failure don't spin child processes in a tight loop.
            pause = options.interval if not current.complete else max(0, 0.25 - (time.monotonic() - iteration_started))
            if pause:
                time.sleep(min(pause, max(0, end - time.monotonic())))
    except KeyboardInterrupt:
        return 130
    return 2 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
