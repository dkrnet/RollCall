# SPDX-License-Identifier: AGPL-3.0-only
"""Authorized read projections; never expose enrollment identifiers or other owners."""
from collections import Counter
from dataclasses import asdict

from rollcall.common import wire
from rollcall.server.authorization import authorized_sessions


def _recent(now, when, threshold):
    return when is not None and 0 <= now - when <= threshold


def _host_status(tx, host, now, threshold, count):
    boot = host.current_boot_id
    reporting = tx.instance_reporting(host.host_id, boot) if boot else None
    boundary = tx.inventory_boundary(host.host_id, boot) if boot else None
    generation = tx.live_generation(host.host_id, boot) if boot else None
    last = reporting.last_report_us if reporting else None
    complete = reporting.last_complete_inventory_us if reporting else None
    if not host.enabled:
        state = "disabled"
    elif tx.identity_hold(host.host_id) is not None:
        state = "held"
    elif last is None:
        state = "unknown"
    elif generation is None or boundary is None or boundary.generation != generation or complete is None:
        state = "incomplete"
    elif not _recent(now, last, threshold) or not _recent(now, complete, threshold):
        state = "stale"
    else:
        state = "recent"
    return {"host_id": host.host_id, "hostname": host.hostname, "fqdn": host.fqdn,
            "boot_id": boot, "status": state, "last_report_us": last,
            "last_complete_inventory_us": complete, "matched_sessions": count}


def authorized_view(tx, permissions, query, *, now, stale_seconds):
    records = authorized_sessions(tx, permissions, query, now=now)
    if query.view == "sessions":  # legacy response contract
        return records
    threshold = min(2**63 - 1, stale_seconds * 1_000_000)
    counts = Counter(r.key.host_id for r in records)
    # REGRESSION GUARD: own-read cannot disclose nonmatching hosts or other users' counts.
    if query.all_sessions:
        hosts = tx.hosts(host_id=query.host_id, host_name=query.host_name)
        scope = "selected_hosts" if query.host_id or query.host_name else "all_enrolled"
    else:
        hosts = (tx.host(host_id) for host_id in sorted(counts))
        scope = "own_visible_hosts"
    projected = []
    statuses = {}
    for host in hosts:
        if len(projected) >= wire.MAX_SESSIONS:
            raise wire.LimitExceeded("Host result exceeds wire limit")
        row = _host_status(tx, host, now, threshold, counts[host.host_id])
        projected.append(row)
        statuses[host.host_id] = row
    filtered = query.username is not None or query.uid is not None or query.min_age_seconds is not None
    if scope != "all_enrolled" or filtered:
        coverage = "limited"
    elif projected and all(row["status"] == "recent" for row in projected):
        coverage = "recent"
    else:
        coverage = "incomplete"
    sessions = []
    if query.view == "list":
        def order(record):
            host = statuses[record.key.host_id]
            name = host["hostname"] or host["fqdn"] or record.key.host_id
            # Sort by human-visible values; keep unknown/invalid starts last.
            start = record.started_us
            known = start is not None and 0 <= start <= min(now, record.last_verified_us)
            primary = (record.username.casefold(), name.casefold()) if query.all_sessions else (
                name.casefold(), record.username.casefold())
            return (*primary, not known, start if known else 0,
                    name, record.username, record.uid, record.key.host_id,
                    record.key.boot_id, record.key.session_id)

        for record in sorted(records, key=order):
            host = statuses[record.key.host_id]
            # Receipt age is measured on the repository clock, independently of
            # client OS state or idle hint. Also require a recent OS verification;
            # a delayed old report or a clock anomaly is conservatively unverified.
            freshness = ("recent" if host["status"] == "recent"
                         and record.key.boot_id == host["boot_id"]
                         and _recent(now, record.received_us, threshold)
                         and _recent(now, record.last_verified_us, threshold) else "unverified")
            sessions.append({"session": asdict(record), "freshness": freshness})
    result = {"as_of_us": now, "scope": scope, "coverage": coverage,
              "hosts": projected, "sessions": sessions}
    wire.encode(result)
    return result
