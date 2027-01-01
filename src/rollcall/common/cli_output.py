# SPDX-License-Identifier: AGPL-3.0-only
"""Human-readable and machine-readable projections of authorized CLI results."""
import json
import shutil
import textwrap
from collections import Counter
from datetime import datetime, timedelta, timezone

from rollcall.common import wire
from rollcall.common.models import SessionKey, SessionRecord


def safe(value):
    if value is None:
        return "-"
    return str(value).encode("unicode_escape").decode("ascii")


def timestamp(value):
    if value is None:
        return "-"
    try:
        return (datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=value)).isoformat(timespec="seconds")
    except (OverflowError, ValueError, TypeError):
        return "unknown"


def idle(row, now):
    # Duration as of the OS verification, not elapsed time since stale receipt.
    now = row.last_verified_us
    if row.idle_hint is None:
        return "unknown"
    if not row.idle_hint:
        return "no"
    if row.idle_since_us is None or not 0 <= row.idle_since_us <= now:
        return "yes"
    seconds = (now - row.idle_since_us) // 1_000_000
    days, seconds = divmod(seconds, 86400)
    hours, seconds = divmod(seconds, 3600)
    minutes, seconds = divmod(seconds, 60)
    duration = f"{hours:02d}:{minutes:02d}:{seconds:02d}"
    if days:
        duration = f"{days}d {duration}"
    return f"yes ({duration})"


def _column_widths(headers, rows):
    return [max(len(header), *(len(row[i]) for row in rows)) if rows else len(header)
            for i, header in enumerate(headers)]


def _table_width(headers, rows):
    # Escaped cells are ASCII. Every heading and row participates in the
    # alignment, including the longest final column and inter-column spaces.
    return sum(_column_widths(headers, rows)) + 2 * (len(headers) - 1)


def _table(headers, rows, width, out, *, verbose=False):
    widths = _column_widths(headers, rows)
    if not verbose or sum(widths) + 2*(len(widths)-1) <= width:
        for row in [headers, *rows]:
            print("  ".join(value.ljust(n) for value,n in zip(row,widths)).rstrip(), file=out)
    else:
        for row in rows:
            for header, value in zip(headers,row):
                print(textwrap.fill(f"{header}: {value}", width=max(20,width),
                                    subsequent_indent="  ", break_on_hyphens=False), file=out)
            print(file=out)


def validate_view(value):
    wire.object_fields(value, ("as_of_us", "scope", "coverage", "hosts", "sessions"))
    if (type(value["as_of_us"]) is not int or value["as_of_us"] < 0
            or value["scope"] not in ("all_enrolled", "selected_hosts", "own_visible_hosts")
            or value["coverage"] not in ("recent", "limited", "incomplete")
            or type(value["hosts"]) is not list or type(value["sessions"]) is not list
            or len(value["hosts"]) > wire.MAX_SESSIONS or len(value["sessions"]) > wire.MAX_SESSIONS):
        raise wire.WireError("Invalid query response")
    hosts = {}
    for host in value["hosts"]:
        wire.object_fields(host, ("host_id","hostname","fqdn","boot_id","status","last_report_us",
                                  "last_complete_inventory_us","matched_sessions"))
        if (type(host["host_id"]) is not str or host["host_id"] in hosts
                or host["status"] not in ("recent","stale","held","unknown","incomplete","disabled")
                or type(host["matched_sessions"]) is not int or host["matched_sessions"] < 0
                or any(host[k] is not None and type(host[k]) is not str for k in ("hostname","fqdn","boot_id"))
                or any(host[k] is not None and type(host[k]) is not int for k in ("last_report_us","last_complete_inventory_us"))):
            raise wire.WireError("Invalid host projection")
        hosts[host["host_id"]] = host
    sessions = []
    for item in value["sessions"]:
        wire.object_fields(item, ("session","freshness"))
        data = dict(item["session"])
        data["key"] = wire.construct(SessionKey, data["key"])
        record = wire.construct(SessionRecord, data)
        if record.key.host_id not in hosts or item["freshness"] not in ("recent","unverified"):
            raise wire.WireError("Invalid session projection")
        sessions.append((record, item["freshness"]))
    return hosts, sessions


def render_view(value, command, *, verbose, out, width=None, max_rows=None, max_cell=None,
                include_origin=None, originless_out=None):
    """Render a view; return the full compact table width for a session listing.

    include_origin=None adapts to width; callers preparing terminal notice
    variants can explicitly request either layout and render the originless
    variant into a second stream from the same prepared rows. Verbose is never
    reduced.
    """
    def emit(line):
        print(line, file=out)
        if originless_out is not None:
            print(line, file=originless_out)

    hosts, sessions = validate_view(value)
    labels = {key: host["hostname"] or host["fqdn"] or key for key, host in hosts.items()}
    duplicates = Counter(labels.values())
    labels = {key: label + " [" + key + "]" if duplicates[label] > 1 else label
              for key,label in labels.items()}
    session_ids = Counter((row.key.host_id,row.key.session_id) for row,_ in sessions)
    width = width if width is not None else shutil.get_terminal_size((80, 24)).columns
    emit(f"Coverage: {value['coverage']} ({value['scope'].replace('_',' ')}); data as of {timestamp(value['as_of_us'])}")
    if command == "list":
        if not sessions:
            emit("No known matching sessions.")
            return
        headers = ("HOST","SID","USER","SERVICE","IDLE","FRESH","ORIGIN","TTY/DISP")
        if verbose:
            headers = ("HOST","SESSION","USER","UID","SERVICE","STATE","IDLE","FRESHNESS","ORIGIN","TTY/DISPLAY")
        rows = []
        shortened = False
        for row, freshness in sessions[:max_rows]:
            sid = row.key.session_id
            if session_ids[(row.key.host_id,sid)] > 1:
                sid += " [" + row.key.boot_id + "]"
            identity = (labels[row.key.host_id], sid, row.username)
            service = (row.uid, row.login_service, row.os_state) if verbose else (row.login_service,)
            details = (idle(row,value["as_of_us"]), freshness,
                       row.remote_host or row.remote_address, row.terminal or row.display)
            cells = tuple(map(safe, identity + service + details))
            if max_cell is not None:
                # Keep the distinguishing UUID suffix on duplicated labels.
                shortened = shortened or any(len(cell) > max_cell for cell in cells)
                def compact(cell):
                    if len(cell) <= max_cell:
                        return cell
                    if cell.endswith("]") and " [" in cell:
                        prefix, suffix = cell.rsplit(" [", 1)
                        suffix = " [" + suffix
                        if len(suffix) + 3 < max_cell:
                            return prefix[:max_cell-len(suffix)-3] + "..." + suffix
                    return cell[:max_cell-3] + "..."
                cells = tuple(map(compact, cells))
            rows.append(cells)
        full_width = _table_width(headers, rows)
        omit = not verbose and (include_origin is False or
                                (include_origin is None and full_width > width))
        if omit or originless_out is not None:
            index = headers.index("ORIGIN")
            narrow_headers = headers[:index] + headers[index+1:]
            narrow_rows = [row[:index] + row[index+1:] for row in rows]
            if originless_out is not None:
                _table(narrow_headers, narrow_rows, width, originless_out)
            if omit:
                headers, rows = narrow_headers, narrow_rows
        _table(headers, rows, width, out, verbose=verbose)
        if shortened:
            emit("Long fields shortened; use rollcall list for full values.")
        if max_rows is not None and len(sessions) > max_rows:
            emit(f"{len(sessions)-max_rows} more known sessions; use rollcall list.")
        if verbose:
            for row, freshness in sessions[:max_rows]:
                print(f"Session key: {safe(row.key.host_id)}/{safe(row.key.boot_id)}/{safe(row.key.session_id)}", file=out)
                fields = (("Type",row.session_type),("Remote host",row.remote_host),("Remote address",row.remote_address),
                          ("TTY",row.terminal),("Display",row.display),("Started",timestamp(row.started_us)),
                          ("Duration at verification", str((row.last_verified_us-row.started_us)//1_000_000)+"s"
                           if row.started_us is not None and 0 <= row.started_us <= row.last_verified_us else None),
                          ("OS last verified",timestamp(row.last_verified_us)),("OS state observed",timestamp(row.state_observed_us)),
                          ("Actual transition",timestamp(row.transition_us)),("Idle since",timestamp(row.idle_since_us)),
                          ("Repository receipt",timestamp(row.received_us)),("Freshness",freshness))
                for name,v in fields:
                    print(textwrap.fill(f"  {name}: {safe(v)}", width=max(20,width), subsequent_indent="    "), file=out)
        return full_width
    else:
        if not hosts:
            print("No visible matching hosts; reporting status is not established by this result.", file=out)
            return
        headers = ("HOST","STATUS","KNOWN MATCHES","LAST REPORT","LAST COMPLETE")
        rows = [tuple(map(safe, (labels[h["host_id"]],h["status"],h["matched_sessions"],
                                 timestamp(h["last_report_us"]),timestamp(h["last_complete_inventory_us"]))))
                for h in hosts.values()]
        _table(headers,rows,width,out,verbose=verbose)
        if verbose:
            for h in hosts.values():
                print(f"Host ID: {safe(h['host_id'])}; FQDN: {safe(h['fqdn'])}; boot: {safe(h['boot_id'])}",file=out)
        if command == "status":
            print("Host states: " + ", ".join(f"{s}={sum(h['status']==s for h in hosts.values())}" for s in
                  ("recent","stale","unknown","incomplete","held","disabled")),file=out)


def json_result(value, out):
    print(json.dumps({"version": 1, "ok": True, "result": value}, ensure_ascii=True, sort_keys=True), file=out)


def error_result(code, *, as_json, out, err, uncertain=False):
    if as_json:
        print(json.dumps({"version":1,"ok":False,"error":{"code":code,"outcome_unknown":uncertain}},
                         sort_keys=True),file=out)
    else:
        suffix = "; outcome unknown, verify repository state before retrying" if uncertain else ""
        print(f"RollCall: {code.replace('_',' ')}{suffix}",file=err)
