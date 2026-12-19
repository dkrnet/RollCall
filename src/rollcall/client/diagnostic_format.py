# SPDX-License-Identifier: AGPL-3.0-only
"""Readable presentation of already-anonymized discovery diagnostics."""


def _cell(value):
    return "-" if value is None else str(value)


def _yes_no(value):
    return "-" if value is None else ("yes" if value else "no")


def _columns(headers, rows):
    rows = [tuple(_cell(value) for value in row) for row in rows]
    widths = [max(len(header), max((len(row[index]) for row in rows), default=0))
              for index, header in enumerate(headers)]

    def line(row):
        return "  ".join(value.ljust(width) for value, width in zip(row, widths)).rstrip()

    return [line(headers), *(line(row) for row in rows)]


def _session_cells(row):
    obs = row["observation"]
    origin = obs["remote_address"] or obs["remote_host"]
    if origin is None:
        origin = {True: "remote", False: "local", None: None}[row["remote"]]
    return (obs["session_id"], obs["username"], obs["uid"], row["seat"],
            obs["terminal"], obs["login_service"], obs["session_type"],
            obs["os_state"], row["session_class"], obs["display"], origin,
            _yes_no(obs["idle_hint"]))


def render_table(data):
    """Render only the privacy-projected diagnostic; never take raw OS rows.

    The concise view intentionally omits exact per-field verification aliases
    and leader aliases; the usual JSON output has the full diagnostic schema.
    No escape sequences, screen clearing, localization, or terminal dependency.
    """
    if data.get("anonymized") is not True:
        raise ValueError("Table rendering requires anonymized diagnostic data")
    if not data["complete"]:
        lines = ["Anonymized | INCOMPLETE (" + data["failure"] + ")"]
        if "observed_count" in data:
            count = data["observed_count"]
            lines[0] += f" | {count} row{'s' if count != 1 else ''} observed (not an authoritative inventory)"
        else:
            return lines[0] + " | No inventory available"
    else:
        count = data["observed_count"]
        lines = [f"Anonymized | Complete | {count} session{'s' if count != 1 else ''}"]

    counts = data["event_counts"]
    if data["changes_reliable"]:
        summary = ", ".join(f"{count} {kind}" for kind, count in sorted(counts.items()))
        lines.append("Events: " + (summary or "none"))
    else:
        lines.append("Events: not comparable (initial, incomplete or resynchronizing capture)")
    if data["signal_hints"] or data["signal_triggered"]:
        lines.append("Signals: " + (", ".join(data["signal_hints"]) or "triggered"))

    if "sessions" in data:
        rows = [_session_cells(row) for row in data["sessions"]]
        headers = ("SESSION", "USER", "UID", "SEAT", "TTY", "SERVICE", "TYPE",
                   "STATE", "CLASS", "DISPLAY", "ORIGIN", "IDLE")
    else:
        rows = [(row["service"], row["type"], row["state"], row["class"], row["count"])
                for row in data["categories"]]
        headers = ("SERVICE", "TYPE", "STATE", "CLASS", "COUNT")
    if rows:
        lines.extend(_columns(headers, rows))
    elif data["complete"]:
        lines.append("No sessions.")
    else:
        lines.append("No rows available; absence is not verified.")

    for event in data.get("events", []):
        detail = f"{event['kind']}: {event['session_id']}"
        if event["verified_absence"]:
            detail += " (verified absence)"
        elif event["observation"] is not None:
            state = event["observation"]["os_state"]
            if state is not None:
                detail += f" ({state})"
        lines.append(detail)
    return "\n".join(lines)
