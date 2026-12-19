# SPDX-License-Identifier: AGPL-3.0-only
"""Readable presentation of projected discovery diagnostics."""


def _cell(value):
    if value is None:
        return "-"
    # Raw local diagnostics may include unexpected OS strings. Escape
    # non-ASCII/nonprinting characters rather than emit terminal controls
    # or invisible direction/formatting characters.
    return "".join(ch if " " <= ch <= "~" else ascii(ch)[1:-1] for ch in str(value))


def _yes_no(value):
    return "-" if value is None else ("yes" if value else "no")


def _columns(headers, rows, *, right_align=()):
    rows = [tuple(_cell(value) for value in row) for row in rows]
    widths = [max(len(header), max((len(row[index]) for row in rows), default=0))
              for index, header in enumerate(headers)]

    def line(row):
        return "  ".join(value.rjust(width) if index in right_align else value.ljust(width)
                         for index, (value, width) in enumerate(zip(row, widths))).rstrip()

    return [line(headers), *(line(row) for row in rows)]


def _session_cells(row):
    obs = row["observation"]
    origin = obs["remote_address"] or obs["remote_host"]
    if origin is None:
        origin = {True: "remote", False: "local", None: None}[row["remote"]]
    return (obs["session_id"], obs["uid"], obs["username"], row["seat"],
            obs["terminal"], obs["login_service"], obs["session_type"],
            obs["os_state"], row["session_class"], obs["display"], origin,
            _yes_no(obs["idle_hint"]))


def render_table(data):
    """Render the explicit diagnostic projection; never take raw OS rows.

    The concise view intentionally omits verification times and leaders;
    root-only local comparison can display the selected raw OS values.
    No terminal control sequences, clearing, or terminal dependency.
    """
    if type(data.get("anonymized")) is not bool:
        raise ValueError("Table rendering requires an explicit privacy marker")
    privacy = "Anonymized" if data["anonymized"] else "UNREDACTED (sensitive; keep local)"
    if not data["complete"]:
        lines = [privacy + " | INCOMPLETE (" + _cell(data["failure"]) + ")"]
        if "observed_count" in data:
            count = data["observed_count"]
            lines[0] += f" | {count} row{'s' if count != 1 else ''} observed (not an authoritative inventory)"
        else:
            return lines[0] + " | No inventory available"
    else:
        count = data["observed_count"]
        lines = [f"{privacy} | Complete | {count} session{'s' if count != 1 else ''}"]

    counts = data["event_counts"]
    if data["changes_reliable"]:
        summary = ", ".join(f"{count} {_cell(kind)}" for kind, count in sorted(counts.items()))
        lines.append("Events: " + (summary or "none"))
    else:
        lines.append("Events: not comparable (initial, incomplete or resynchronizing capture)")
    if data["signal_hints"] or data["signal_triggered"]:
        lines.append("Signals: " + (", ".join(_cell(hint) for hint in data["signal_hints"]) or "triggered"))

    if "sessions" in data:
        rows = [_session_cells(row) for row in data["sessions"]]
        # First five columns match loginctl list-sessions on the RHEL
        # 8/9 systemd baselines; RollCall-specific fields follow them.
        headers = ("SESSION", "UID", "USER", "SEAT", "TTY", "SERVICE", "TYPE",
                   "STATE", "CLASS", "DISPLAY", "ORIGIN", "IDLE")
        right_align = (0, 1)
    else:
        rows = [(row["service"], row["type"], row["state"], row["class"], row["count"])
                for row in data["categories"]]
        headers = ("SERVICE", "TYPE", "STATE", "CLASS", "COUNT")
        right_align = ()
    if rows:
        lines.extend(_columns(headers, rows, right_align=right_align))
    elif data["complete"]:
        lines.append("No sessions.")
    else:
        lines.append("No rows available; absence is not verified.")

    for event in data.get("events", []):
        detail = f"{_cell(event['kind'])}: {_cell(event['session_id'])}"
        if event["verified_absence"]:
            detail += " (verified absence)"
        elif event["observation"] is not None:
            state = event["observation"]["os_state"]
            if state is not None:
                detail += f" ({_cell(state)})"
        lines.append(detail)
    return "\n".join(lines)
