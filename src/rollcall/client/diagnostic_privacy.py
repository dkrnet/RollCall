# SPDX-License-Identifier: AGPL-3.0-only
"""Privacy projections for standalone discovery diagnostics, not authoritative reports."""
import ipaddress

# Preserve only known diagnostic categories; arbitrary OS strings can contain
# site names, identities, or other sensitive text.
_SERVICES = frozenset((
    "login", "sshd", "gdm-password", "gdm-autologin", "gdm-launch-environment",
    "gdm-fingerprint", "gdm-smartcard", "xrdp-sesman", "xrdp", "systemd-user",
    "su", "su-l", "sudo", "sudo-i", "lightdm", "sddm", "cron", "crond",
))
_TYPES = frozenset(("tty", "x11", "wayland", "mir", "web", "unspecified", "other", "unknown"))
_STATES = frozenset(("active", "online", "opening", "closing", "lingering", "unknown"))
_CLASSES = frozenset(("user", "greeter", "lock-screen", "background", "manager",
                      "user-early", "user-incomplete", "user-light", "background-light",
                      "manager-early", "none", "unknown"))
_EVENTS = frozenset(("established", "changed", "terminated"))

# Enough for a maximum-size initial capture, bounded across watch updates.
_MAX_ALIASES = 200_000


class PrivacyLimit(ValueError):
    """The diagnostic cannot assign more unique aliases safely."""


class DiagnosticAliases:
    """Ephemeral, typed aliases; same input value gets the same label per run.

    Never persist mappings or expose the originals. Explicit projection keeps
    newly added model fields private until deliberately classified here.
    """

    anonymized = True

    def __init__(self, limit=_MAX_ALIASES):
        self._groups = {}
        self._count = 0
        self._limit = limit

    def alias(self, category, value):
        if value is None:
            return None
        group = self._groups.setdefault(category, {})
        if value not in group:
            if self._count >= self._limit:
                # Never recycle an alias or output the raw value instead.
                raise PrivacyLimit("Diagnostic alias capacity exceeded")
            group[value] = f"{category}-{len(group) + 1:03d}"
            self._count += 1
        return group[value]

    def category(self, category, value, known):
        return value if value in known else self.alias(category, value)

    def origin(self, value):
        if value is None:
            return None
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return self.alias("host", value)
        return self.alias(f"ipv{address.version}", str(address))

    def categories(self, row):
        obs = row.observation
        return (self.category("service", obs.login_service, _SERVICES),
                self.category("type", obs.session_type, _TYPES),
                self.category("state", obs.os_state, _STATES),
                self.category("class", row.session_class, _CLASSES))

    def observation(self, obs):
        return {
            "session_id": self.alias("session", obs.session_id),
            "username": self.alias("user", obs.username),
            "uid": self.alias("uid", obs.uid),
            "last_verified_us": self.alias("time", obs.last_verified_us),
            "state_observed_us": self.alias("time", obs.state_observed_us),
            "transition_us": self.alias("time", obs.transition_us),
            "started_us": self.alias("time", obs.started_us),
            "session_type": self.category("type", obs.session_type, _TYPES),
            "login_service": self.category("service", obs.login_service, _SERVICES),
            "remote_host": self.origin(obs.remote_host),
            "remote_address": self.origin(obs.remote_address),
            "terminal": self.alias("tty", obs.terminal),
            "display": self.alias("display", obs.display),
            "os_state": self.category("state", obs.os_state, _STATES),
            "idle_hint": obs.idle_hint,
            "idle_since_us": self.alias("time", obs.idle_since_us),
        }

    def session(self, row):
        return {
            "observation": self.observation(row.observation),
            "session_class": self.category("class", row.session_class, _CLASSES),
            "seat": self.alias("seat", row.seat),
            "remote": row.remote,
            "leader": self.alias("pid", row.leader),
        }

    def event_kind(self, event):
        return self.category("event", event.kind, _EVENTS)

    def event(self, event):
        return {
            "kind": self.event_kind(event),
            "session_id": self.alias("session", event.session_id),
            "observation": None if event.observation is None else self.observation(event.observation),
            "verified_absence": event.verified_absence,
        }


class LocalDiagnosticValues(DiagnosticAliases):
    """Explicitly requested, root-authorized local comparison of OS values.

    Reuse the allowlisted field projection, never serialize the whole
    authoritative inventory (in particular its source epoch).
    """

    anonymized = False

    def alias(self, category, value):
        return value

    def origin(self, value):
        return value
