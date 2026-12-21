# SPDX-License-Identifier: AGPL-3.0-only
"""Resolve an actual logind session for a kernel-derived peer PID, not its environment."""
import ctypes as C
import logging
import subprocess
import sys

from rollcall.common import wire
from rollcall.client.sd_bus import LogindBus
from rollcall.common.auth_protocol import identifier

SERVICES = ("gdm-password", "xrdp", "xrdp-sesman")
LOG = logging.getLogger(__name__)
_FAILURES = ("no peer logind session", "session properties or association mismatch", "session lookup unavailable")


class NoSessionAssociation(ValueError):
    """Kernel-derived PID does not map to a logind session."""


def verify_session(pid, uid, deadline):
    """A bounded read-only vendor libsystemd worker; ambiguity denies delivery."""
    try:
        result = subprocess.run(
            [sys.executable, "-m", "rollcall.client.graphical_session"],
            input=wire.encode({"pid": pid, "uid": uid}), stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, check=True, timeout=deadline.remaining())
        decoded = wire.decode(result.stdout, maximum=4096)
        if type(decoded) is dict and set(decoded) == {"failure"}:
            category = decoded["failure"]
            if type(category) is str and category in _FAILURES:
                LOG.info("PAM graphical correlation: %s", category)
            else:
                LOG.info("PAM graphical correlation: invalid worker response")
            return None
        fields = wire.object_fields(decoded, ("session", "start", "epoch"))
        sid = identifier(fields["session"], maximum=256)
        start = fields["start"]
        epoch = fields["epoch"]
        if type(start) is int and start > 0 and type(epoch) is list and len(epoch) == 2:
            return sid, start, tuple(identifier(v, maximum=128) for v in epoch)
    except (TimeoutError, subprocess.TimeoutExpired):
        LOG.info("PAM graphical correlation: worker deadline")
        return None
    except (OSError, ValueError, RuntimeError, subprocess.SubprocessError):
        pass
    LOG.info("PAM graphical correlation: invalid or unavailable worker response")
    return None


def _pid_session(pid):
    lib = C.CDLL("libsystemd.so.0")
    libc = C.CDLL("libc.so.6")
    libc.free.argtypes = [C.c_void_p]
    libc.free.restype = None

    def fn(name, args):
        function = getattr(lib, name)
        function.argtypes = args
        function.restype = C.c_int
        return function

    def string(name, arg, kind):
        ptr = C.c_void_p()
        if fn(name, [kind, C.POINTER(C.c_void_p)])(arg, C.byref(ptr)) < 0:
            raise NoSessionAssociation("No OS session association")
        try:
            return C.string_at(ptr).decode("utf-8")
        finally:
            libc.free(ptr)

    return identifier(string("sd_pid_get_session", pid, C.c_int), maximum=256)


def _lookup(pid, uid, *, pid_session=_pid_session, bus_factory=LogindBus):
    if type(pid) is not int or not 0 < pid < 2**31 or type(uid) is not int or not 0 < uid < 2**32:
        return None
    sid = pid_session(pid)
    # The start-time and leader sd-login getters were added after the RHEL
    # 8/9 systemd baseline. Reuse the already validated D-Bus property adapter.
    with bus_factory(wire.Deadline(1)) as bus:
        epoch = bus.epoch()
        matches = [r for r in bus.list_sessions(epoch[1]) if r.session_id == sid]
        if len(matches) != 1 or matches[0].uid != uid:
            return None
        props = bus.properties(epoch[1], matches[0].path)
        start = props.get("Timestamp")
        if (props.get("Id") != sid or props.get("User", (None,))[0] != uid
                or props.get("Service") not in SERVICES or props.get("Class") != "user"
                or props.get("Type") not in ("x11", "wayland")
                or props.get("State") not in ("active", "online")
                or type(start) is not int or start <= 0
                or pid_session(pid) != sid
                or bus.epoch() != epoch):
            return None
    return {"session": sid, "start": start, "epoch": list(epoch)}


if __name__ == "__main__":
    try:
        request = wire.object_fields(wire.decode(sys.stdin.buffer.read(4097), maximum=4096), ("pid", "uid"))
        result = _lookup(request["pid"], request["uid"])
        if result is None:
            result = {"failure": "session properties or association mismatch"}
    except NoSessionAssociation:
        result = {"failure": "no peer logind session"}
    except (OSError, ValueError, AttributeError, RuntimeError):
        result = {"failure": "session lookup unavailable"}
    sys.stdout.buffer.write(wire.encode(result))
