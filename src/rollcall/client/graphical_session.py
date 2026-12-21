# SPDX-License-Identifier: AGPL-3.0-only
"""Resolve an actual logind session for a kernel-derived peer PID, not its environment."""
import ctypes as C
import errno
import logging
import subprocess
import sys

from rollcall.common import wire
from rollcall.common.worker import worker_command
from rollcall.client.sd_bus import LogindBus
from rollcall.common.auth_protocol import identifier

SERVICES = ("gdm-password", "xrdp", "xrdp-sesman")
LOG = logging.getLogger(__name__)
_FAILURES = ("no peer logind session", "session properties or association mismatch",
             "session lookup unavailable", "user manager session ambiguous or unverified")


class NoSessionAssociation(ValueError):
    """Kernel-derived PID does not map to a logind session."""


class UserManagerAssociationUnavailable(ValueError):
    """No stable, unique graphical session for the verified user manager."""


def verify_session(pid, uid, deadline, *, allow_user_manager=False):
    """A bounded read-only vendor libsystemd worker; ambiguity denies delivery."""
    try:
        result = subprocess.run(
            worker_command("rollcall.client.graphical_session"),
            input=wire.encode({"pid": pid, "uid": uid, "allow_user_manager": allow_user_manager}),
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, check=True, timeout=deadline.remaining())
        decoded = wire.decode(result.stdout, maximum=4096)
        if type(decoded) is dict and set(decoded) == {"failure"}:
            category = decoded["failure"]
            if type(category) is str and category in _FAILURES:
                LOG.info("PAM graphical correlation: %s", category)
            else:
                LOG.info("PAM graphical correlation: invalid worker response")
            return None
        via_manager = type(decoded) is dict and "association" in decoded
        if via_manager:
            fields = wire.object_fields(decoded, ("session", "start", "epoch", "association"))
            if not allow_user_manager or fields["association"] != "user-manager":
                return None
        else:
            fields = wire.object_fields(decoded, ("session", "start", "epoch"))
        sid = identifier(fields["session"], maximum=256)
        start = fields["start"]
        epoch = fields["epoch"]
        if type(start) is int and start > 0 and type(epoch) is list and len(epoch) == 2:
            session = sid, start, tuple(identifier(v, maximum=128) for v in epoch)
            if via_manager:
                LOG.info("PAM graphical correlation: unique user manager session verified")
            return session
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
        status = fn(name, [kind, C.POINTER(C.c_void_p)])(arg, C.byref(ptr))
        # Only an explicitly absent association permits the approved fallback.
        # Other lookup errors (including an exited process) must fail closed.
        if status == -errno.ENODATA:
            raise NoSessionAssociation("No OS session association")
        if status < 0:
            raise OSError("OS session lookup failed")
        try:
            return C.string_at(ptr).decode("utf-8")
        finally:
            libc.free(ptr)

    return identifier(string("sd_pid_get_session", pid, C.c_int), maximum=256)


def _pid_manager_owner(pid):
    """Vendor sd-login: owner of a systemd user unit or session."""
    lib = C.CDLL("libsystemd.so.0")
    getter = lib.sd_pid_get_owner_uid
    getter.argtypes = [C.c_int, C.POINTER(C.c_uint32)]
    getter.restype = C.c_int
    owner = C.c_uint32()
    if getter(pid, C.byref(owner)) < 0:
        raise UserManagerAssociationUnavailable("Cannot establish user manager owner")
    return owner.value


def _valid_graphical(props, sid, uid):
    start = props.get("Timestamp")
    return (props.get("Id") == sid and props.get("User", (None,))[0] == uid
            and props.get("Service") in SERVICES and props.get("Class") == "user"
            and props.get("Type") in ("x11", "wayland")
            and props.get("State") in ("active", "online")
            and type(start) is int and start > 0)


def _manager_snapshot(bus, epoch, uid):
    """Read all of this UID's sessions, including closing/unsupported GUI sessions."""
    records = []
    candidates = []
    for row in bus.list_sessions(epoch[1]):
        if row.uid != uid:
            continue
        props = bus.properties(epoch[1], row.path)
        if props.get("Id") != row.session_id or props.get("User", (None,))[0] != uid:
            raise UserManagerAssociationUnavailable("Unstable session identity")
        kind, service = props.get("Type"), props.get("Service")
        if type(service) is not str or not service or type(kind) is not str:
            raise UserManagerAssociationUnavailable("Unclassified session")
        # Treat every graphical service, even a not-yet-classified XRDP session,
        # and all potentially graphical types as ambiguous candidates. Only
        # definitively terminal sessions are excluded; closing GUI sessions count.
        if kind == "tty" and service not in SERVICES:
            pass
        elif kind == "unspecified" and service in ("sshd", "login"):
            pass
        else:
            candidates.append((row.session_id, props))
        records.append((row.session_id, row.path, kind, service,
                        props.get("Class"), props.get("State"), props.get("Timestamp")))
    if len(candidates) != 1:
        raise UserManagerAssociationUnavailable("Graphical session not unique")
    sid, props = candidates[0]
    if not _valid_graphical(props, sid, uid):
        raise UserManagerAssociationUnavailable("Graphical session not eligible")
    # The real D-Bus decoder already rejects duplicate identities/paths.
    return sorted(records, key=lambda row: row[0]), (sid, props["Timestamp"])


def _lookup(pid, uid, *, pid_session=_pid_session, pid_manager_owner=_pid_manager_owner,
            bus_factory=LogindBus, allow_user_manager=False):
    if (type(pid) is not int or not 0 < pid < 2**31 or type(uid) is not int
            or not 0 < uid < 2**32 or type(allow_user_manager) is not bool):
        return None
    try:
        sid = pid_session(pid)
    except NoSessionAssociation:
        if not allow_user_manager:
            raise
        # sd_pid_get_owner_uid verifies a user unit's owner when no login
        # session is associated. Never use caller environment or a claimed ID.
        if pid_manager_owner(pid) != uid:
            raise UserManagerAssociationUnavailable("User manager owner mismatch")
        with bus_factory(wire.Deadline(1)) as bus:
            epoch = bus.epoch()
            first, candidate = _manager_snapshot(bus, epoch, uid)
            second, checked = _manager_snapshot(bus, epoch, uid)
            if first != second or candidate != checked:
                raise UserManagerAssociationUnavailable("Session membership changed")
            # Recheck the process and logind epoch after the full snapshots.
            # An explicit session association, even a different one, never
            # falls back to the user's unique current graphical session.
            try:
                pid_session(pid)
            except NoSessionAssociation:
                if pid_manager_owner(pid) != uid or bus.epoch() != epoch:
                    raise UserManagerAssociationUnavailable("User manager or logind changed")
            else:
                raise UserManagerAssociationUnavailable("Peer session association changed")
            return {"session": candidate[0], "start": candidate[1], "epoch": list(epoch),
                    "association": "user-manager"}

    # Direct association stays mandatory for token issuance and preferred for
    # redemption. A directly associated but mismatched peer cannot fall back.
    # The start-time and leader sd-login getters were added after RHEL 8/9.
    with bus_factory(wire.Deadline(1)) as bus:
        epoch = bus.epoch()
        matches = [r for r in bus.list_sessions(epoch[1]) if r.session_id == sid]
        if len(matches) != 1 or matches[0].uid != uid:
            return None
        props = bus.properties(epoch[1], matches[0].path)
        if (not _valid_graphical(props, sid, uid)
                or pid_session(pid) != sid or bus.epoch() != epoch):
            return None
    return {"session": sid, "start": props["Timestamp"], "epoch": list(epoch)}


if __name__ == "__main__":
    try:
        request = wire.object_fields(wire.decode(sys.stdin.buffer.read(4097), maximum=4096),
                                     ("pid", "uid", "allow_user_manager"))
        result = _lookup(request["pid"], request["uid"], allow_user_manager=request["allow_user_manager"])
        if result is None:
            result = {"failure": "session properties or association mismatch"}
    except NoSessionAssociation:
        result = {"failure": "no peer logind session"}
    except UserManagerAssociationUnavailable:
        result = {"failure": "user manager session ambiguous or unverified"}
    except (OSError, ValueError, AttributeError, RuntimeError):
        result = {"failure": "session lookup unavailable"}
    sys.stdout.buffer.write(wire.encode(result))
