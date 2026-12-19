# SPDX-License-Identifier: AGPL-3.0-only
"""Narrow read-only sd-bus binding for logind (systemd 239 ABI baseline).

No D-Bus protocol implementation, arbitrary method forwarding, or mutating calls.
All native calls run inside a supervised discovery process.
"""
import ctypes as C
import re
from contextlib import contextmanager
from dataclasses import dataclass

LOGIN = b"org.freedesktop.login1"
MANAGER = LOGIN + b".Manager"
SESSION = LOGIN + b".Session"
ROOT = b"/org/freedesktop/login1"
PROPERTIES = b"org.freedesktop.DBus.Properties"
DBUS = b"org.freedesktop.DBus"
DBUS_PATH = b"/org/freedesktop/DBus"
MAX_SESSIONS = 10000
MAX_PROPERTIES = 256
MAX_DRAIN = 512

# Known read-only Session properties and exact D-Bus signatures. Do not request or
# decode unknown variants recursively (newer logind versions may add them).
PROPERTY_TYPES = {
    "Id": "s", "Name": "s", "User": "(uo)", "Timestamp": "t", "Type": "s",
    "Service": "s", "RemoteHost": "s", "Remote": "b", "TTY": "s", "Display": "s",
    "State": "s", "IdleHint": "b", "IdleSinceHint": "t", "Class": "s", "Leader": "u",
}


class BusError(RuntimeError):
    """No sensitive remote error text or properties escape as diagnostics."""


@dataclass(frozen=True)
class ListedSession:
    session_id: str
    uid: int
    username: str
    seat: str
    path: str


def _checked(result, operation, *, nonzero=False):
    if result < 0 or (nonzero and result == 0):
        raise BusError(operation)
    return result


P = C.c_void_p
PP = C.POINTER(P)
S = C.c_char_p
I = C.c_int
U64 = C.c_uint64
CHAR = C.c_char
CALLBACK = C.CFUNCTYPE(I, P, P, P)


class Native:
    """All used symbols have fixed prototypes; no ctypes varargs or ABI structs."""
    def __init__(self):
        try:
            self.lib = C.CDLL("libsystemd.so.0")
            for name, result, args in (
                ("sd_bus_open_system", I, [PP]),
                ("sd_bus_close", None, [P]),
                ("sd_bus_unref", P, [P]),
                ("sd_bus_message_new_method_call", I, [P, PP, S, S, S, S]),
                ("sd_bus_message_append_basic", I, [P, CHAR, P]),
                ("sd_bus_call", I, [P, P, U64, P, PP]),
                ("sd_bus_message_unref", P, [P]),
                ("sd_bus_message_enter_container", I, [P, CHAR, S]),
                ("sd_bus_message_exit_container", I, [P]),
                ("sd_bus_message_read_basic", I, [P, CHAR, P]),
                ("sd_bus_message_peek_type", I, [P, C.POINTER(CHAR), C.POINTER(S)]),
                ("sd_bus_message_skip", I, [P, S]),
                ("sd_bus_add_match", I, [P, PP, S, CALLBACK, P]),
                ("sd_bus_slot_unref", P, [P]),
                ("sd_bus_process", I, [P, PP]),
                ("sd_bus_wait", I, [P, U64]),
            ):
                func = getattr(self.lib, name)
                func.restype, func.argtypes = result, args
                setattr(self, name.removeprefix("sd_bus_"), func)
        except (OSError, AttributeError):
            raise BusError("libsystemd ABI unavailable") from None


class Message:
    def __init__(self, native, pointer):
        self.native, self.pointer = native, pointer

    def enter(self, kind, signature):
        return bool(_checked(self.native.message_enter_container(
            self.pointer, kind.encode("ascii"), signature.encode("ascii")), "invalid D-Bus container"))

    def required_container(self, kind, signature):
        if not self.enter(kind, signature):
            raise BusError("missing D-Bus container")

    def exit(self):
        _checked(self.native.message_exit_container(self.pointer), "invalid D-Bus container end")

    def read(self, kind):
        scalar = {"s": S, "o": S, "u": C.c_uint32, "t": U64, "b": I}[kind]()
        _checked(self.native.message_read_basic(self.pointer, kind.encode("ascii"), C.byref(scalar)),
                 "invalid D-Bus scalar", nonzero=True)
        if kind in ("s", "o"):
            value = scalar.value
            if value is None or len(value) > 4096:
                raise BusError("invalid D-Bus string")
            try:
                return value.decode("utf-8")
            except UnicodeError:
                raise BusError("invalid D-Bus text") from None
        if kind == "b":
            if scalar.value not in (0, 1):
                raise BusError("invalid D-Bus boolean")
            return bool(scalar.value)
        return scalar.value

    def skip(self, signature):
        _checked(self.native.message_skip(self.pointer, signature.encode("ascii")),
                 "invalid D-Bus variant")

    def end(self):
        if _checked(self.native.message_peek_type(self.pointer, None, None), "invalid D-Bus reply"):
            raise BusError("unexpected D-Bus fields")


def decode_sessions(message):
    message.required_container("a", "(susso)")
    sessions = []
    seen_ids, seen_paths = set(), set()
    while message.enter("r", "susso"):
        if len(sessions) >= MAX_SESSIONS:
            raise BusError("session limit exceeded")
        item = ListedSession(*(message.read(t) for t in "susso"))
        message.exit()
        if (not item.session_id or not item.username
                or not re.fullmatch(r"/org/freedesktop/login1/session/[A-Za-z0-9_]+", item.path)
                or item.session_id in seen_ids or item.path in seen_paths):
            raise BusError("ambiguous listed session")
        seen_ids.add(item.session_id)
        seen_paths.add(item.path)
        sessions.append(item)
    message.exit()
    message.end()
    return tuple(sessions)


def decode_properties(message):
    message.required_container("a", "{sv}")
    properties, seen = {}, set()
    while message.enter("e", "sv"):
        name = message.read("s")
        if len(seen) >= MAX_PROPERTIES or name in seen:
            raise BusError("invalid or excessive properties")
        seen.add(name)
        signature = PROPERTY_TYPES.get(name)
        if signature is None:
            message.skip("v")
        else:
            message.required_container("v", signature)
            if signature == "(uo)":
                message.required_container("r", "uo")
                value = (message.read("u"), message.read("o"))
                message.exit()
            else:
                value = message.read(signature)
            properties[name] = value
            message.exit()
        message.exit()
    message.exit()
    message.end()
    return properties


MATCHES = (
    (b"type='signal',sender='org.freedesktop.login1',path='/org/freedesktop/login1',"
     b"interface='org.freedesktop.login1.Manager',member='SessionNew'", "session_new"),
    (b"type='signal',sender='org.freedesktop.login1',path='/org/freedesktop/login1',"
     b"interface='org.freedesktop.login1.Manager',member='SessionRemoved'", "session_removed"),
    (b"type='signal',sender='org.freedesktop.login1',path_namespace='/org/freedesktop/login1/session',"
     b"interface='org.freedesktop.DBus.Properties',member='PropertiesChanged',"
     b"arg0='org.freedesktop.login1.Session'", "property_changed"),
    (b"type='signal',sender='org.freedesktop.DBus',path='/org/freedesktop/DBus',"
     b"interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.freedesktop.login1'", "source_changed"),
)


class LogindBus:
    def __init__(self, deadline):
        self.deadline = deadline
        self.native = Native()
        self.bus = P()
        self.slots, self.callbacks = [], []
        self.changes = 0
        self.source_changes = 0
        self.signal_kinds = set()

    def __enter__(self):
        try:
            _checked(self.native.open_system(C.byref(self.bus)), "system bus unavailable")
            if not self.bus.value:
                raise BusError("system bus unavailable")
            for rule, category in MATCHES:
                self.deadline.remaining()
                self._match(rule, category)
            return self
        except BaseException:
            self.close()
            raise

    def close(self):
        for slot in self.slots:
            self.native.slot_unref(slot)
        self.slots.clear()
        if self.bus.value:
            self.native.close(self.bus)
            self.native.unref(self.bus)
            self.bus = P()
        self.callbacks.clear()

    def __exit__(self, *exc):
        self.close()

    def _match(self, rule, category):
        @CALLBACK
        def callback(_message, _user, _error):
            # Hints only: never interpret a signal as an authoritative deletion.
            self.changes += 1
            self.signal_kinds.add(category)
            if category == "source_changed":
                self.source_changes += 1
            return 0
        self.callbacks.append(callback)
        slot = P()
        result = self.native.add_match(self.bus, C.byref(slot), rule, callback, None)
        if slot.value:
            self.slots.append(slot)
        _checked(result, "D-Bus signal subscription failed")

    def _us(self, seconds=None):
        remaining = self.deadline.remaining()
        return max(1, int(min(remaining, seconds if seconds is not None else remaining) * 1_000_000))

    @contextmanager
    def _call(self, destination, path, interface, member, string=None):
        request, reply = P(), P()
        try:
            _checked(self.native.message_new_method_call(self.bus, C.byref(request), destination, path,
                                                         interface, member), "D-Bus request failed")
            if string is not None:
                # sd_bus_message_append_basic expects the string pointer itself
                # (not a pointer to the pointer) for D-Bus string types.
                value = C.c_char_p(string)
                _checked(self.native.message_append_basic(request, b"s", C.cast(value, P)),
                         "D-Bus request argument failed")
            _checked(self.native.call(self.bus, request, self._us(), None, C.byref(reply)), "D-Bus method failed")
            if not reply.value:
                raise BusError("missing D-Bus reply")
            yield Message(self.native, reply)
        finally:
            if reply.value:
                self.native.message_unref(reply)
            if request.value:
                self.native.message_unref(request)

    def epoch(self):
        with self._call(DBUS, DBUS_PATH, DBUS, b"GetId") as reply:
            bus_id = reply.read("s")
            reply.end()
        with self._call(DBUS, DBUS_PATH, DBUS, b"GetNameOwner", LOGIN) as reply:
            owner = reply.read("s")
            reply.end()
        if not re.fullmatch(r"[0-9a-f]{32}", bus_id) or not re.fullmatch(r":[0-9]+\.[0-9]+", owner):
            raise BusError("ambiguous logind owner")
        return bus_id, owner

    def list_sessions(self, owner):
        with self._call(owner.encode("ascii"), ROOT, MANAGER, b"ListSessions") as reply:
            return decode_sessions(reply)

    def properties(self, owner, path):
        with self._call(owner.encode("ascii"), path.encode("ascii"), PROPERTIES, b"GetAll", SESSION) as reply:
            return decode_properties(reply)

    def drain(self):
        for _ in range(MAX_DRAIN):
            self.deadline.remaining()
            if not _checked(self.native.process(self.bus, None), "D-Bus connection lost"):
                return
        raise BusError("D-Bus event backlog exceeded")

    def wait_for_change(self, seconds):
        """Wait within the original deadline; periodic fallback catches missed signals."""
        import time
        end = time.monotonic() + seconds
        start = self.changes
        while True:
            self.drain()
            if self.changes != start:
                return True
            remaining = end - time.monotonic()
            if remaining <= 0:
                return False
            _checked(self.native.wait(self.bus, self._us(remaining)), "D-Bus wait failed")
