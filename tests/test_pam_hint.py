# SPDX-License-Identifier: AGPL-3.0-only
"""Phase 9 lifecycle intake: FR-PAM-001/003/004, RT-PAM-001/003.

Only isolated socketpairs/temp paths and a mock PAM header in ordinary CI.
No real PAM transaction, host account or system stack modification.
"""
import array
import ctypes
import errno
import os
from pathlib import Path
import shutil
import socket
import struct
import sys
import subprocess
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import Mock

from rollcall.client.pam_hint import PAM_HINT_SOCKET, PamHintListener, receive_hint


def named_datagrams_available():
    # Some hosted CI sandboxes forbid named AF_UNIX datagram creation but
    # permit socketpair. Normal Linux and target RHEL must run these tests.
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM):
            return True
    except OSError as exc:
        if exc.errno in (errno.EPERM, errno.EACCES):
            return False
        raise


def credential(user=0, pid=123):
    return socket.SOL_SOCKET, socket.SCM_CREDENTIALS, struct.pack("=iII", pid, user, 0)


class HintTests(unittest.TestCase):
    def test_root_hints_only(self):
        wake = Mock()
        for message in (b"O", b"C"):
            connection = Mock()
            connection.recvmsg.return_value = message, [credential()], 0, None
            self.assertTrue(receive_hint(connection, wake))
        self.assertEqual(wake.call_count, 2)

    def test_malformed_or_unauthorized_frames(self):
        for message, controls, flags in [
            (b"O", [credential(1000)], 0),
            (b"O", [credential(pid=0)], 0),
            (b"O", [], 0),
            (b"O", [credential(), credential()], 0),
            (b"X", [credential()], 0),
            (b"O", [credential()], socket.MSG_TRUNC),
            (b"C", [credential()], socket.MSG_CTRUNC),
            (b"C", [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS, b"bad")], 0),
        ]:
            with self.subTest(message=message, controls=controls, flags=flags):
                connection, wake = Mock(), Mock()
                connection.recvmsg.return_value = message, controls, flags, None
                self.assertFalse(receive_hint(connection, wake))
                wake.assert_not_called()

    def test_descriptor_is_closed_even_when_truncated(self):
        wake = Mock()
        fd = os.open(os.devnull, os.O_RDONLY)
        try:
            connection = Mock()
            connection.recvmsg.return_value = (
                b"O", [credential(), (socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                       array.array("i", [fd]).tobytes())],
                socket.MSG_CTRUNC, None,
            )
            self.assertFalse(receive_hint(connection, wake))
            wake.assert_not_called()
            with self.assertRaises(OSError):
                os.fstat(fd)
        finally:
            try:
                os.close(fd)
            except OSError:
                pass

    def test_unknown_path_not_replaced(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / PAM_HINT_SOCKET
            path.write_text("keep")
            with PamHintListener(Path(tmp), Mock()) as listener:
                self.assertIsNone(listener.thread)
            self.assertEqual(path.read_text(), "keep")

    def test_real_kernel_credentials_not_claimed_identity(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        with left, right:
            right.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            right.settimeout(1)
            wake = Mock()
            left.send(b"O")
            self.assertEqual(receive_hint(right, wake), os.getuid() == 0)
            self.assertEqual(wake.call_count, int(os.getuid() == 0))

    @unittest.skipUnless(named_datagrams_available(), "sandbox blocks named Unix datagrams")
    def test_listener_socket_mode_lifecycle_and_unknown_path(self):
        with TemporaryDirectory() as tmp:
            runtime = Path(tmp)
            path = runtime / PAM_HINT_SOCKET
            wake = threading.Event()
            with PamHintListener(runtime, wake.set) as listener:
                self.assertIsNotNone(listener.thread)
                self.assertEqual(path.stat().st_mode & 0o777, 0o600)
                with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sender:
                    sender.sendto(b"O", str(path))
                self.assertEqual(wake.wait(.4), os.getuid() == 0)
            self.assertFalse(path.exists())
            path.write_text("keep")
            with PamHintListener(runtime, wake.set) as listener:
                self.assertIsNone(listener.thread)
            self.assertEqual(path.read_text(), "keep")


@unittest.skipUnless(shutil.which("cc"), "C compiler unavailable")
class NativeHintTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = TemporaryDirectory()
        cls.addClassCleanup(cls.temp.cleanup)
        base = Path(cls.temp.name)
        include = base / "security"
        include.mkdir()
        # Test-only declarations; CI separately compiles against vendor
        # Linux-PAM headers to catch actual ABI/header mistakes.
        (include / "pam_modules.h").write_text(
            "#define PAM_EXTERN extern\n#define PAM_SUCCESS 0\n"
            "typedef struct pam_handle pam_handle_t;\n"
        )
        (base / "fixture.c").write_text(
            "#include <sys/types.h>\nstatic uid_t user;\n"
            "void set_fixture_uid(uid_t uid) { user=uid; }\n"
            "uid_t fixture_uid(void) { return user; }\n"
            "void rollcall_login_notice(void *p,int f,int a,const char **v) {(void)p;(void)f;(void)a;(void)v;}\n"
        )
        source = Path(__file__).resolve().parents[1] / "pam/pam_rollcall.c"
        library = base / "fixture.so"
        subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
                        "-Dgetuid=fixture_uid", "-Dgeteuid=fixture_uid",
                        "-I", str(base), str(source), str(base / "fixture.c"),
                        "-o", str(library)], check=True, capture_output=True)
        cls.lib = ctypes.CDLL(str(library))
        cls.lib.set_fixture_uid.argtypes = [ctypes.c_uint]
        for name in ("pam_sm_open_session", "pam_sm_close_session"):
            func = getattr(cls.lib, name)
            func.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
                             ctypes.POINTER(ctypes.c_char_p)]
            func.restype = ctypes.c_int

    def invoke(self, name, *arguments, user=0):
        self.lib.set_fixture_uid(user)
        args = (ctypes.c_char_p * len(arguments))(*arguments)
        return getattr(self.lib, name)(None, 0, len(arguments), args)

    def test_native_missing_listener_always_succeeds(self):
        with TemporaryDirectory() as tmp:
            argument = b"socket=" + os.fsencode(Path(tmp) / "absent.sock")
            for name in ("pam_sm_open_session", "pam_sm_close_session"):
                self.assertEqual(self.invoke(name, argument), 0)

    @unittest.skipUnless(named_datagrams_available(), "sandbox blocks named Unix datagrams")
    def test_native_lifecycle_and_invalid_arguments(self):
        with TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as receiver:
            path = str(Path(tmp) / "hint.sock")
            receiver.bind(path)
            receiver.settimeout(.1)
            argument = b"socket=" + os.fsencode(path)
            for name, expected in [("pam_sm_open_session", b"O"), ("pam_sm_close_session", b"C")]:
                self.assertEqual(self.invoke(name, argument), 0)
                self.assertEqual(receiver.recv(8), expected)
            for args, user in [((argument,), 1000), ((argument, b"extra"), 0),
                               ((b"socket=relative",), 0), ((b"socket=/" + b"a"*150,), 0)]:
                self.assertEqual(self.invoke("pam_sm_open_session", *args, user=user), 0)
            with self.assertRaises(socket.timeout):
                receiver.recv(8)

    @unittest.skipUnless(named_datagrams_available(), "sandbox blocks named Unix datagrams")
    def test_missing_socket_and_full_queue_never_wait(self):
        # Run in a disposable child so a regression that blocks cannot
        # hang the unit-test process.
        with TemporaryDirectory() as tmp:
            child = """
import ctypes, os, socket, sys
lib = ctypes.CDLL(sys.argv[1])
func = lib.pam_sm_close_session
func.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
                 ctypes.POINTER(ctypes.c_char_p)]
path = sys.argv[2]
args = (ctypes.c_char_p * 1)(b'socket=' + os.fsencode(path))
assert func(None, 0, 1, args) == 0
with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as server:
    server.bind(path)
    for _ in range(128):
        assert func(None, 0, 1, args) == 0
"""
            result = subprocess.run(
                [sys.executable, "-c", child, self.lib._name, str(Path(tmp)/"full.sock")],
                capture_output=True, text=True, timeout=3,
            )
            self.assertEqual(result.returncode, 0, result.stderr)

@unittest.skipUnless(shutil.which("cc"), "C compiler unavailable")
class NativeSyscallTests(unittest.TestCase):
    def test_exact_nonblocking_send_and_fail_open(self):
        with TemporaryDirectory() as tmp:
            base = Path(tmp)
            (base / "security").mkdir()
            (base / "security/pam_modules.h").write_text(
                "#define PAM_EXTERN extern\n#define PAM_SUCCESS 0\n"
                "typedef struct pam_handle pam_handle_t;\n"
            )
            (base / "fixture.c").write_text(r"""
#include <errno.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/types.h>
#include <unistd.h>

static uid_t user;
static int fail, sockets, sends, closes, bad;
static char event;
static char path[108];
void reset(uid_t u, int f) {
    user=u; fail=f; sockets=sends=closes=bad=0; event=0; path[0]=0;
}
uid_t fixture_uid(void) { return user; }
int fixture_socket(int domain, int type, int protocol) {
    ++sockets;
    if (domain != AF_UNIX || type != (SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC)
        || protocol != 0) ++bad;
    if (fail==1) { errno=EACCES; return -1; }
    return 8;
}
ssize_t fixture_sendto(int fd, const void *buffer, size_t n, int flags,
                        const struct sockaddr *addr, socklen_t length) {
    const struct sockaddr_un *un = (const struct sockaddr_un *)addr;
    ++sends;
    if (fd!=8 || n!=1 || flags!=(MSG_DONTWAIT|MSG_NOSIGNAL) ||
        un->sun_family!=AF_UNIX || length<=sizeof(un->sun_family) ||
        length>sizeof(*un)) ++bad;
    event=*(const char *)buffer;
    memcpy(path, un->sun_path, sizeof(path));
    if (fail==2) { errno=EAGAIN; return -1; }
    return 1;
}
void rollcall_login_notice(void *p,int f,int a,const char **v) {(void)p;(void)f;(void)a;(void)v;}
int fixture_close(int fd) { ++closes; if (fd!=8) ++bad; return 0; }
int calls(void) { return sockets*100 + sends*10 + closes; }
int errors(void) { return bad; }
int byte(void) { return event; }
const char *destination(void) { return path; }
""")
            source = Path(__file__).resolve().parents[1] / "pam/pam_rollcall.c"
            library = base / "fixture.so"
            subprocess.run([
                "cc", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
                "-Dgetuid=fixture_uid", "-Dgeteuid=fixture_uid",
                "-Dsocket=fixture_socket", "-Dsendto=fixture_sendto", "-Dclose=fixture_close",
                "-I", str(base), str(source), str(base / "fixture.c"), "-o", str(library),
            ], check=True, capture_output=True)
            lib = ctypes.CDLL(str(library))
            lib.reset.argtypes = [ctypes.c_uint, ctypes.c_int]
            lib.destination.restype = ctypes.c_char_p
            for name, event in (("pam_sm_open_session", ord("O")),
                                ("pam_sm_close_session", ord("C"))):
                func = getattr(lib, name)
                func.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int,
                                 ctypes.POINTER(ctypes.c_char_p)]
                for user, fail, args, calls in [
                    (0, 0, (), 111), (0, 0, (b"socket=/run/rollcall-test/pam-hint.sock",), 111),
                    (0, 2, (), 111), (0, 1, (), 100), (1000, 0, (), 0),
                    (0, 0, (b"socket=relative",), 0), (0, 0, (b"socket=/" + b"a"*150,), 0),
                    (0, 0, (b"unknown",), 0), (0, 0, (b"socket=/run/a", b"extra"), 0),
                ]:
                    lib.reset(user, fail)
                    arguments = (ctypes.c_char_p * len(args))(*args)
                    self.assertEqual(func(None, 0, len(args), arguments), 0)
                    self.assertEqual(lib.calls(), calls)
                    self.assertEqual(lib.errors(), 0)
                    if calls == 111:
                        self.assertEqual(lib.byte(), event)
                        self.assertEqual(lib.destination(), args[0][7:] if args else
                                         b"/run/rollcall/pam-hint.sock")
