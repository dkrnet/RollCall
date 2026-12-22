# SPDX-License-Identifier: AGPL-3.0-only
"""One authenticated password conversation in a root socket-activated process.

Uses the target's libpam, not password hashes. No session opening, credential
creation, command execution or database access. Unsupported conversations fail
closed. This module is never invoked by the HTTP proxy.
"""
import ctypes as C
import logging
import os
import pwd
import socket

from rollcall.common import wire
from rollcall.common.auth_protocol import AuthenticationError, UserIdentity
from rollcall.common.local_identity import SystemNSS, matched_account, peer_credentials
from rollcall.server.enrollment_auth import credentials

LOG = logging.getLogger(__name__)
SERVICE = b"rollcall-enrollment"
PAM_SUCCESS = 0
PAM_CONV_ERR = 19
PAM_PROMPT_ECHO_OFF = 1
PAM_ERROR_MSG = 3
PAM_TEXT_INFO = 4
PAM_DISALLOW_NULL_AUTHTOK = 1
PAM_USER = 2


class Message(C.Structure):
    _fields_ = [("msg_style", C.c_int), ("msg", C.c_char_p)]


class Response(C.Structure):
    _fields_ = [("resp", C.c_void_p), ("resp_retcode", C.c_int)]


Conversation = C.CFUNCTYPE(C.c_int, C.c_int, C.POINTER(C.POINTER(Message)),
                           C.POINTER(C.POINTER(Response)), C.c_void_p)


class Conv(C.Structure):
    _fields_ = [("conv", Conversation), ("appdata_ptr", C.c_void_p)]


def verify_password(username, password, *, nss=None):
    credentials(username, password)
    nss = nss or SystemNSS()
    try:
        account = nss.user_by_name(username)
        identity = UserIdentity(account.pw_name, account.pw_uid)
        matched_account(nss, identity)
    except (KeyError, OSError, ValueError, TypeError):
        LOG.warning("Enrollment PAM denied: canonical NSS account lookup failed")
        raise AuthenticationError("Enrollment authentication failed") from None

    pam = C.CDLL("libpam.so.0")
    libc = C.CDLL("libc.so.6")
    libc.calloc.argtypes = [C.c_size_t, C.c_size_t]
    libc.calloc.restype = C.c_void_p
    libc.strdup.argtypes = [C.c_char_p]
    libc.strdup.restype = C.c_void_p
    libc.free.argtypes = [C.c_void_p]
    libc.free.restype = None
    password_bytes = password.encode("utf-8")
    supplied = False
    failed = False

    @Conversation
    def conversation(count, messages, output, _data):
        nonlocal supplied, failed
        # A single password response is supported. Multiple secrets, OTP,
        # challenge-response, username prompts and password changes are not.
        if not 0 < count <= 16 or not messages or not output:
            failed = True
            return PAM_CONV_ERR
        memory = libc.calloc(count, C.sizeof(Response))
        if not memory:
            failed = True
            return PAM_CONV_ERR
        entries = C.cast(memory, C.POINTER(Response))
        success = False
        try:
            for i in range(count):
                style = messages[i].contents.msg_style
                if style == PAM_PROMPT_ECHO_OFF and not supplied:
                    entries[i].resp = libc.strdup(password_bytes)
                    if not entries[i].resp:
                        return PAM_CONV_ERR
                    supplied = True
                elif style not in (PAM_ERROR_MSG, PAM_TEXT_INFO):
                    return PAM_CONV_ERR
            output[0] = entries
            success = True
            return PAM_SUCCESS
        except Exception:
            return PAM_CONV_ERR
        finally:
            if not success:
                failed = True
                for i in range(count):
                    if entries[i].resp:
                        libc.free(entries[i].resp)
                libc.free(memory)

    handle = C.c_void_p()
    conv = Conv(conversation, None)
    pam.pam_start.argtypes = [C.c_char_p, C.c_char_p, C.POINTER(Conv), C.POINTER(C.c_void_p)]
    pam.pam_start.restype = C.c_int
    for name in ("pam_authenticate", "pam_acct_mgmt", "pam_end"):
        fn = getattr(pam, name)
        fn.argtypes = [C.c_void_p, C.c_int]
        fn.restype = C.c_int
    pam.pam_get_item.argtypes = [C.c_void_p, C.c_int, C.POINTER(C.c_void_p)]
    pam.pam_get_item.restype = C.c_int
    status = pam.pam_start(SERVICE, identity.username.encode("utf-8"), C.byref(conv), C.byref(handle))
    if status != PAM_SUCCESS:
        LOG.warning("Enrollment PAM denied: pam_start failed (status %d)", status)
        raise AuthenticationError("Enrollment authentication failed")
    try:
        status = pam.pam_authenticate(handle, PAM_DISALLOW_NULL_AUTHTOK)
        if status != PAM_SUCCESS or not supplied or failed:
            LOG.warning("Enrollment PAM denied: password authentication or conversation failed (status %d)", status)
            raise AuthenticationError("Enrollment authentication failed")
        status = pam.pam_acct_mgmt(handle, PAM_DISALLOW_NULL_AUTHTOK)
        if status != PAM_SUCCESS or failed:
            LOG.warning("Enrollment PAM denied: account policy or conversation failed (status %d)", status)
            raise AuthenticationError("Enrollment authentication failed")
        name = C.c_void_p()
        status = pam.pam_get_item(handle, PAM_USER, C.byref(name))
        if status != PAM_SUCCESS or not name.value or C.string_at(name).decode("utf-8") != identity.username:
            LOG.warning("Enrollment PAM denied: canonical PAM identity changed")
            raise AuthenticationError("Enrollment identity changed")
        try:
            matched_account(nss, identity)
        except (KeyError, OSError, ValueError, TypeError):
            LOG.warning("Enrollment PAM denied: final NSS identity lookup failed")
            raise AuthenticationError("Enrollment authentication failed") from None
        return identity
    finally:
        pam.pam_end(handle, status)


def serve(connection, *, repository_uid, authenticate=verify_password):
    """Only the central repository UID can make this single bounded request."""
    if repository_uid == 0 or peer_credentials(connection).uid != repository_uid:
        return
    deadline = wire.Deadline(5)
    try:
        request = wire.receive_frame(connection, deadline, maximum=8192)
        wire.encode(request, maximum=8192)
        wire.object_fields(request, ("username", "password"))
        identity = authenticate(*credentials(request["username"], request["password"]))
        response = {"status": 200, "body": wire.success(wire.normalized(identity))}
    except (AuthenticationError, ValueError, TypeError, KeyError, UnicodeError):
        response = {"status": 403, "body": wire.error(403)}
    except (OSError, RuntimeError):
        LOG.warning("Enrollment PAM unavailable: helper operation failed")
        response = {"status": 503, "body": wire.error(503)}
    try:
        wire.send_frame(connection, response, deadline)
    except (OSError, TimeoutError, wire.WireError):
        pass


def main():
    if os.geteuid() != 0:
        return 1
    # Accept=yes: systemd supplies the connected Unix stream as stdin.
    with socket.socket(fileno=0) as connection:
        serve(connection, repository_uid=pwd.getpwnam("rollcall").pw_uid)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
