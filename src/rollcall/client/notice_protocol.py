# SPDX-License-Identifier: AGPL-3.0-only
"""Lightweight user-side login notice contract (no HTTPS or NSS worker imports)."""
NOTICE_SOCKET = "pam-notice.sock"
TOKEN_ENV = "ROLLCALL_LOGIN_TOKEN"
GRAPHICAL_ENV = "ROLLCALL_GRAPHICAL_TOKEN"
UNAVAILABLE = "RollCall: session information unavailable."
TOKEN_BYTES = 32
CLAIM_TIMEOUT = .5
# Asynchronous desktop startup is outside the synchronous PAM/terminal budget.
GRAPHICAL_CLAIM_TIMEOUT = 15.0
GRAPHICAL_NSS_TIMEOUT = 10.0
MAX_NOTICE_TEXT = 20000
DEFAULT_TERMINAL_COLUMNS = 80
MAX_TERMINAL_COLUMNS = 10000
# Only fixed categories, never echo PAM environment contents or exceptions.
PAM_FAILURES = {
    "unavailable": "PAM handoff",
    "unavailable:identity": "PAM identity",
    "unavailable:socket": "PAM socket connection",
    "unavailable:peer": "PAM socket peer verification",
    "unavailable:handoff": "PAM token handoff or deadline",
}


def valid_token(token):
    return (type(token) is str and len(token) == TOKEN_BYTES * 2
            and all(c in "0123456789abcdef" for c in token))


def unavailable(reason):
    return "RollCall: session information unavailable (" + reason + ")."
