# SPDX-License-Identifier: AGPL-3.0-only
"""One-use graphical notice, invoked outside PAM by a session startup hook."""
import argparse
import os
import subprocess
import sys
import syslog

from rollcall.client.notice_protocol import (GRAPHICAL_ENV, NOTICE_SOCKET,
                                             GRAPHICAL_CLAIM_TIMEOUT, valid_token)
from rollcall.common import wire
from rollcall.common.worker import worker_command
from rollcall.common.cli import absolute_path, protected_local_call
from rollcall.common.config import RUNTIME_DIRECTORY

DIALOG_SECONDS = 120


def validate(result):
    result = wire.object_fields(result, ("text", "dialog_modal"))
    text = result["text"]
    if (type(text) is not str or not 0 < len(text) <= 20000
            or any(c != "\n" and not 32 <= ord(c) < 127 for c in text)
            or type(result["dialog_modal"]) is not bool):
        raise ValueError("Invalid graphical notice")
    return result


def journal_stage(message):
    # Fixed categories only; never log notice contents, tokens, paths or exceptions.
    try:
        syslog.openlog("rollcall-graphical")
        syslog.syslog(syslog.LOG_INFO, message)
    except (OSError, RuntimeError):
        pass


def main(argv=None, *, call=protected_local_call, run=subprocess.run, environ=None, uid=os.getuid,
         euid=os.geteuid, report=journal_stage):
    parser = argparse.ArgumentParser(description="Display the current graphical PAM login notice")
    parser.add_argument("--socket", type=absolute_path, default=RUNTIME_DIRECTORY / NOTICE_SOCKET)
    parser.add_argument("--diagnostics", action="store_true", help="Print fixed diagnostic stages to stderr")
    args = parser.parse_args(argv)

    def stage(category):
        message = "RollCall graphical notice: " + category
        report(message)
        if args.diagnostics:
            print(message, file=sys.stderr)

    environ = os.environ if environ is None else environ
    token = environ.pop(GRAPHICAL_ENV, None)
    stage("launcher started")
    if uid() == 0 or uid() != euid():
        stage("user identity unavailable")
        return 0
    if not valid_token(token):
        stage("token absent or invalid")
        return 0
    if not (environ.get("DISPLAY") or environ.get("WAYLAND_DISPLAY")):
        stage("desktop display unavailable")
        return 0
    stage("claim requested")
    try:
        result = validate(call(args.socket, "graphical-notice", {"token": token},
                               listener_uid=0, timeout=GRAPHICAL_CLAIM_TIMEOUT))
    except TimeoutError:
        stage("claim deadline")
        return 0
    except (ValueError, OSError, RuntimeError):
        stage("claim unavailable or rejected")
        return 0
    stage("claim received; starting dialog")
    try:
        # Text never appears in argv, the environment, a temporary file or logs.
        run(worker_command("rollcall.client.gtk_notice"), input=wire.encode(result),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=DIALOG_SECONDS,
            check=True)
    except subprocess.TimeoutExpired:
        stage("dialog lifetime reached")
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        stage("dialog execution unavailable")
    else:
        stage("dialog completed")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
