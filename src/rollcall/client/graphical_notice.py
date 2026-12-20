# SPDX-License-Identifier: AGPL-3.0-only
"""One-use graphical notice, invoked outside PAM by a session startup hook."""
import argparse
import os
import subprocess
import sys

from rollcall.client.notice_protocol import GRAPHICAL_ENV, NOTICE_SOCKET, valid_token
from rollcall.common import wire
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


def main(argv=None, *, call=protected_local_call, run=subprocess.run, environ=None, uid=os.getuid,
         euid=os.geteuid):
    parser = argparse.ArgumentParser(description="Display the current graphical PAM login notice")
    parser.add_argument("--socket", type=absolute_path, default=RUNTIME_DIRECTORY / NOTICE_SOCKET)
    args = parser.parse_args(argv)
    environ = os.environ if environ is None else environ
    token = environ.pop(GRAPHICAL_ENV, None)
    if (uid() == 0 or uid() != euid() or not valid_token(token)
            or not (environ.get("DISPLAY") or environ.get("WAYLAND_DISPLAY"))):
        return 0
    try:
        result = validate(call(args.socket, "graphical-notice", {"token": token},
                               listener_uid=0, timeout=.5))
        # Text never appears in argv, the environment, a temporary file or logs.
        run([sys.executable, "-m", "rollcall.client.gtk_notice"], input=wire.encode(result),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=DIALOG_SECONDS,
            check=True)
    except (ValueError, OSError, RuntimeError, subprocess.SubprocessError):
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
