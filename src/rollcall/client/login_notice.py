# SPDX-License-Identifier: AGPL-3.0-only
"""Unprivileged terminal login notice, invoked by an interactive login hook."""
import argparse
import os
import pwd
import sys

from rollcall.client.notice_protocol import (NOTICE_SOCKET, TOKEN_ENV, UNAVAILABLE, valid_token,
                                             PAM_FAILURES, unavailable, MAX_NOTICE_TEXT, CLAIM_TIMEOUT,
                                             DEFAULT_TERMINAL_COLUMNS, MAX_TERMINAL_COLUMNS)
from rollcall.common import wire
from rollcall.common.cli import absolute_path, protected_local_call
from rollcall.common.config import RUNTIME_DIRECTORY


def hush_login(environ):
    """Honor the user's quiet-login marker without reading its contents."""
    try:
        # HOME is the login shell's home directory. This is an unprivileged
        # display preference, not an identity or authorization assertion.
        # Avoid a potentially slow redundant NSS lookup on domain logins.
        home = environ.get("HOME")
        if not home or not os.path.isabs(home):
            home = pwd.getpwuid(os.getuid()).pw_dir
        if not os.path.isabs(home):
            return True
        os.stat(os.path.join(home, ".hushlogin"))
        return True
    except (FileNotFoundError, NotADirectoryError):
        return False
    except (KeyError, OSError, ValueError):
        # If quiet-login preference cannot be checked, err on the side of
        # silence. The profile's existing timeout bounds slow home access.
        return True


def terminal_columns(out):
    # The actual PTY belongs to this process, not the root reporter or PAM.
    try:
        columns = os.get_terminal_size(out.fileno()).columns
        if columns > 0:
            return min(columns, MAX_TERMINAL_COLUMNS)
    except (OSError, ValueError, AttributeError):
        pass
    return DEFAULT_TERMINAL_COLUMNS


def main(argv=None, *, call=protected_local_call, stdin=None, out=None, environ=None):
    parser = argparse.ArgumentParser(description="Display the current PAM login notice")
    parser.add_argument("--socket", type=absolute_path, default=RUNTIME_DIRECTORY / NOTICE_SOCKET)
    args = parser.parse_args(argv)
    stdin = sys.stdin if stdin is None else stdin
    production_output = out is None
    out = sys.stdout if production_output else out
    environ = os.environ if environ is None else environ
    token = environ.pop(TOKEN_ENV, None)
    # Never write to redirected stdout, SCP/SFTP or noninteractive pipelines.
    if not token or not stdin.isatty() or not out.isatty():
        return 0
    # BUGFIX: SSH handles .hushlogin separately from PAM_SILENT.
    # Suppress both notices and failure messages before the local claim.
    if hush_login(environ):
        return 0
    text = unavailable(PAM_FAILURES[token]) if token in PAM_FAILURES else UNAVAILABLE
    if valid_token(token):
        try:
            result = wire.object_fields(call(args.socket, "notice", {"token": token, "columns": terminal_columns(out)},
                                             listener_uid=0, timeout=CLAIM_TIMEOUT), ("text",))
            value = result["text"]
            if (type(value) is str and 0 < len(value) <= MAX_NOTICE_TEXT
                    and all(c == "\n" or 32 <= ord(c) < 127 for c in value)):
                text = value
        except TimeoutError:
            text = unavailable("local notice claim deadline")
        except (ValueError, OSError, RuntimeError):
            text = unavailable("local notice claim")
    if production_output:
        # Do not change the login shell's shared fd flags and never wait
        # for a flow-controlled terminal. A partial/missed notice is best effort.
        fd = None
        try:
            fd = os.open("/dev/tty", os.O_WRONLY | os.O_NONBLOCK | os.O_CLOEXEC | os.O_NOCTTY)
            if os.isatty(fd):
                os.write(fd, (text + "\n").encode("ascii"))
        except OSError:
            pass
        finally:
            if fd is not None:
                os.close(fd)
    else:
        print(text, file=out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
