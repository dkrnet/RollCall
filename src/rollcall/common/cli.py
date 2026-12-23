# SPDX-License-Identifier: AGPL-3.0-only
"""Shared parser and bounded Unix client for ordinary and repository-local CLIs."""
import argparse
import math
import re
import stat
import sys
from pathlib import Path

from rollcall import __version__
from rollcall.common import wire
from rollcall.common.auth_protocol import AuthenticationError, identifier, uid, uuid_id
from rollcall.common.cli_output import error_result, json_result, render_view, validate_view
from rollcall.common.ipc import local_call
from rollcall.common.models import MAX_AGE_SECONDS, QuerySpec


def positive_timeout(value):
    try:
        result = float(value)
        if not math.isfinite(result) or not .1 <= result <= 60:
            raise ValueError
        return result
    except ValueError:
        raise argparse.ArgumentTypeError("timeout must be between 0.1 and 60 seconds") from None


def numeric_uid(value):
    try:
        return uid(int(value))
    except (ValueError, AuthenticationError):
        raise argparse.ArgumentTypeError("invalid numeric UID") from None


def minimum_age(value):
    match = re.fullmatch(r"([0-9]{1,13})([smhdw]?)", value)
    if match:
        amount, unit = match.groups()
        seconds = int(amount) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}[unit]
        if seconds <= MAX_AGE_SECONDS:
            return seconds
    raise argparse.ArgumentTypeError("minimum age must be nonnegative whole seconds or an integer with s/m/h/d/w suffix, within range")


def host_uuid(value):
    try:
        return uuid_id(value)
    except AuthenticationError:
        raise argparse.ArgumentTypeError("expected canonical UUID") from None


def absolute_path(value):
    path = Path(value)
    if not path.is_absolute():
        raise argparse.ArgumentTypeError("socket path must be absolute")
    return path


def parser_for(prog, default_socket):
    parser = argparse.ArgumentParser(prog=prog)
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--socket", type=absolute_path, default=default_socket)
    parser.add_argument("--timeout", type=positive_timeout, default=5.0)
    sub = parser.add_subparsers(dest="command")
    for name in ("list", "hosts", "status"):
        command = sub.add_parser(name, help={"list":"list known sessions","hosts":"list visible hosts",
                                            "status":"summarize reporting status"}[name])
        command.add_argument("--all", action="store_true", help="request centrally authorized all-session visibility")
        command.add_argument("--host", help="exact host UUID, hostname or FQDN")
        if name == "list":
            command.add_argument("--user", help="filter exact username (does not grant access)")
            command.add_argument("--uid", type=numeric_uid, help="filter numeric UID")
            command.add_argument("--min-age", type=minimum_age, metavar="AGE",
                                 help="minimum session age inclusive (seconds or e.g. 30m, 8h, 7d, 2w)")
        command.add_argument("--verbose", action="store_true")
        command.add_argument("--json", action="store_true", dest="as_json")
    return parser, sub


def query_from_args(args):
    host_id = host_name = None
    if getattr(args, "host", None) is not None:
        try:
            host_id = uuid_id(args.host)
        except AuthenticationError:
            host_name = identifier(args.host, maximum=256)
    return QuerySpec(all_sessions=getattr(args,"all",False), host_id=host_id, host_name=host_name,
                     username=getattr(args,"user",None), uid=getattr(args,"uid",None),
                     view=args.command or "list", min_age_seconds=getattr(args,"min_age",None))


def protected_local_call(path, operation, body, *, listener_uid, timeout):
    # Validate the root-created socket and all ancestors; SO_PEERCRED in
    # local_call independently verifies the actual connected listener.
    path = Path(path)
    if not path.is_absolute():
        raise AuthenticationError("Absolute socket path required")
    for candidate in (path, *path.parents):
        info = candidate.lstat()
        if (info.st_uid != 0 or (not stat.S_ISSOCK(info.st_mode) if candidate == path
                                else not stat.S_ISDIR(info.st_mode) or bool(info.st_mode & 0o022))):
            raise AuthenticationError("Unprotected local socket")
    return local_call(path,operation,body,listener_uid=listener_uid,timeout=timeout)


def invoke(args, operation, body, *, call=protected_local_call, out=None, err=None, mutation=False):
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    as_json = getattr(args,"as_json",False)
    try:
        result = call(args.socket, operation, body, listener_uid=0, timeout=args.timeout)
        if operation == "query":
            validate_view(result)
            if as_json:
                json_result(result, out)
            else:
                render_view(result,args.command or "list",verbose=getattr(args,"verbose",False),out=out)
        elif as_json:
            json_result(result,out)
        else:
            # Administrative results are typically small, structured and scriptable.
            import json
            print(json.dumps(result, ensure_ascii=True, indent=2, sort_keys=True), file=out)
        return 0
    except wire.RemoteError as exc:
        code = exc.code
        exit_code = 3 if exc.status == 403 else (5 if exc.status in (400,404,405,409,413,415) else 4)
    except AuthenticationError:
        code, exit_code = "not_authorized", 3
    except (OSError, ValueError, TypeError, KeyError, RuntimeError):
        code, exit_code = "unavailable", 4
    error_result(code, as_json=as_json, out=out, err=err, uncertain=mutation and exit_code == 4)
    return exit_code


def run_query(parser, args, *, call=protected_local_call, out=None, err=None):
    try:
        query = query_from_args(args)
    except (ValueError, AuthenticationError):
        parser.error("invalid query filter")
    return invoke(args, "query", wire.normalized(query), call=call, out=out, err=err)
