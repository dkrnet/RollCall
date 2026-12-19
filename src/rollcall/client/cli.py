# SPDX-License-Identifier: AGPL-3.0-only
"""Unprivileged session CLI; never opens private keys or accepts an identity claim."""
import os
import sys

from rollcall.client.host_identity import local_identifiers, collect_attributes
from rollcall.client.query_helper import QUERY_SOCKET
from rollcall.common import wire
from rollcall.common.cli import parser_for, protected_local_call, run_query
from rollcall.common.cli_output import error_result, json_result
from rollcall.common.config import RUNTIME_DIRECTORY


def main(argv=None, *, call=protected_local_call, out=None, err=None):
    parser, sub = parser_for("rollcall", RUNTIME_DIRECTORY / QUERY_SOCKET)
    sub.add_parser("enrollment-info", help="root-only local identity preparation; no enrollment")
    args = parser.parse_args(argv)
    if args.command != "enrollment-info":
        return run_query(parser,args,call=call,out=out,err=err)
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    if os.geteuid() != 0:
        error_result("not_authorized", as_json=True, out=out, err=err)
        return 3
    try:
        boot, derivative = local_identifiers()
        attributes = collect_attributes(timeout=args.timeout)
        json_result({"boot_id":boot,"derived_machine_id":derivative,
                     "attributes":wire.normalized(attributes) if attributes is not None else None},out)
        return 0
    except (OSError, ValueError):
        error_result("unavailable",as_json=True,out=out,err=err)
        return 4


if __name__ == "__main__":
    raise SystemExit(main())
