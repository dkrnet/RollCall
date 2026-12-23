# SPDX-License-Identifier: AGPL-3.0-only
"""Repository-local administrative CLI; every write is mediated by the central authority."""
import os
import stat
from pathlib import Path

from rollcall.common import wire
from rollcall.common.auth_protocol import AuthenticationError, fingerprint, hex_digest, identifier
from rollcall.common.cli import host_uuid, invoke, numeric_uid, parser_for, protected_local_call, run_query
from rollcall.common.config import RUNTIME_DIRECTORY
from rollcall.common.host_keys import CryptoPolicy, parse_public_key
from rollcall.common.models import HostAttributes
from rollcall.server.service import LOCAL_SOCKET

MAX_PUBLIC_KEY = 65536


def public_key(path):
    # Never send a private key by mistake. The server repeats public-key validation.
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC)
    with os.fdopen(fd,"rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("Public key must be a regular file")
        data = stream.read(MAX_PUBLIC_KEY+1)
    if len(data) > MAX_PUBLIC_KEY:
        raise ValueError("Public key too large")
    return parse_public_key(data.decode("ascii").strip(), CryptoPolicy.system()).canonical_key


def _parser():
    parser, sub = parser_for("rollcall-admin", RUNTIME_DIRECTORY / LOCAL_SOCKET)
    def command(name, *, host=True, write=True, optional_reason=False):
        p = sub.add_parser(name)
        if host:
            p.add_argument("--host", required=True, help="exact host UUID, hostname or FQDN (unique match required)")
        if write:
            p.add_argument("--reason",required=not optional_reason,
                           help="Audit reason (default for routine enrollment: Initial host enrollment)"
                           if optional_reason else "Required administrative audit reason")
        p.add_argument("--json",dest="as_json",action="store_true")
        return p
    enroll = command("enroll",host=False,optional_reason=True)
    enroll.add_argument("--machine-derivative",required=True)
    enroll.add_argument("--hostname")
    enroll.add_argument("--fqdn")
    enroll.add_argument("--ip",action="append",default=[])
    enroll.add_argument("--mac",action="append",default=[])
    enroll.add_argument("--confirm-duplicate-machine",action="store_true",
                        help="Confirm independently verified separate identity; requires explicit --reason")
    rotate = command("rotate")
    for p in (enroll,rotate):
        p.add_argument("--public-key",type=Path,required=True)
        p.add_argument("--kind",choices=("ssh_host","dedicated"),default="ssh_host")
    revoke = command("revoke")
    revoke.add_argument("--credential",required=True)
    command("enable")
    command("disable")
    approve = command("approve-instance")
    approve.add_argument("--credential",required=True)
    approve.add_argument("--boot",required=True,type=host_uuid)
    prior = approve.add_mutually_exclusive_group(required=True)
    prior.add_argument("--prior-boot",type=host_uuid)
    prior.add_argument("--no-prior-boot",action="store_true")
    approve.add_argument("--confirm-independent-verification",action="store_true",required=True)
    command("enrollment-status",write=False)
    remove = command("remove")
    remove.add_argument("--boot",type=host_uuid)
    remove.add_argument("--session")
    remove.add_argument("--user")
    remove.add_argument("--uid",type=numeric_uid)
    remove.add_argument("--all-host",action="store_true")
    remove.add_argument("--confirm",action="store_true")
    return parser


def _request(args):
    command = args.command
    if command != "enroll":
        identifier(args.host, maximum=256)
    if command == "enrollment-status":
        return "enrollment_status", {"host_id":args.host}
    if command == "enroll" and args.reason is None:
        if args.confirm_duplicate_machine:
            raise ValueError("Duplicate machine enrollment requires an explicit reason")
        reason = "Initial host enrollment"
    else:
        reason = identifier(args.reason)
    body = {"reason":reason}
    if command == "enroll":
        attrs = HostAttributes(args.hostname,args.fqdn,tuple(
            [("ip", address) for address in args.ip] + [("mac", address) for address in args.mac]))
        body.update(derived_machine_id=hex_digest(args.machine_derivative), public_key=public_key(args.public_key),
                    kind=args.kind, attributes=wire.normalized(attrs),
                    confirm_duplicate_machine=args.confirm_duplicate_machine)
        return command,body
    body["host_id"] = args.host
    if command == "rotate":
        body.update(public_key=public_key(args.public_key),kind=args.kind)
    elif command == "revoke":
        body["credential_ref"] = fingerprint(args.credential)
    elif command in ("enable","disable"):
        body["enabled"] = command == "enable"
        command = "set_enabled"
    elif command == "approve-instance":
        body.update(credential_ref=fingerprint(args.credential),boot_id=args.boot,
                    expected_prior_boot=args.prior_boot)
        command = "approve_instance"
    elif command == "remove":
        key = owner = None
        if args.session is not None or args.boot is not None:
            if args.session is None or args.boot is None or args.all_host or args.user is not None or args.uid is not None:
                raise ValueError("Individual scope requires session and boot")
            key = {"host_id":args.host,"boot_id":args.boot,"session_id":identifier(args.session,maximum=256)}
        elif args.all_host:
            if args.user is not None or args.uid is not None:
                raise ValueError("Conflicting removal scopes")
        elif args.user is not None and args.uid is not None:
            owner = [identifier(args.user,maximum=256),args.uid]
        else:
            raise ValueError("Explicit removal scope required")
        if key is None and not args.confirm:
            raise ValueError("Bulk removal requires --confirm")
        body = {"scope":{"host_id":args.host,"key":key,"owner":owner},
                "reason":reason,"confirm_bulk":args.confirm}
    return command,body


def main(argv=None, *, call=protected_local_call, out=None, err=None):
    parser = _parser()
    args = parser.parse_args(argv)
    if args.command in (None,"list","hosts","status"):
        return run_query(parser,args,call=call,out=out,err=err)
    try:
        operation,body = _request(args)
    except (OSError,ValueError,AuthenticationError):
        parser.error("invalid administrative arguments, public key, scope or confirmation")
    return invoke(args,operation,body,call=call,out=out,err=err,mutation=operation!="enrollment_status")


if __name__ == "__main__":
    raise SystemExit(main())
