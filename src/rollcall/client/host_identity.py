# SPDX-License-Identifier: AGPL-3.0-only
"""Local host identity and supervised, optional corroborating attributes."""
import ipaddress
import json
import socket
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from rollcall.common import wire
from rollcall.common.worker import worker_command
from rollcall.common.auth_protocol import machine_derivative, uuid_id
from rollcall.common.models import HostAttributes


@dataclass(frozen=True)
class HostIdentity:
    host_id: str
    boot_id: str
    machine_derivative: str

    @classmethod
    def local(cls, host_id, *, machine_path=Path("/etc/machine-id"),
              boot_path=Path("/proc/sys/kernel/random/boot_id")):
        boot, derivative = local_identifiers(machine_path=machine_path, boot_path=boot_path)
        return cls(uuid_id(host_id), boot, derivative)


def local_identifiers(*, machine_path=Path("/etc/machine-id"), boot_path=Path("/proc/sys/kernel/random/boot_id")):
    def read(path):
        with path.open("r", encoding="ascii") as source:
            return source.read(64).strip()
    return uuid_id(read(boot_path)), machine_derivative(read(machine_path))


def _addresses(raw):
    addresses = set()
    rows = json.loads(raw)
    for row in rows:
        if row.get("link_type") == "ether" and "address" in row:
            addresses.add(("mac", row["address"]))
        for address in row.get("addr_info", ()):
            if "local" in address:
                addresses.add(("ip", str(ipaddress.ip_address(address["local"]))))
    return tuple(sorted(addresses))[:128]


def collect_attributes(*, timeout):
    """Two directly supervised workers under one deadline; no nested children."""
    deadline = wire.Deadline(timeout)
    try:
        child = subprocess.run(worker_command("rollcall.client.host_identity"),
                               stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               timeout=deadline.remaining(), check=True)
        names = wire.object_fields(wire.decode(child.stdout), ("hostname", "fqdn"))
        # iproute is optional corroboration, not a required dependency or proof.
        result = subprocess.run(["/usr/sbin/ip", "-j", "address", "show"],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                check=True, timeout=deadline.remaining())
        deadline.remaining()
        return HostAttributes(names["hostname"], names["fqdn"], _addresses(result.stdout))
    except (OSError, ValueError, TypeError, AttributeError, subprocess.SubprocessError):
        # Do not erase prior attributes on an unavailable enumeration.
        return None


if __name__ == "__main__":
    sys.stdout.buffer.write(wire.encode({"hostname": socket.gethostname(), "fqdn": socket.getfqdn()}))
