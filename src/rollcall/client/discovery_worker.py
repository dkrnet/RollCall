# SPDX-License-Identifier: AGPL-3.0-only
"""Private bounded subprocess; no privileged service, configuration or network access."""
import os
import sys
from dataclasses import asdict, replace

from rollcall.client.discovery import Inventory, _capture_timeout, collect
from rollcall.client.sd_bus import LogindBus, BusError
from rollcall.common import wire


def main():
    os.environ.pop("DBUS_SYSTEM_BUS_ADDRESS", None)
    try:
        request = wire.object_fields(wire.decode(sys.stdin.buffer.read(4097), maximum=4096),
                                     ("timeout_ms", "wait_ms"))
        if any(type(value) is not int for value in request.values()):
            raise ValueError("Invalid timing")
        timeout, wait = request["timeout_ms"] / 1000, request["wait_ms"] / 1000
        _capture_timeout(timeout, wait)
        deadline = wire.Deadline(timeout)
        with LogindBus(deadline) as bus:
            inventory = collect(bus, deadline, wait=wait)
            inventory = replace(inventory, signals=tuple(sorted(bus.signal_kinds)))
    except TimeoutError:
        inventory = Inventory(False, failure="deadline")
    except (BusError, OSError, ValueError, TypeError):
        inventory = Inventory(False, failure="unavailable")
    try:
        data = wire.encode(asdict(inventory))
    except wire.LimitExceeded:
        data = wire.encode(asdict(Inventory(False, failure="limit")))
    sys.stdout.buffer.write(data)


if __name__ == "__main__":
    main()
