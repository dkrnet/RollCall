# SPDX-License-Identifier: AGPL-3.0-only
"""Keep bounded Python workers within the trusted parent import boundary."""
import sys


def worker_command(module):
    # BUGFIX: interpreter flags are not inherited by subprocesses. Packaged
    # launchers use -I; source tests need their explicitly supplied PYTHONPATH.
    # Both paths must disable per-user site packages.
    return [sys.executable, "-I" if sys.flags.isolated else "-s", "-m", module]
