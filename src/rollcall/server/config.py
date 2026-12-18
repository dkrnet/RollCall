# SPDX-License-Identifier: AGPL-3.0-only
"""Repository-side Phase 1 configuration; no database access or authorization."""

from dataclasses import dataclass
from pathlib import Path

from rollcall.common.config import (
    DATA_DIRECTORY, RUNTIME_DIRECTORY, PathLike, log_level_setting, path_setting,
    read_config, seconds_setting, string_setting,
)


@dataclass(frozen=True)
class ServerConfig:
    data_directory: Path = DATA_DIRECTORY
    runtime_directory: Path = RUNTIME_DIRECTORY
    auditors_group: str = "rollcall_auditors"
    admins_group: str = "rollcall_admins"
    enrollment_group: str = "rollcall_enrollment"
    stale_host_seconds: float = 180
    prolonged_closing_seconds: float = 900
    log_level: str = "INFO"


_SCHEMA = {
    "server": ("data_directory", "runtime_directory"),
    "groups": ("auditors", "admins", "enrollment"),
    "timing": ("stale_host_seconds", "prolonged_closing_seconds"),
    "logging": ("level",),
}


def load_server_config(path: PathLike) -> ServerConfig:
    """Load server configuration explicitly; paths are never created here."""
    parser = read_config(path, _SCHEMA)
    defaults = ServerConfig()
    return ServerConfig(
        data_directory=path_setting(parser, "server", "data_directory", defaults.data_directory),
        runtime_directory=path_setting(parser, "server", "runtime_directory", defaults.runtime_directory),
        auditors_group=string_setting(parser, "groups", "auditors", defaults.auditors_group),
        admins_group=string_setting(parser, "groups", "admins", defaults.admins_group),
        enrollment_group=string_setting(parser, "groups", "enrollment", defaults.enrollment_group),
        stale_host_seconds=seconds_setting(parser, "timing", "stale_host_seconds", defaults.stale_host_seconds),
        prolonged_closing_seconds=seconds_setting(
            parser, "timing", "prolonged_closing_seconds", defaults.prolonged_closing_seconds,
        ),
        log_level=log_level_setting(parser),
    )
