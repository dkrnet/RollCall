# SPDX-License-Identifier: AGPL-3.0-only
"""Repository-side Phase 1 configuration; no database access or authorization."""

from dataclasses import dataclass
from pathlib import Path

from rollcall.common.config import (
    DATA_DIRECTORY, RUNTIME_DIRECTORY, ConfigurationError, PathLike, log_level_setting, path_setting,
    read_config, seconds_setting, string_setting, boolean_setting,
)


@dataclass(frozen=True)
class ServerConfig:
    data_directory: Path = DATA_DIRECTORY
    runtime_directory: Path = RUNTIME_DIRECTORY
    auditors_group: str = "rollcall_auditors"
    admins_group: str = "rollcall_admins"
    enrollment_group: str = "rollcall_enrollment"
    local_group: str = "rollcall_local"
    stale_host_seconds: float = 180
    prolonged_closing_seconds: float = 900
    log_level: str = "INFO"
    request_timeout_seconds: float = 5
    nss_timeout_seconds: float = 1
    api_enrollment: bool = False
    remote_workers: int = 8
    local_workers: int = 2


_SCHEMA = {
    "server": ("data_directory", "runtime_directory"),
    "groups": ("auditors", "admins", "enrollment", "local_access"),
    "authorization": ("api_enrollment",),
    "timing": ("stale_host_seconds", "prolonged_closing_seconds"),
    "logging": ("level",),
    "transport": ("request_timeout_seconds", "nss_timeout_seconds", "remote_workers", "local_workers"),
}


def load_server_config(path: PathLike) -> ServerConfig:
    """Load server configuration explicitly; paths are never created here."""
    parser = read_config(path, _SCHEMA)
    defaults = ServerConfig()
    def workers(key, default):
        try:
            value = int(string_setting(parser, "transport", key, str(default)))
        except ValueError:
            raise ConfigurationError("Invalid worker count") from None
        if not 1 <= value <= 64:
            raise ConfigurationError("Worker count must be between 1 and 64")
        return value

    config = ServerConfig(
        data_directory=path_setting(parser, "server", "data_directory", defaults.data_directory),
        runtime_directory=path_setting(parser, "server", "runtime_directory", defaults.runtime_directory),
        auditors_group=string_setting(parser, "groups", "auditors", defaults.auditors_group),
        admins_group=string_setting(parser, "groups", "admins", defaults.admins_group),
        enrollment_group=string_setting(parser, "groups", "enrollment", defaults.enrollment_group),
        local_group=string_setting(parser, "groups", "local_access", defaults.local_group),
        stale_host_seconds=seconds_setting(parser, "timing", "stale_host_seconds", defaults.stale_host_seconds),
        prolonged_closing_seconds=seconds_setting(
            parser, "timing", "prolonged_closing_seconds", defaults.prolonged_closing_seconds,
        ),
        log_level=log_level_setting(parser),
        request_timeout_seconds=seconds_setting(parser, "transport", "request_timeout_seconds", defaults.request_timeout_seconds),
        nss_timeout_seconds=seconds_setting(parser, "transport", "nss_timeout_seconds", defaults.nss_timeout_seconds),
        api_enrollment=boolean_setting(parser, "authorization", "api_enrollment", defaults.api_enrollment),
        remote_workers=workers("remote_workers", defaults.remote_workers),
        local_workers=workers("local_workers", defaults.local_workers),
    )
    if not config.nss_timeout_seconds <= config.request_timeout_seconds <= 60:
        raise ConfigurationError("Transport deadline must be at most 60 seconds and bound NSS")
    return config
