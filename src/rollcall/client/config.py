# SPDX-License-Identifier: AGPL-3.0-only
"""Strict participating-host configuration; no networking or PAM interaction."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

from rollcall.common import wire
from rollcall.common.auth_protocol import uuid_id, AuthenticationError

from rollcall.common.config import (
    RUNTIME_DIRECTORY, ConfigurationError, PathLike, boolean_setting,
    log_level_setting, path_setting, read_config, seconds_setting, string_setting,
)


@dataclass(frozen=True)
class ClientConfig:
    runtime_directory: Path = RUNTIME_DIRECTORY
    repository_origin: Optional[str] = None
    host_id: Optional[str] = None
    key_path: Optional[Path] = None
    ca_file: Optional[Path] = None
    discovery_timeout_seconds: float = 5
    inventory_interval_seconds: float = 60
    inventory_jitter_seconds: float = 10
    connection_timeout_seconds: float = 2
    report_timeout_seconds: float = 5
    initial_retry_seconds: float = 5
    maximum_retry_seconds: float = 60
    display_deadline_seconds: float = 2
    dialog_modal: bool = False
    log_level: str = "INFO"
    # Reporting must remain single-flight; this is not a tunable worker count.
    concurrent_reports: int = field(default=1, init=False)


_SCHEMA = {
    "client": ("runtime_directory", "repository_origin", "host_id", "key_path", "ca_file"),
    "reporting": (
        "inventory_interval_seconds", "inventory_jitter_seconds", "discovery_timeout_seconds",
        "connection_timeout_seconds", "report_timeout_seconds",
        "initial_retry_seconds", "maximum_retry_seconds",
    ),
    "login": ("display_deadline_seconds", "dialog_modal"),
    "logging": ("level",),
}


def load_client_config(path: PathLike) -> ClientConfig:
    """Load and validate timing relationships without starting any work."""
    parser = read_config(path, _SCHEMA)
    defaults = ClientConfig()
    origin = string_setting(parser, "client", "repository_origin", "") or None
    host_id = string_setting(parser, "client", "host_id", "") or None
    try:
        if origin is not None:
            wire.https_origin(origin)
        if host_id is not None:
            uuid_id(host_id)
    except (ValueError, AuthenticationError):
        raise ConfigurationError("Invalid repository origin or enrolled host ID") from None
    config = ClientConfig(
        repository_origin=origin, host_id=host_id,
        key_path=path_setting(parser, "client", "key_path", Path("/")) if parser.has_option("client", "key_path") else None,
        ca_file=path_setting(parser, "client", "ca_file", Path("/")) if parser.has_option("client", "ca_file") else None,
        discovery_timeout_seconds=seconds_setting(
            parser, "reporting", "discovery_timeout_seconds", defaults.discovery_timeout_seconds,
        ),
        runtime_directory=path_setting(parser, "client", "runtime_directory", defaults.runtime_directory),
        inventory_interval_seconds=seconds_setting(
            parser, "reporting", "inventory_interval_seconds", defaults.inventory_interval_seconds,
        ),
        inventory_jitter_seconds=seconds_setting(
            parser, "reporting", "inventory_jitter_seconds", defaults.inventory_jitter_seconds, zero_allowed=True,
        ),
        connection_timeout_seconds=seconds_setting(
            parser, "reporting", "connection_timeout_seconds", defaults.connection_timeout_seconds,
        ),
        report_timeout_seconds=seconds_setting(
            parser, "reporting", "report_timeout_seconds", defaults.report_timeout_seconds,
        ),
        initial_retry_seconds=seconds_setting(
            parser, "reporting", "initial_retry_seconds", defaults.initial_retry_seconds,
        ),
        maximum_retry_seconds=seconds_setting(
            parser, "reporting", "maximum_retry_seconds", defaults.maximum_retry_seconds,
        ),
        display_deadline_seconds=seconds_setting(
            parser, "login", "display_deadline_seconds", defaults.display_deadline_seconds,
        ),
        dialog_modal=boolean_setting(parser, "login", "dialog_modal", defaults.dialog_modal),
        log_level=log_level_setting(parser),
    )
    if not 0.1 <= config.discovery_timeout_seconds <= 60:
        raise ConfigurationError("Discovery timeout must be between 0.1 and 60 seconds")
    if not 0.001 <= config.connection_timeout_seconds <= config.report_timeout_seconds <= 60:
        raise ConfigurationError("Invalid HTTPS timeouts")
    if not .001 <= config.display_deadline_seconds <= 60:
        raise ConfigurationError("Display deadline must be between 0.001 and 60 seconds")
    if config.maximum_retry_seconds > 3600 or config.inventory_interval_seconds > 86400:
        raise ConfigurationError("Reporter scheduling interval exceeds limit")
    if config.inventory_jitter_seconds >= config.inventory_interval_seconds:
        raise ConfigurationError("Inventory jitter must be less than inventory interval")
    if config.connection_timeout_seconds > config.report_timeout_seconds:
        raise ConfigurationError("Connection timeout must not exceed total report timeout")
    if config.initial_retry_seconds > config.maximum_retry_seconds:
        raise ConfigurationError("Initial retry delay must not exceed maximum retry delay")
    return config
