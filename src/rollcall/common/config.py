# SPDX-License-Identifier: AGPL-3.0-only
"""Strict, explicit configuration loading; no implicit reads or directory creation."""

import configparser
import math
from pathlib import Path
from typing import Mapping, Collection, Union

SERVER_CONFIG_PATH = Path("/etc/rollcall/server.conf")
CLIENT_CONFIG_PATH = Path("/etc/rollcall/client.conf")
DATA_DIRECTORY = Path("/var/lib/rollcall")
RUNTIME_DIRECTORY = Path("/run/rollcall")
LOG_LEVELS = frozenset(("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"))
PathLike = Union[str, Path]


class ConfigurationError(ValueError):
    """Invalid configuration. Messages must not expose configuration values."""


def read_config(path: PathLike, schema: Mapping[str, Collection[str]]) -> configparser.ConfigParser:
    """Read a specified file, rejecting ambiguous or unknown settings."""
    parser = configparser.ConfigParser(
        interpolation=None, strict=True, empty_lines_in_values=False,
    )
    try:
        with Path(path).open("r", encoding="utf-8") as source:
            parser.read_file(source)
    except (OSError, UnicodeError, configparser.Error):
        # Parser exceptions can include whole input lines; never disclose them.
        raise ConfigurationError("Could not read configuration or invalid INI syntax") from None

    if parser.defaults():
        raise ConfigurationError("Configuration does not allow DEFAULT settings")
    for section in parser.sections():
        if section not in schema:
            raise ConfigurationError("Unknown configuration section")
        for key, value in parser.items(section):
            if key not in schema[section]:
                raise ConfigurationError(f"Unknown configuration option in [{section}]")
            if not value or any(ord(char) < 32 or ord(char) == 127 for char in value):
                raise ConfigurationError(f"Invalid value for [{section}] {key}")
    return parser


def string_setting(parser: configparser.ConfigParser, section: str, key: str, default: str) -> str:
    return parser.get(section, key, fallback=default)


def path_setting(parser: configparser.ConfigParser, section: str, key: str, default: Path) -> Path:
    path = Path(string_setting(parser, section, key, str(default)))
    if not path.is_absolute():
        raise ConfigurationError(f"[{section}] {key} must be an absolute path")
    return path


def seconds_setting(
    parser: configparser.ConfigParser, section: str, key: str, default: float,
    *, zero_allowed: bool = False,
) -> float:
    """Read finite durations; zero is valid only for an explicitly optional delay."""
    try:
        value = float(string_setting(parser, section, key, str(default)))
    except ValueError:
        raise ConfigurationError(f"[{section}] {key} must be numeric") from None
    if not math.isfinite(value) or value < 0 or (value == 0 and not zero_allowed):
        raise ConfigurationError(f"[{section}] {key} must be finite and positive (zero only if allowed)")
    return value


def boolean_setting(parser: configparser.ConfigParser, section: str, key: str, default: bool) -> bool:
    try:
        return parser.getboolean(section, key, fallback=default)
    except ValueError:
        raise ConfigurationError(f"[{section}] {key} must be a boolean") from None


def log_level_setting(parser: configparser.ConfigParser) -> str:
    level = string_setting(parser, "logging", "level", "INFO").upper()
    if level not in LOG_LEVELS:
        raise ConfigurationError("[logging] level must be a supported logging level")
    return level
