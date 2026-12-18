# SPDX-License-Identifier: AGPL-3.0-only
"""Explicit RollCall-only console/stderr logging suitable for service capture."""

import logging
from typing import Optional, TextIO

from rollcall.common.config import ConfigurationError, LOG_LEVELS


class _RollCallHandler(logging.StreamHandler):
    """Identify handlers owned by this module rather than external callers."""


def configure_logging(level: str = "INFO", *, stream: Optional[TextIO] = None) -> logging.Logger:
    """Configure one managed handler at process startup, without altering root logging."""
    normalized = level.upper()
    if normalized not in LOG_LEVELS:
        raise ConfigurationError("Unsupported logging level")
    logger = logging.getLogger("rollcall")
    for handler in list(logger.handlers):
        if isinstance(handler, _RollCallHandler):
            logger.removeHandler(handler)
            handler.close()
    handler = _RollCallHandler(stream)
    handler.setFormatter(logging.Formatter("%(levelname)s %(name)s: %(message)s"))
    logger.addHandler(handler)
    logger.setLevel(normalized)
    logger.propagate = False
    return logger
