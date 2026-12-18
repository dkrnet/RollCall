# SPDX-License-Identifier: AGPL-3.0-only
"""Reusable unprivileged pytest fixtures; all state lives under tmp_path."""

import pytest


@pytest.fixture
def config_file(tmp_path):
    """Create a separate UTF-8 configuration file per test invocation."""
    def write(text, name="settings.conf"):
        path = tmp_path / name
        path.write_text(text, encoding="utf-8")
        return path

    return write
