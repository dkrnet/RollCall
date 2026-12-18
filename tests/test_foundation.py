# SPDX-License-Identifier: AGPL-3.0-only
"""Phase 1 tests. Trace: DEV-002/003/005/013/025/031/032/TIME/GROUP/UI; RT-001–006/060."""

import ast
import io
import logging
import tempfile
import unittest
from dataclasses import FrozenInstanceError
from pathlib import Path

import rollcall
from rollcall.client.config import ClientConfig, load_client_config
from rollcall.common.config import ConfigurationError, CLIENT_CONFIG_PATH, SERVER_CONFIG_PATH
from rollcall.common.logging import configure_logging
from rollcall.server.config import ServerConfig, load_server_config


class ConfigurationTests(unittest.TestCase):
    """Independent temporary-directory fixtures (also collected by pytest)."""

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)

    def config(self, text, name="settings.conf"):
        path = self.directory / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_client_defaults_rt_time_001(self):
        config = load_client_config(self.config(""))
        self.assertEqual(config, ClientConfig())
        self.assertEqual(config.inventory_interval_seconds, 60)
        self.assertEqual(config.inventory_jitter_seconds, 10)
        self.assertEqual(config.connection_timeout_seconds, 2)
        self.assertEqual(config.report_timeout_seconds, 5)
        self.assertEqual(config.initial_retry_seconds, 5)
        self.assertEqual(config.maximum_retry_seconds, 60)
        self.assertEqual(config.display_deadline_seconds, 2)
        self.assertEqual(config.concurrent_reports, 1)
        self.assertFalse(config.dialog_modal)
        self.assertEqual(config.runtime_directory, Path("/run/rollcall"))
        self.assertEqual(CLIENT_CONFIG_PATH, Path("/etc/rollcall/client.conf"))

    def test_server_defaults_rt_group_and_time(self):
        config = load_server_config(self.config(""))
        self.assertEqual(config, ServerConfig())
        self.assertEqual(config.data_directory, Path("/var/lib/rollcall"))
        self.assertEqual(config.runtime_directory, Path("/run/rollcall"))
        self.assertEqual(config.auditors_group, "rollcall_auditors")
        self.assertEqual(config.admins_group, "rollcall_admins")
        self.assertEqual(config.enrollment_group, "rollcall_enrollment")
        self.assertEqual(config.stale_host_seconds, 180)
        self.assertEqual(config.prolonged_closing_seconds, 900)
        self.assertEqual(SERVER_CONFIG_PATH, Path("/etc/rollcall/server.conf"))

    def test_explicit_overrides_no_directory_creation(self):
        data = self.directory / "not-created"
        config = load_server_config(self.config(
            f"[server]\ndata_directory={data}\n[groups]\nauditors=Example Auditors\n"
            "[timing]\nstale_host_seconds=17.5\n[logging]\nlevel=debug\n",
        ))
        self.assertEqual(config.data_directory, data)
        self.assertFalse(data.exists())
        self.assertEqual(config.auditors_group, "Example Auditors")
        self.assertEqual(config.stale_host_seconds, 17.5)
        self.assertEqual(config.log_level, "DEBUG")
        client = load_client_config(self.config(
            "[reporting]\ninventory_interval_seconds=30\ninventory_jitter_seconds=0\n"
            "initial_retry_seconds=2\nmaximum_retry_seconds=15\n"
            "[login]\ndisplay_deadline_seconds=1.5\ndialog_modal=true\n", "client.conf",
        ))
        self.assertEqual(client.inventory_interval_seconds, 30)
        self.assertEqual(client.inventory_jitter_seconds, 0)
        self.assertEqual(client.initial_retry_seconds, 2)
        self.assertEqual(client.maximum_retry_seconds, 15)
        self.assertEqual(client.display_deadline_seconds, 1.5)
        self.assertTrue(client.dialog_modal)

    def test_examples_match_defaults(self):
        root = Path(__file__).resolve().parents[1]
        # Read only repository examples; no live configuration.
        self.assertEqual(load_server_config(root / "config/server.conf.example"), ServerConfig())
        self.assertEqual(load_client_config(root / "config/client.conf.example"), ClientConfig())

    def test_config_is_immutable(self):
        with self.assertRaises(FrozenInstanceError):
            ClientConfig().dialog_modal = True

    def test_missing_file_is_not_silently_accepted(self):
        with self.assertRaises(ConfigurationError):
            load_client_config(self.directory / "missing.conf")

    def test_bad_inputs_rejected_without_echoing_values(self):
        invalid = (
            "[DEFAULT]\npassword=fixture-sensitive\n",
            "[unknown]\npassword=fixture-sensitive\n",
            "[login]\nunknown=fixture-sensitive\n",
            "[login]\ndialog_modal=fixture-sensitive\n",
            "[login]\ndisplay_deadline_seconds=fixture-sensitive\n",
            "[login]\ndisplay_deadline_seconds=nan\n",
            "[login]\ndisplay_deadline_seconds=inf\n",
            "[login]\ndisplay_deadline_seconds=0\n",
            "[login]\ndisplay_deadline_seconds=-1\n",
            "[login]\ndialog_modal=false\ndialog_modal=true\n",
            "[login]\ndialog_modal=\n",
            "[client]\nruntime_directory=relative/path\n",
            "[reporting]\ninventory_interval_seconds=10\ninventory_jitter_seconds=10\n",
            "[reporting]\ninventory_jitter_seconds=-2\n",
            "[reporting]\nconnection_timeout_seconds=6\nreport_timeout_seconds=5\n",
            "[reporting]\ninitial_retry_seconds=70\nmaximum_retry_seconds=60\n",
            "[reporting]\nconcurrent_reports=2\n",
            "[logging]\nlevel=fixture-sensitive\n",
            "fixture-sensitive not valid INI\n",
        )
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ConfigurationError) as error:
                load_client_config(self.config(value))
            self.assertNotIn("fixture-sensitive", str(error.exception))

    def test_thresholds_cannot_be_negative_or_zero(self):
        for value in ("0", "-2", "nan", "inf"):
            with self.subTest(value=value), self.assertRaises(ConfigurationError):
                load_server_config(self.config(f"[timing]\nstale_host_seconds={value}\n"))

    def test_percent_in_path_is_literal(self):
        path = str(self.directory / "%(name)s")
        cfg = load_server_config(self.config(f"[server]\ndata_directory={path}\n"))
        self.assertEqual(cfg.data_directory, Path(path))


class LoggingTests(unittest.TestCase):
    def setUp(self):
        self.logger = logging.getLogger("rollcall")
        self.original = (list(self.logger.handlers), self.logger.level, self.logger.propagate)
        self.addCleanup(self.restore)

    def restore(self):
        handlers, level, propagation = self.original
        for handler in list(self.logger.handlers):
            if handler not in handlers:
                self.logger.removeHandler(handler)
                handler.close()
        for handler in handlers:
            if handler not in self.logger.handlers:
                self.logger.addHandler(handler)
        self.logger.setLevel(level)
        self.logger.propagate = propagation

    def test_reconfiguration_does_not_duplicate_or_change_root(self):
        stream = io.StringIO()
        root = logging.getLogger()
        original_root = (list(root.handlers), root.level)
        configure_logging(stream=stream)
        logger = configure_logging("WARNING", stream=stream)
        logger.info("ignored")
        logger.warning("fixture message")
        self.assertEqual(stream.getvalue(), "WARNING rollcall: fixture message\n")
        self.assertEqual((list(root.handlers), root.level), original_root)

    def test_bad_level_is_rejected(self):
        with self.assertRaises(ConfigurationError):
            configure_logging("unknown")


class PackageTests(unittest.TestCase):
    def test_development_version(self):
        self.assertRegex(rollcall.__version__, r"^\d+\.\d+\.\d+\.dev\d+$")

    def test_python39_syntax_and_spdx(self):
        root = Path(__file__).resolve().parents[1]
        for path in list((root / "src").rglob("*.py")) + list((root / "tests").rglob("*.py")):
            content = path.read_text(encoding="utf-8")
            self.assertTrue(content.startswith("# SPDX-License-Identifier: AGPL-3.0-only\n"))
            ast.parse(content, filename=str(path), feature_version=(3, 9))


def test_independent_config_loads_pytest_fixture(config_file):
    """RT-005: one file's client settings cannot mutate another file's defaults."""
    first = load_client_config(config_file("[login]\ndialog_modal=true\n", "custom.conf"))
    second = load_client_config(config_file("", "defaults.conf"))
    assert first.dialog_modal is True
    assert second.dialog_modal is False
    assert second == ClientConfig()
