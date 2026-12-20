# SPDX-License-Identifier: AGPL-3.0-only
"""Single-flight host reporting; authoritative discovery and transport stay separate."""
import argparse
import fcntl
import logging
import os
import random
import signal
import stat
import subprocess
import time
from pathlib import Path

from rollcall.client.config import load_client_config
from rollcall.client.discovery import discover, changes_between
from rollcall.client.host_identity import HostIdentity, collect_attributes
from rollcall.client.https import authenticated_call
from rollcall.client.query_helper import QueryListener
from rollcall.client.pam_hint import PAM_HINT_SOCKET, PamHintListener
from rollcall.client.pam_notice import LOGIN_SOCKET, NoticeStore, PamNoticeListener
from rollcall.common import wire
from rollcall.common.auth_protocol import AuthenticationError
from rollcall.common.config import CLIENT_CONFIG_PATH, ConfigurationError
from rollcall.common.logging import configure_logging
from rollcall.common.models import Position, Report

LOG = logging.getLogger(__name__)
MAX_EVENTS = 16
RENEW_AT = 9900


class ReportUnavailable(RuntimeError):
    """Fixed internal category; never propagate sensitive payloads."""


class Reporter:
    def __init__(self, config, identity, *, capture=discover, call=authenticated_call,
                 attributes=collect_attributes, clock=time.monotonic, uniform=random.uniform):
        self.config = config
        self.identity = identity
        self.capture = capture
        self.call = call
        self.attributes = attributes
        self.clock = clock
        self.uniform = uniform
        self.generation = None
        self.sequence = 0
        self.previous = None
        self.due = 0.0
        self.retry_at = 0.0
        self.retry_cap = config.initial_retry_seconds
        self.hint = True
        self.stopping = False

    def wake(self, *_):
        # A lifecycle notification is only a request to re-observe the OS.
        self.hint = True

    def stop(self, *_):
        self.stopping = True

    def _call(self, purpose, body, deadline=None):
        if self.stopping:
            raise ReportUnavailable()
        budget = self.config.report_timeout_seconds
        if deadline is not None:
            budget = min(budget, deadline - self.clock())
        if budget < .001:
            raise ReportUnavailable()
        return self.call(origin=self.config.repository_origin, key_path=self.config.key_path,
                         ca_file=self.config.ca_file, host_id=self.identity.host_id,
                         boot_id=self.identity.boot_id, machine_derivative=self.identity.machine_derivative,
                         purpose=purpose, body=body, timeout=budget,
                         connection_timeout=min(budget, self.config.connection_timeout_seconds))

    def _reset(self):
        self.generation = None
        self.sequence = 0
        self.previous = None

    def _open(self):
        result = wire.object_fields(self._call("generation", {"action": "open_generation"}), ("generation",))
        generation = result["generation"]
        if type(generation) is not int or not 1 <= generation <= 2**63 - 1:
            raise ReportUnavailable()
        self.generation = generation

    def _failure(self, category):
        self._reset()
        cfg = self.config
        delay = self.uniform(max(cfg.initial_retry_seconds, self.retry_cap / 2), self.retry_cap)
        self.retry_at = self.clock() + delay
        self.retry_cap = min(cfg.maximum_retry_seconds, self.retry_cap * 2)
        LOG.warning("Reporting incomplete (%s); retry scheduled", category)

    def _send(self, kind, deadline, **fields):
        self.sequence += 1
        report = Report(self.identity.host_id, self.identity.boot_id,
                        Position(self.generation, self.sequence), kind, **fields)
        report.validate(wire.MAX_SESSIONS)
        ack = wire.object_fields(self._call("report", wire.normalized(report), deadline),
                                 ("updated", "removed", "ignored", "duplicate", "complete_boundary_advanced"))
        if (any(type(ack[k]) is not int or ack[k] < 0 for k in ("updated", "removed", "ignored"))
                or any(type(ack[k]) is not bool for k in ("duplicate", "complete_boundary_advanced"))
                or (kind == "inventory" and not ack["complete_boundary_advanced"])):
            raise ReportUnavailable()

    def _refresh_attributes(self):
        # Corroborating attributes are not proof of host/boot continuity.
        try:
            attributes = self.attributes(timeout=self.config.discovery_timeout_seconds)
            if attributes is not None:
                result = self._call("attributes", wire.normalized(attributes))
                wire.object_fields(result, ())
        except (OSError, ValueError, RuntimeError):
            LOG.warning("Host attribute refresh unavailable")

    def step(self):
        """At most one capture and a bounded event batch; return seconds to wait."""
        if self.stopping:
            return 0
        now = self.clock()
        if now < self.retry_at:
            return min(1.0, self.retry_at - now)
        cfg = self.config
        try:
            recovery = self.generation is None or self.sequence >= RENEW_AT
            if recovery:
                self._reset()
                self._open()
            periodic = recovery or self.clock() >= self.due
            wait = 0 if periodic or self.hint else min(
                1.0, cfg.discovery_timeout_seconds / 2, max(0, self.due - self.clock()))
            self.hint = False
            inventory = self.capture(timeout=cfg.discovery_timeout_seconds, wait=wait)
            if not inventory.complete:
                self._failure("discovery")
                return 0
            changes = changes_between(self.previous, inventory) if self.previous is not None else None
            if changes is not None and not changes.reliable:
                # A source or owner discontinuity is not a verified event. Capture
                # again *after* opening a new generation, never relabel this capture.
                self._failure("observation discontinuity")
                return 0
            events = changes.events if changes is not None else ()
            full = periodic or self.clock() >= self.due or len(events) > MAX_EVENTS
            deadline = self.clock() + cfg.report_timeout_seconds
            if len(events) <= MAX_EVENTS:
                for event in events:
                    if event.kind == "terminated":
                        self._send(event.kind, deadline, termination_id=event.session_id,
                                   verified_absence=event.verified_absence)
                    else:
                        self._send(event.kind, deadline, sessions=(event.observation,))
            if full:
                self._send("inventory", deadline, sessions=inventory.observations, complete=True)
                self.due = self.clock() + cfg.inventory_interval_seconds + self.uniform(
                    -cfg.inventory_jitter_seconds, cfg.inventory_jitter_seconds)
                self._refresh_attributes()
                LOG.info("Complete inventory acknowledged")
            self.previous = inventory
            self.retry_at = 0.0
            self.retry_cap = cfg.initial_retry_seconds
        except (OSError, ValueError, RuntimeError):
            self._failure("transport or validation")
        return 0

    def run(self, sleep=time.sleep):
        while not self.stopping:
            delay = self.step()
            if delay > 0 and not self.stopping:
                sleep(delay)


def _protected(path, *, directory=False):
    """Reject symlinks, non-root ownership and writable ancestors."""
    for parent in (path, *path.parents):
        info = parent.lstat()
        expected_dir = directory or parent != path
        if (info.st_uid != 0 or info.st_mode & 0o022
                or not (stat.S_ISDIR(info.st_mode) if expected_dir else stat.S_ISREG(info.st_mode))):
            raise ConfigurationError("Reporter path must be protected by root")


def _lock(runtime):
    _protected(runtime, directory=True)
    directory = runtime / "reporter"
    directory.mkdir(mode=0o700, exist_ok=True)
    _protected(directory, directory=True)
    if directory.stat().st_mode & 0o077:
        raise ConfigurationError("Reporter runtime directory must be private")
    fd = os.open(str(directory / "lock"), os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            raise ConfigurationError("Invalid reporter lock")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BaseException:
        os.close(fd)
        raise


def restore_pam_contexts(runtime, hint, login):
    """Apply the installed SELinux path policy to newly bound private PAM sockets.

    Only invoked by the opt-in source-test service. The reporter already owns
    its protected runtime lock, so this cannot relabel a previous listener.
    Failure is logged without disabling authoritative periodic reporting.
    """
    paths = []
    for listener, name in ((hint, PAM_HINT_SOCKET), (login, LOGIN_SOCKET)):
        path = runtime / name
        if listener.bound and listener.path == path:
            paths.append(str(path))
    if not paths:
        return
    try:
        subprocess.run(["/usr/sbin/restorecon", *paths], check=True, timeout=2,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        LOG.warning("PAM socket SELinux labeling unavailable")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Run the enrolled RollCall host reporter")
    parser.add_argument("--config", type=Path, default=CLIENT_CONFIG_PATH)
    parser.add_argument("--restore-pam-contexts", action="store_true",
                        help="Apply installed SELinux file contexts to private PAM sockets")
    args = parser.parse_args(argv)
    lock = None
    try:
        if os.geteuid() != 0 or not args.config.is_absolute():
            raise ConfigurationError("Reporter requires root and an absolute configuration path")
        _protected(args.config)
        config = load_client_config(args.config)
        configure_logging(config.log_level)
        if not (config.repository_origin and config.host_id and config.key_path):
            raise ConfigurationError("Enrolled reporter configuration required")
        _protected(config.key_path)
        if config.ca_file is not None:
            _protected(config.ca_file)
        lock = _lock(config.runtime_directory)
        reporter = Reporter(config, HostIdentity.local(config.host_id))
        signal.signal(signal.SIGUSR1, reporter.wake)
        signal.signal(signal.SIGTERM, reporter.stop)
        signal.signal(signal.SIGINT, reporter.stop)
        notices = NoticeStore()
        with QueryListener(config, reporter.identity), PamHintListener(
                config.runtime_directory, reporter.wake) as hint:
            with PamNoticeListener(config, reporter.identity, notices) as login, PamNoticeListener(
                    config, reporter.identity, notices, claim=True):
                if args.restore_pam_contexts:
                    restore_pam_contexts(config.runtime_directory, hint, login)
                reporter.run()
        return 0
    except (OSError, ValueError, AuthenticationError):
        LOG.error("Reporter startup unavailable; check enrollment, permissions and configuration")
        return 1
    finally:
        if lock is not None:
            os.close(lock)


if __name__ == "__main__":
    raise SystemExit(main())
