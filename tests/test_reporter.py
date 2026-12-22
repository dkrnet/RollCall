# SPDX-License-Identifier: AGPL-3.0-only
"""FR-010–018/025–028/PAM-003; RT-012–014/ORDER-003/042–045/TIME-001."""
import unittest
import socket
import struct
import subprocess
from types import SimpleNamespace
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

from rollcall.client.config import ClientConfig, load_client_config
from rollcall.client.discovery import DiscoveredSession, Inventory
from rollcall.client.host_identity import HostIdentity, _addresses
from rollcall.client.reporter import MAX_EVENTS, RENEW_AT, Reporter, restore_pam_contexts
from rollcall.client.pam_hint import receive_hint
from rollcall.common import wire
from rollcall.common.auth_protocol import GENERATION_DIGEST, RequestClaim
from rollcall.common.config import ConfigurationError
from rollcall.common.local_identity import PeerCredentials
from rollcall.common.models import SessionObservation
from rollcall.server.api import API
from rollcall.server.authentication import CentralAuthority
from rollcall.server.authorization import Authorizer
from rollcall.server.storage import Repository
from test_authentication import AUDIENCE, MACHINE_A, MACHINE_B, POLICY, FakeNSS, fresh_id, signer


def row(session_id, state="active", time=10):
    return DiscoveredSession(SessionObservation(str(session_id), "fixture", 1000, time, time,
                                                os_state=state, started_us=1))


def inventory(*rows, epoch=("a" * 32, ":1.1")):
    return Inventory(True, tuple(rows), epoch=epoch)


class Clock:
    now = 0.0

    def __call__(self):
        return self.now


class Source:
    def __init__(self, current):
        self.current = current
        self.calls = []

    def __call__(self, **kwargs):
        self.calls.append(kwargs)
        return self.current


class Transport:
    def __init__(self):
        self.calls = []
        self.generation = 0
        self.fail = False

    def __call__(self, **kwargs):
        self.calls.append(kwargs)
        if self.fail:
            raise wire.RemoteError(503)
        purpose = kwargs["purpose"]
        if purpose == "generation":
            self.generation += 1
            return {"generation": self.generation}
        if purpose == "attributes":
            return {}
        report = wire.report(kwargs["body"])
        return {"updated": len(report.sessions), "removed": 0, "ignored": 0,
                "duplicate": False, "complete_boundary_advanced": report.complete is True}

    @property
    def reports(self):
        return [wire.report(call["body"]) for call in self.calls if call["purpose"] == "report"]


class PamContextTests(unittest.TestCase):
    def test_relabel_only_current_bound_private_pam_sockets(self):
        runtime = Path("/fixture")
        hint = SimpleNamespace(bound=True, path=runtime / "pam-hint.sock")
        login = SimpleNamespace(bound=True, path=runtime / "pam-login.sock")
        with patch("rollcall.client.reporter.subprocess.run") as run:
            restore_pam_contexts(runtime, hint, login)
            run.assert_called_once_with(
                ["/usr/sbin/restorecon", str(hint.path), str(login.path)],
                check=True, timeout=2, stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            run.reset_mock()
            # Never relabel a stale socket or a non-PAM listener.
            hint.bound = False
            login.path = runtime / "pam-notice.sock"
            restore_pam_contexts(runtime, hint, login)
            run.assert_not_called()

    def test_relabel_failure_is_best_effort(self):
        runtime = Path("/fixture")
        hint = SimpleNamespace(bound=True, path=runtime / "pam-hint.sock")
        login = SimpleNamespace(bound=False, path=runtime / "pam-login.sock")
        with patch("rollcall.client.reporter.subprocess.run",
                   side_effect=subprocess.TimeoutExpired("restorecon", 2)):
            with self.assertLogs("rollcall.client.reporter", level="WARNING") as logs:
                restore_pam_contexts(runtime, hint, login)
        self.assertIn("PAM socket SELinux labeling unavailable", logs.output[0])


class ReporterTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        self.source = Source(inventory(row("a", "closing")))
        self.transport = Transport()
        self.cfg = ClientConfig(repository_origin=AUDIENCE, host_id=fresh_id(), key_path=Path("/fixture/key"),
                                inventory_jitter_seconds=0)
        self.identity = HostIdentity(self.cfg.host_id, fresh_id(), MACHINE_A)
        self.reporter = self.make_reporter()

    def make_reporter(self):
        return Reporter(self.cfg, self.identity, capture=self.source, call=self.transport,
                        attributes=lambda **_: None, clock=self.clock, uniform=lambda a,b: b)

    def test_pam_close_hint_only_reobserves_logind(self):
        self.reporter.step()
        connection = Mock()
        connection.recvmsg.return_value = (
            b"C", [(socket.SOL_SOCKET, socket.SCM_CREDENTIALS,
                     struct.pack("=iII", 42, 0, 0))], 0, None,
        )
        for _ in range(3):
            self.assertTrue(receive_hint(connection, self.reporter.wake))
        self.reporter.step()
        self.assertEqual(self.source.calls[-1]["wait"], 0)
        self.assertEqual([r.kind for r in self.transport.reports], ["inventory"])
        self.assertEqual(self.reporter.previous.observations[0].os_state, "closing")
        self.source.current = inventory()
        self.reporter.step()
        self.assertEqual(self.transport.reports[-1].kind, "terminated")

    def test_startup_change_close_hint_and_empty_inventory(self):
        self.reporter.step()
        first = self.transport.reports[-1]
        self.assertTrue(first.complete)
        self.assertEqual(first.sessions[0].os_state, "closing")
        self.reporter.wake()
        self.reporter.wake()
        self.reporter.step()
        self.assertEqual(len(self.transport.reports), 1)
        self.assertEqual(self.source.calls[-1]["wait"], 0)
        self.source.current = inventory(row("a", "active"), row("b"))
        self.reporter.step()
        self.assertEqual([r.kind for r in self.transport.reports], ["inventory", "established", "changed"])
        self.source.current = inventory()
        self.clock.now = 60
        self.reporter.step()
        reports = self.transport.reports
        self.assertEqual([r.kind for r in reports[-3:]], ["terminated", "terminated", "inventory"])
        self.assertEqual(reports[-1].sessions, ())
        self.assertTrue(reports[-1].complete)
        self.assertEqual([r.position.sequence for r in reports], list(range(1, 7)))

    def test_incomplete_capture_does_not_report_absence_or_relabel(self):
        self.reporter.step()
        first = self.transport.reports[0]
        self.source.current = Inventory(False, failure="deadline")
        self.reporter.step()
        self.assertEqual(self.transport.reports, [first])
        self.assertIsNone(self.reporter.previous)
        self.assertEqual(self.reporter.retry_at, 5)
        self.reporter.wake()
        self.assertGreater(self.reporter.step(), 0)
        self.assertEqual(len(self.source.calls), 2)
        self.clock.now = 5
        self.source.current = inventory(row("a", "closing", 20), row("b"))
        self.reporter.step()
        recovered = self.transport.reports[-1]
        self.assertEqual(recovered.position.generation, first.position.generation + 1)
        self.assertEqual(recovered.position.sequence, 1)
        self.assertEqual(recovered.sessions[0].last_verified_us, 20)

    def test_outage_exponential_bounded_backoff_and_restart(self):
        self.reporter.step()
        self.transport.fail = True
        self.source.current = inventory()
        self.reporter.step()
        first_retry = self.reporter.retry_at
        self.assertEqual(first_retry, 5)
        for expected in (10, 20, 40, 60, 60):
            self.clock.now = self.reporter.retry_at
            self.reporter.step()
            self.assertEqual(self.reporter.retry_at - self.clock.now, expected)
        self.transport.fail = False
        self.source.current = inventory(row("fresh", time=100))
        restarted = self.make_reporter()
        restarted.step()
        self.assertEqual(self.transport.reports[-1].sessions[0].session_id, "fresh")
        self.assertEqual(self.transport.reports[-1].position.sequence, 1)

    def test_overflow_and_renewal_are_fresh_complete_inventories(self):
        self.reporter.step()
        self.source.current = inventory(*(row(n) for n in range(MAX_EVENTS+1)))
        self.reporter.step()
        self.assertEqual(len(self.transport.reports), 2)
        self.assertTrue(self.transport.reports[-1].complete)
        self.reporter.sequence = RENEW_AT
        self.reporter.step()
        self.assertEqual(self.transport.reports[-1].position.sequence, 1)
        self.assertEqual(self.transport.reports[-1].position.generation, 2)

    def test_source_discontinuity_requires_resample(self):
        self.reporter.step()
        self.source.current = inventory(epoch=("b"*32, ":1.2"))
        self.reporter.step()
        self.assertEqual(len(self.transport.reports), 1)
        self.clock.now = 5
        self.source.current = inventory(row("new"))
        self.reporter.step()
        self.assertEqual(self.transport.reports[-1].sessions[0].session_id, "new")
        self.assertEqual(self.transport.reports[-1].position.generation, 2)

    def test_batch_deadline_and_stop(self):
        self.reporter.step()
        def delayed(**kwargs):
            result = self.transport(**kwargs)
            if kwargs["purpose"] == "report":
                self.clock.now += 6
            return result
        self.reporter.call = delayed
        self.source.current = inventory(row("b"), row("c"))
        self.reporter.step()
        self.assertIsNone(self.reporter.generation)
        self.assertEqual(len(self.transport.reports), 2)
        self.reporter.stop()
        self.reporter.step()
        self.assertEqual(len(self.transport.reports), 2)

    def test_config_and_os_identity(self):
        with TemporaryDirectory() as directory:
            p = Path(directory)
            conf = p / "client.conf"
            conf.write_text("[client]\nrepository_origin=https://example.test\n"
                            "host_id=" + self.identity.host_id + "\nkey_path=/fixture/key\n")
            self.assertEqual(load_client_config(conf).host_id, self.identity.host_id)
            for settings in ("[client]\nrepository_origin=http://example.test",
                             "[client]\nhost_id=bogus", "[reporting]\ndiscovery_timeout_seconds=61",
                             "[reporting]\nreport_timeout_seconds=61"):
                conf.write_text(settings)
                with self.assertRaises(ConfigurationError):
                    load_client_config(conf)
            (p/"machine").write_text("1"*32+"\n")
            (p/"boot").write_text(self.identity.boot_id+"\n")
            self.assertEqual(HostIdentity.local(self.identity.host_id, machine_path=p/"machine",
                                                boot_path=p/"boot"), self.identity)
        self.assertEqual(_addresses(b'[{"link_type":"ether","address":"01:02:03:04:05:06",'
                                    b'"addr_info":[{"local":"::1"}]}]'),
                         (("ip", "::1"), ("mac", "01:02:03:04:05:06")))


class MultiHostReporterTests(unittest.TestCase):
    def test_signed_api_multi_host_outage_and_uncertain_commit(self):
        """Real isolated repository and signed API; replace HTTPS transport only."""
        with TemporaryDirectory() as directory:
            repo = Repository(Path(directory))
            repo.initialize()
            authority = CentralAuthority(repo, AUDIENCE, authorizer=Authorizer(nss=FakeNSS()), crypto_policy=POLICY)
            api = API(authority)
            clock = Clock()
            sources, reporters, failures, hosts = [], [], [], []
            for machine in (MACHINE_A, MACHINE_B):
                key = signer()
                with patch("rollcall.server.authorization.peer_credentials", return_value=PeerCredentials(42, 1002, 0)):
                    host, _ = authority.enroll(None, derived_machine_id=machine,
                                               public_key=key.public.canonical_key, at_us=1, reason="fixture")
                identity = HostIdentity(host, fresh_id(), machine)
                failure = {"mode": None}
                def transport(*, purpose, body, _key=key, _identity=identity, _failure=failure, **kwargs):
                    if _failure["mode"] == "offline":
                        raise wire.RemoteError(503)
                    digest = GENERATION_DIGEST if purpose == "generation" else wire.report(body).digest()
                    claim = RequestClaim(_identity.host_id, _key.public.credential_ref,
                                         _identity.machine_derivative, _identity.boot_id, purpose, digest)
                    issued = authority.issue_challenge(claim)
                    sig = _key.sign(issued, expected=claim, audience=AUDIENCE)
                    result = wire.result_of(api.network({"route": "/v1/generations" if purpose == "generation" else "/v1/reports",
                                                        "body": wire.proof_body(issued.nonce, sig, body)}))
                    if _failure["mode"] == "lost_ack" and purpose == "report":
                        raise wire.RemoteError(408)
                    return result
                source = Source(inventory(row("same-id", "closing")))
                reporter = Reporter(ClientConfig(repository_origin=AUDIENCE, host_id=host, key_path=Path("/fixture"),
                                                 inventory_jitter_seconds=0), identity, capture=source, call=transport,
                                    attributes=lambda **_: None, clock=clock, uniform=lambda a,b: b)
                reporters.append(reporter); sources.append(source); failures.append(failure); hosts.append(host)
                reporter.step()

            def records():
                with repo.transaction() as tx:
                    return {(r.key.host_id, r.key.session_id, r.os_state) for r in tx.sessions()}
            self.assertEqual(len(records()), 2)
            failures[0]["mode"] = "offline"
            sources[0].current = inventory()
            reporters[0].step()
            self.assertIn((hosts[0], "same-id", "closing"), records())
            sources[1].current = inventory(row("same-id", "active"))
            reporters[1].step()
            self.assertIn((hosts[1], "same-id", "active"), records())
            clock.now = 5
            failures[0]["mode"] = "lost_ack"
            reporters[0].step()
            self.assertEqual(records(), {(hosts[1], "same-id", "active")})
            failures[0]["mode"] = None
            clock.now = 15
            sources[0].current = inventory(row("new"))
            reporters[0].step()
            self.assertEqual(records(), {(hosts[0], "new", "active"), (hosts[1], "same-id", "active")})


if __name__ == "__main__":
    unittest.main()
