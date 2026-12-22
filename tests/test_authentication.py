# SPDX-License-Identifier: AGPL-3.0-only
"""Isolated signature, host identity, local authority and end-to-end core regression tests."""

import os
import socket
import sqlite3
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from rollcall.common.auth_protocol import (
    AuthenticationError, Challenge, GENERATION_DIGEST, RequestClaim, UserIdentity,
    machine_derivative, payload_digest,
)
from rollcall.common.host_keys import CryptoPolicy, HostSigner, parse_public_key, verify_signature
from rollcall.server import storage
from rollcall.server.authentication import CentralAuthority, ChallengeLedger, HostAttributes
from rollcall.server.authorization import (
    AttestedQuery, Authorizer, QuerySpec,
)
from rollcall.common.local_identity import PeerCredentials, local_user_identity, peer_credentials
from rollcall.server.config import ServerConfig
from rollcall.server.reconciliation import Report, RemovalScope, SessionObservation
from rollcall.server.storage import Repository, RepositoryTransaction
from rollcall.server.storage_models import Position, SessionKey, SessionRecord
from rollcall.server.storage_schema import MIGRATIONS, SCHEMA_VERSION

AUDIENCE = "https://repository.example.test"
POLICY = CryptoPolicy(False)
MACHINE_A = machine_derivative("1" * 32)
MACHINE_B = machine_derivative("2" * 32)


def fresh_id():
    return str(uuid.uuid4())


def signer():
    return HostSigner(ed25519.Ed25519PrivateKey.generate(), POLICY)


def account(name, uid, gid=100):
    return SimpleNamespace(pw_name=name, pw_uid=uid, pw_gid=gid)


def group(name, gid):
    return SimpleNamespace(gr_name=name, gr_gid=gid)


class FakeNSS:
    def __init__(self):
        self.accounts = {a.pw_name: a for a in (
            account("root", 0, 0), account("dave", 1000), account("admin", 1001),
            account("enroller", 1002), account("auditor", 1003, 2001), account("both", 1004),
        )}
        self.groups = {g.gr_name: g for g in (
            group("rollcall_admins", 2000), group("rollcall_auditors", 2001),
            group("rollcall_enrollment", 2002),
        )}
        self.memberships = {"admin": [2000], "enroller": [2002], "both": [2000, 2002]}

    def user_by_name(self, name):
        return self.accounts[name]

    def user_by_uid(self, uid):
        for entry in self.accounts.values():
            if entry.pw_uid == uid:
                return entry
        raise KeyError(uid)

    def groups_for_user(self, name, primary):
        return self.memberships.get(name, [])

    def group_by_name(self, name):
        return self.groups[name]

    def group_by_gid(self, gid):
        for entry in self.groups.values():
            if entry.gr_gid == gid:
                return entry
        raise KeyError(gid)


class HostKeyTests(unittest.TestCase):
    def challenge(self, key):
        claim = RequestClaim(fresh_id(), key.public.credential_ref, MACHINE_A,
                             fresh_id(), "generation", GENERATION_DIGEST)
        return Challenge(AUDIENCE, "0" * 64, "1" * 64, claim)

    def test_rsa_ecdsa_ed25519_sign_and_verify_with_domain_and_payload_binding(self):
        keys = (
            rsa.generate_private_key(public_exponent=65537, key_size=2048),
            ec.generate_private_key(ec.SECP256R1()), ec.generate_private_key(ec.SECP384R1()),
            ec.generate_private_key(ec.SECP521R1()), ed25519.Ed25519PrivateKey.generate(),
        )
        for private in keys:
            with self.subTest(key=type(private).__name__):
                host = HostSigner(private, POLICY)
                challenge = self.challenge(host)
                signature = host.sign(challenge, expected=challenge.claim, audience=AUDIENCE)
                verify_signature(host.public.canonical_key, challenge, signature, POLICY)
                for altered in (
                    replace(challenge, nonce="3" * 64), replace(challenge, audience="https://other.example"),
                    replace(challenge, claim=replace(challenge.claim, body_digest=payload_digest({"x": 1}))),
                ):
                    with self.assertRaises(AuthenticationError):
                        verify_signature(host.public.canonical_key, altered, signature, POLICY)
                with self.assertRaises(AuthenticationError):
                    host.sign(challenge, expected=challenge.claim, audience="https://other.example")
                with self.assertRaises(AuthenticationError):
                    verify_signature(host.public.canonical_key, challenge, b"forged", POLICY)

    def test_key_policy_and_public_canonicalization(self):
        ed = signer()
        self.assertEqual(parse_public_key(ed.public.canonical_key + " untrusted comment", POLICY), ed.public)
        with self.assertRaises(AuthenticationError):
            parse_public_key(ed.public.canonical_key, CryptoPolicy(True))
        with self.assertRaises(AuthenticationError):
            HostSigner(ed25519.Ed25519PrivateKey.generate(), CryptoPolicy(True))
        with self.assertRaises(AuthenticationError):
            parse_public_key("ssh-dss bad", POLICY)
        with self.assertRaises(AuthenticationError):
            parse_public_key(ed.public.canonical_key + "\n" + ed.public.canonical_key, POLICY)
        for private in (rsa.generate_private_key(public_exponent=65537, key_size=2048),
                        ec.generate_private_key(ec.SECP256R1())):
            host = HostSigner(private, CryptoPolicy(True))
            challenge = self.challenge(host)
            signature = host.sign(challenge, expected=challenge.claim, audience=AUDIENCE)
            verify_signature(host.public.canonical_key, challenge, signature, CryptoPolicy(True))

    def test_private_file_native_ssh_pem_and_permission_checks(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for private_format in (serialization.PrivateFormat.OpenSSH, serialization.PrivateFormat.TraditionalOpenSSL):
                private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
                key = root / "private"
                key.write_bytes(private.private_bytes(serialization.Encoding.PEM, private_format,
                                                     serialization.NoEncryption()))
                key.chmod(0o600)
                host = HostSigner.from_private_file(key, POLICY)
                self.assertEqual(host.public, HostSigner(private, POLICY).public)
                self.assertEqual(key.stat().st_mode & 0o777, 0o600)
                key.chmod(0o644)
                with self.assertRaises(AuthenticationError):
                    HostSigner.from_private_file(key, POLICY)
                key.chmod(0o600)
                link = root / "link"
                link.symlink_to(key)
                with self.assertRaises(AuthenticationError):
                    HostSigner.from_private_file(link, POLICY)
                link.unlink()
                os.link(key, link)
                with self.assertRaises(AuthenticationError):
                    HostSigner.from_private_file(key, POLICY)
                link.unlink()
                key.unlink()

    def test_fips_and_future_policy_configuration(self):
        def read(path, **kwargs):
            if str(path).endswith("fips_enabled"):
                return "0"
            return "FIPS:OSPP"
        with patch.object(Path, "read_text", autospec=True, side_effect=read):
            policy = CryptoPolicy.system()
        self.assertEqual(policy, CryptoPolicy(True, 3072))
        with self.assertRaises(AuthenticationError):
            HostSigner(rsa.generate_private_key(public_exponent=65537, key_size=2048), policy)

    def test_machine_derivative_is_stable_application_specific_not_raw(self):
        raw = "1" * 32
        self.assertEqual(machine_derivative(raw), MACHINE_A)
        self.assertNotEqual(MACHINE_A, raw)
        self.assertNotEqual(MACHINE_A, MACHINE_B)
        self.assertEqual(len(MACHINE_A), 64)
        for bad in ("", "0" * 32, "z" * 32, raw.upper() + "\n"):
            with self.assertRaises(AuthenticationError):
                machine_derivative(bad)


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        self.nss = FakeNSS()
        self.auth = Authorizer(nss=self.nss)

    def local(self, user):
        with patch("rollcall.server.authorization.peer_credentials", return_value=PeerCredentials(42, user, 100)):
            return self.auth.local(object())

    def test_kernel_peer_credentials_actual_isolated_socketpair(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            peer = peer_credentials(left)
            self.assertEqual((peer.pid, peer.uid, peer.gid), (os.getpid(), os.geteuid(), os.getegid()))
        finally:
            left.close()
            right.close()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as inet:
            with self.assertRaises(AuthenticationError):
                peer_credentials(inet)
        with self.assertRaises(AuthenticationError):
            peer_credentials(left)  # closed socketpair endpoint, no connected peer

    def test_roles_primary_supplementary_cumulative_and_local_root(self):
        for user, expected in ((1000, (False, False, False)), (1001, (True, True, False)),
                               (1002, (False, False, True)), (1003, (True, False, False)),
                               (1004, (True, True, True)), (0, (True, True, False))):
            rights = self.local(user)
            self.assertEqual((rights.read_all, rights.admin_sessions, rights.enrollment), expected)
        with self.assertRaises(AuthenticationError):
            self.local(1002).session_administrator()
        with self.assertRaises(AuthenticationError):
            self.local(1001).enrollment_actor()
        self.assertEqual(self.local(0).session_administrator().uid, 0)

    def test_remote_roles_exact_pair_and_no_implicit_root(self):
        for identity, read_all in ((UserIdentity("admin", 1001), True), (UserIdentity("auditor", 1003), True),
                                   (UserIdentity("enroller", 1002), False), (UserIdentity("root", 0), False),
                                   (UserIdentity("admin", 8888), False), (UserIdentity("dave", 1001), False),
                                   (UserIdentity("outside", 5000), False)):
            permissions = self.auth.attested_read(identity)
            self.assertEqual(permissions.read_all, read_all)
            self.assertEqual(permissions.owner, identity)
            self.assertFalse(permissions.admin_sessions or permissions.enrollment)
            with self.assertRaises(AuthenticationError):
                permissions.session_administrator()
        self.nss.memberships["root"] = [2000]
        self.assertTrue(self.auth.attested_read(UserIdentity("root", 0)).read_all)
        self.assertFalse(self.auth.attested_read(UserIdentity("root", 0)).admin_sessions)

    def test_nss_fail_closed_elevation_and_configured_group(self):
        self.nss.groups["custom-auditors"] = group("custom-auditors", 2500)
        self.nss.memberships["dave"] = [2500]
        auth = Authorizer(replace(ServerConfig(), auditors_group="custom-auditors"), nss=self.nss)
        self.assertTrue(auth.attested_read(UserIdentity("dave", 1000)).read_all)
        with patch.object(self.nss, "groups_for_user", side_effect=OSError("failed")):
            rights = self.auth.attested_read(UserIdentity("admin", 1001))
            self.assertEqual(rights.owner, UserIdentity("admin", 1001))
            self.assertFalse(rights.read_all)
            self.assertFalse(self.local(1001).admin_sessions)
            self.assertFalse(self.local(0).enrollment)
        with patch.object(self.nss, "user_by_uid", side_effect=OSError("failed")):
            self.assertEqual(self.local(0).actor_username, "uid:0")
            with self.assertRaises(AuthenticationError):
                self.local(1001)

    def test_host_local_attestation_uses_kernel_uid_and_exact_nss(self):
        with patch("rollcall.common.local_identity.peer_credentials", return_value=PeerCredentials(42, 1000, 100)):
            self.assertEqual(local_user_identity(object(), self.nss), UserIdentity("dave", 1000))
            self.nss.accounts["dave"] = account("dave", 1001)
            with self.assertRaises(AuthenticationError):
                local_user_identity(object(), self.nss)


class CentralAuthorityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Repository(Path(self.tmp.name))
        self.repo.initialize()
        self.nss = FakeNSS()
        self.auth = Authorizer(nss=self.nss)
        self.authority = CentralAuthority(self.repo, AUDIENCE, authorizer=self.auth, crypto_policy=POLICY)
        # Only the kernel-peer adapter is mocked. No real accounts or live services.
        self.peer = patch("rollcall.server.authorization.peer_credentials",
                          side_effect=lambda user: PeerCredentials(42, user, 100))
        self.peer.start()
        self.addCleanup(self.peer.stop)
        self.key_a, self.key_b = signer(), signer()
        self.a, self.a_ref = self.enroll(self.key_a, MACHINE_A)
        self.b, self.b_ref = self.enroll(self.key_b, MACHINE_B)
        self.boot_a, self.boot_b = fresh_id(), fresh_id()
        self.ga = self.grant(self.a, self.key_a, MACHINE_A, self.boot_a)
        self.gb = self.grant(self.b, self.key_b, MACHINE_B, self.boot_b)

    def enroll(self, key, machine, **kwargs):
        return self.authority.enroll(1002, derived_machine_id=machine,
                                     public_key=key.public.canonical_key, at_us=1,
                                     reason="trusted inventory", **kwargs)

    def proof(self, host, key, machine, boot, purpose, digest):
        claim = RequestClaim(host, key.public.credential_ref, machine, boot, purpose, digest)
        challenge = self.authority.issue_challenge(claim)
        return challenge, key.sign(challenge, expected=claim, audience=AUDIENCE)

    def grant(self, host, key, machine, boot, at_us=10):
        challenge, signature = self.proof(host, key, machine, boot, "generation", GENERATION_DIGEST)
        return self.authority.open_generation(challenge.nonce, signature, at_us=at_us)

    def report(self, host, key, machine, boot, gen, sequence, *, username="dave", uid=1000, session="1"):
        report = Report(host, boot, Position(gen, sequence), "established",
                        (SessionObservation(session, username, uid, 20, 20, os_state="active"),))
        challenge, signature = self.proof(host, key, machine, boot, "report", report.digest())
        return self.authority.apply_report(challenge.nonce, signature, report, received_us=30)

    def a_record(self, sequence=1, **kwargs):
        return self.report(self.a, self.key_a, MACHINE_A, self.boot_a, self.ga, sequence, **kwargs)

    def read(self, user, query=QuerySpec(), *, host=None, key=None, machine=MACHINE_A, boot=None):
        request = AttestedQuery(user, query)
        challenge, signature = self.proof(host or self.a, key or self.key_a, machine,
                                          boot or self.boot_a, "read", request.digest())
        return self.authority.remote_query(challenge.nonce, signature, request, at_us=50)

    def rows(self, host):
        with self.repo.transaction() as tx:
            return list(tx.sessions(host_id=host))

    def test_host_bound_report_and_exact_own_read_across_hosts(self):
        self.a_record()
        self.a_record(2, uid=1001, session="2")
        self.a_record(3, username="DAVE", session="3")
        self.report(self.b, self.key_b, MACHINE_B, self.boot_b, self.gb, 1)
        data = self.read(UserIdentity("dave", 1000))
        self.assertEqual({r.key.host_id for r in data}, {self.a, self.b})
        self.assertEqual(len(data), 2)
        self.assertEqual(len(self.read(UserIdentity("dave", 1001))), 1)
        self.assertEqual(len(self.read(UserIdentity("DAVE", 1000))), 1)
        self.assertEqual(self.read(UserIdentity("dave", 1000), QuerySpec(username="DAVE")), ())
        self.assertEqual(len(self.read(UserIdentity("admin", 1001), QuerySpec(all_sessions=True))), 4)
        for user in (UserIdentity("dave", 1000), UserIdentity("root", 0),
                     UserIdentity("enroller", 1002), UserIdentity("admin", 1000)):
            with self.assertRaises(AuthenticationError):
                self.read(user, QuerySpec(all_sessions=True))

    def test_signature_replay_wrong_key_modified_body_and_purpose(self):
        report = Report(self.a, self.boot_a, Position(self.ga, 1), "established",
                        (SessionObservation("1", "dave", 1000, 20, 20),))
        challenge, signature = self.proof(self.a, self.key_a, MACHINE_A, self.boot_a, "report", report.digest())
        modified = replace(report, sessions=(replace(report.sessions[0], uid=1001),))
        with self.assertRaises(AuthenticationError):
            self.authority.apply_report(challenge.nonce, signature, modified, received_us=30)
        with self.assertRaises(AuthenticationError):
            self.authority.apply_report(challenge.nonce, signature, report, received_us=30)
        challenge, signature = self.proof(self.a, self.key_a, MACHINE_A, self.boot_a, "report", report.digest())
        with self.assertRaises(AuthenticationError):
            self.authority.open_generation(challenge.nonce, signature, at_us=30)
        # Wrong key signature cannot authenticate the enrolled host.
        challenge = self.authority.issue_challenge(RequestClaim(self.a, self.a_ref, MACHINE_A, self.boot_a,
                                                                "report", report.digest()))
        foreign_sig = self.key_b.sign(replace(challenge, claim=replace(challenge.claim, credential_ref=self.b_ref)),
                                      expected=replace(challenge.claim, credential_ref=self.b_ref), audience=AUDIENCE)
        with self.assertRaises(AuthenticationError):
            self.authority.apply_report(challenge.nonce, foreign_sig, report, received_us=30)
        self.assertEqual(self.rows(self.a), [])
        self.a_record()
        self.assertTrue(self.a_record().duplicate)

    def test_challenge_bound_cross_host_and_forged_claim_denied(self):
        foreign_report = Report(self.b, self.boot_b, Position(self.gb, 1), "inventory", complete=True)
        challenge, signature = self.proof(self.a, self.key_a, MACHINE_A, self.boot_a,
                                          "report", foreign_report.digest())
        with self.assertRaises(AuthenticationError):
            self.authority.apply_report(challenge.nonce, signature, foreign_report, received_us=30)
        with self.assertRaises(AuthenticationError):
            self.authority.issue_challenge(RequestClaim(self.b, self.a_ref, MACHINE_B, self.boot_b,
                                                        "generation", GENERATION_DIGEST))
        self.assertEqual(self.rows(self.b), [])

    def test_expiry_bounds_restart_and_concurrent_single_use(self):
        now = [100.0]
        ledger = ChallengeLedger(AUDIENCE, ttl=2, limit=2, per_host_limit=1, clock=lambda: now[0])
        service = CentralAuthority(self.repo, AUDIENCE, authorizer=self.auth, crypto_policy=POLICY, challenges=ledger)
        claim = RequestClaim(self.a, self.a_ref, MACHINE_A, self.boot_a, "generation", GENERATION_DIGEST)
        challenge = service.issue_challenge(claim)
        with self.assertRaises(AuthenticationError):
            service.issue_challenge(claim)
        now[0] = 102.0
        signature = self.key_a.sign(challenge, expected=claim, audience=AUDIENCE)
        with self.assertRaises(AuthenticationError):
            service.open_generation(challenge.nonce, signature, at_us=100)
        challenge = service.issue_challenge(claim)
        signature = self.key_a.sign(challenge, expected=claim, audience=AUDIENCE)
        with self.assertRaises(AuthenticationError):
            self.authority.open_generation(challenge.nonce, signature, at_us=100)
        def attempt():
            try:
                return service.open_generation(challenge.nonce, signature, at_us=100)
            except AuthenticationError:
                return None
        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _: attempt(), range(2)))
        self.assertEqual(sum(result is not None for result in results), 1)

    def test_changed_boot_hold_preserves_records_until_independent_approval(self):
        self.a_record()
        new_boot = fresh_id()
        prior = RequestClaim(self.a, self.a_ref, MACHINE_A, self.boot_a, "generation", GENERATION_DIGEST)
        old_challenge = self.authority.issue_challenge(prior)
        old_signature = self.key_a.sign(old_challenge, expected=prior, audience=AUDIENCE)
        with self.assertRaises(AuthenticationError):
            self.grant(self.a, self.key_a, MACHINE_A, new_boot, at_us=40)
        self.assertEqual(len(self.rows(self.a)), 1)
        with self.repo.transaction() as tx:
            self.assertIsNotNone(tx.identity_hold(self.a))
            self.assertIsNone(tx.live_generation(self.a, self.boot_a))
            self.assertEqual(tx.host(self.a).current_boot_id, self.boot_a)
        with self.assertRaises(AuthenticationError):
            self.read(UserIdentity("dave", 1000))
        with self.assertRaises(AuthenticationError):
            self.authority.approve_instance(1001, self.a, self.a_ref, new_boot,
                                             expected_prior_boot=self.boot_a, at_us=50, reason="verified")
        # Previously issued signature must not cross the approval boundary.
        pending, pending_sig = self.proof(self.a, self.key_a, MACHINE_A, new_boot, "generation", GENERATION_DIGEST)
        self.authority.approve_instance(1002, self.a, self.a_ref, new_boot,
                                         expected_prior_boot=self.boot_a, at_us=50, reason="operator verified")
        for challenge, sig in ((old_challenge, old_signature), (pending, pending_sig)):
            with self.assertRaises(AuthenticationError):
                self.authority.open_generation(challenge.nonce, sig, at_us=51)
        self.assertEqual(len(self.rows(self.a)), 1)
        self.assertEqual(self.grant(self.a, self.key_a, MACHINE_A, new_boot, at_us=52), 1)
        self.assertEqual(self.rows(self.a), [])
        with self.repo.transaction() as tx:
            self.assertEqual(tx.host(self.a).current_boot_id, new_boot)
            self.assertIsNone(tx.identity_hold(self.a))
            self.assertIsNone(tx.boot_approval(self.a))
            self.assertEqual([a.action for a in tx.enrollment_audit_entries(self.a)],
                             ["enroll", "identity_hold", "approve_instance", "consume_approval"])
            self.assertEqual(list(tx.audit_entries(self.a))[0].action, "verified_boot")
        with self.assertRaises(AuthenticationError):
            self.authority.approve_instance(1002, self.a, self.a_ref, self.boot_a,
                                             expected_prior_boot=new_boot, at_us=53, reason="old boot")

    def test_approval_expiration_and_contradictory_fresh_old_boot_preserve_records(self):
        self.a_record()
        candidate = fresh_id()
        self.authority.approve_instance(1002, self.a, self.a_ref, candidate,
                                         expected_prior_boot=self.boot_a, at_us=100, reason="verified")
        with self.assertRaises(AuthenticationError):
            self.grant(self.a, self.key_a, MACHINE_A, candidate,
                       at_us=100 + self.authority.BOOT_APPROVAL_US)
        self.assertEqual(len(self.rows(self.a)), 1)
        self.authority.approve_instance(1002, self.a, self.a_ref, candidate,
                                         expected_prior_boot=self.boot_a, at_us=10**9, reason="verified again")
        with self.assertRaises(AuthenticationError):
            self.grant(self.a, self.key_a, MACHINE_A, self.boot_a, at_us=10**9 + 1)
        with self.repo.transaction() as tx:
            self.assertIsNone(tx.boot_approval(self.a))
        with self.assertRaises(AuthenticationError):
            self.grant(self.a, self.key_a, MACHINE_A, candidate, at_us=10**9 + 2)
        self.assertEqual(len(self.rows(self.a)), 1)

    def test_routine_enrollment_reuses_exact_identity_without_mutation(self):
        self.a_record()
        with self.repo.transaction() as tx:
            before = (tx.host(self.a), tx.authority_revision(self.a),
                      tx.live_generation(self.a, self.boot_a),
                      list(tx.enrollment_audit_entries(self.a)),
                      list(tx.host_addresses(self.a)), list(tx.hosts()))
        # A different observed hostname and public-key comment do not create
        # a new identity, update attributes, or invalidate an active grant.
        result = self.authority.enroll(
            1002, derived_machine_id=MACHINE_A,
            public_key=self.key_a.public.canonical_key + " reinstall",
            at_us=100, reason="repeat install",
            attributes=HostAttributes(hostname="new-name"))
        self.assertEqual(result, (self.a, self.a_ref))
        with self.repo.transaction() as tx:
            self.assertEqual((tx.host(self.a), tx.authority_revision(self.a),
                              tx.live_generation(self.a, self.boot_a),
                              list(tx.enrollment_audit_entries(self.a)),
                              list(tx.host_addresses(self.a)), list(tx.hosts())), before)
        self.assertEqual(len(self.rows(self.a)), 1)
        self.a_record(sequence=2)
        # The exact same credential and machine ID cannot resolve a hold or
        # an unverified new boot, even through an authorized enrollment retry.
        candidate = fresh_id()
        with self.assertRaises(AuthenticationError):
            self.grant(self.a, self.key_a, MACHINE_A, candidate)
        self.authority.approve_instance(1002, self.a, self.a_ref, candidate,
                                         expected_prior_boot=self.boot_a,
                                         at_us=100, reason="independently verified")
        with self.repo.transaction() as tx:
            before = (tx.identity_hold(self.a), tx.boot_approval(self.a),
                      tx.authority_revision(self.a), list(tx.enrollment_audit_entries(self.a)))
            self.assertIsNotNone(before[0])
            self.assertIsNotNone(before[1])
        self.assertEqual(self.enroll(self.key_a, MACHINE_A), (self.a, self.a_ref))
        with self.repo.transaction() as tx:
            self.assertEqual((tx.identity_hold(self.a), tx.boot_approval(self.a),
                              tx.authority_revision(self.a),
                              list(tx.enrollment_audit_entries(self.a))), before)
            self.assertEqual(tx.host(self.a).current_boot_id, self.boot_a)
        self.assertEqual(len(self.rows(self.a)), 1)

    def test_routine_enrollment_refuses_inactive_or_conflicting_bindings(self):
        self.a_record()
        for machine, options in ((MACHINE_B, {}), (MACHINE_A, {"kind": "dedicated"}),
                                 (MACHINE_A, {"confirm_duplicate_machine": True})):
            with self.assertRaises(AuthenticationError):
                self.enroll(self.key_a, machine, **options)
        with self.assertRaises(AuthenticationError):
            self.enroll(signer(), MACHINE_A)
        for user in (1000, 1001, 1003):
            with self.assertRaises(AuthenticationError):
                self.authority.enroll(user, derived_machine_id=MACHINE_A,
                                      public_key=self.key_a.public.canonical_key,
                                      at_us=100, reason="unauthorized reuse")
        self.authority.set_host_enabled(1002, self.a, False, at_us=100, reason="disabled")
        with self.assertRaises(AuthenticationError):
            self.enroll(self.key_a, MACHINE_A)
        self.authority.set_host_enabled(1002, self.a, True, at_us=101, reason="enabled")
        self.authority.revoke(1002, self.a, self.a_ref, at_us=102, reason="revoked")
        with self.assertRaises(AuthenticationError):
            self.enroll(self.key_a, MACHINE_A)
        legacy_key = signer()
        with self.repo.transaction(write=True) as tx:
            legacy = tx.create_host(MACHINE_A)
            tx.bind_credential(legacy.host_id, legacy_key.public.credential_ref)
        with self.assertRaises(AuthenticationError):
            self.enroll(legacy_key, MACHINE_A)
        with self.repo.transaction() as tx:
            self.assertEqual(tx.credential_binding(self.a_ref), (self.a, False))
            self.assertEqual([a.action for a in tx.enrollment_audit_entries(self.a)],
                             ["enroll", "disable", "enable", "revoke"])
        self.assertEqual(len(self.rows(self.a)), 1)

    def test_machine_mismatch_and_duplicate_host_or_key_conflicts(self):
        self.a_record()
        with self.assertRaises(AuthenticationError):
            self.grant(self.a, self.key_a, MACHINE_B, self.boot_a)
        self.assertEqual(len(self.rows(self.a)), 1)
        with self.repo.transaction() as tx:
            self.assertIsNotNone(tx.identity_hold(self.a))
        with self.assertRaises(AuthenticationError):
            self.enroll(self.key_a, MACHINE_B, confirm_duplicate_machine=True)
        replacement = signer()
        with self.assertRaises(AuthenticationError):
            self.enroll(replacement, MACHINE_A)
        clone, ref = self.enroll(replacement, MACHINE_A, confirm_duplicate_machine=True)
        self.assertNotEqual(clone, self.a)
        # Independently approved separate hosts remain separate. Exact key
        # binding identifies which UUID to return, not a machine-ID merge.
        self.assertEqual(self.enroll(replacement, MACHINE_A), (clone, ref))
        self.assertEqual(self.enroll(self.key_a, MACHINE_A), (self.a, self.a_ref))
        with self.assertRaises(AuthenticationError):
            self.grant(clone, replacement, MACHINE_A, self.boot_a)
        with self.repo.transaction() as tx:
            self.assertIsNotNone(tx.identity_hold(clone))
            self.assertIsNone(tx.host(clone).current_boot_id)
        self.authority.approve_instance(1002, clone, ref, self.boot_a, expected_prior_boot=None,
                                         at_us=100, reason="independently verified distinct clone")
        self.grant(clone, replacement, MACHINE_A, self.boot_a, at_us=101)
        self.assertEqual(len(self.rows(self.a)), 1)
        self.assertEqual(self.rows(clone), [])

    def test_rotate_revoke_disable_and_legacy_binding_preserve_sessions(self):
        self.a_record()
        old, old_sig = self.proof(self.a, self.key_a, MACHINE_A, self.boot_a, "generation", GENERATION_DIGEST)
        new_key = signer()
        new_ref = self.authority.rotate(1002, self.a, public_key=new_key.public.canonical_key,
                                        at_us=100, reason="rotation", kind="dedicated")
        self.assertEqual(new_ref, new_key.public.credential_ref)
        self.assertEqual(len(self.rows(self.a)), 1)
        with self.assertRaises(AuthenticationError):
            self.authority.open_generation(old.nonce, old_sig, at_us=101)
        with self.assertRaises(AuthenticationError):
            self.grant(self.a, self.key_a, MACHINE_A, self.boot_a)
        self.grant(self.a, new_key, MACHINE_A, self.boot_a, at_us=102)
        pending, sig = self.proof(self.a, new_key, MACHINE_A, self.boot_a, "generation", GENERATION_DIGEST)
        self.authority.set_host_enabled(1002, self.a, False, at_us=103, reason="maintenance")
        with self.assertRaises(AuthenticationError):
            self.grant(self.a, new_key, MACHINE_A, self.boot_a)
        self.authority.set_host_enabled(1002, self.a, True, at_us=104, reason="maintenance done")
        with self.assertRaises(AuthenticationError):
            self.authority.open_generation(pending.nonce, sig, at_us=105)
        self.authority.revoke(1002, self.a, new_ref, at_us=106, reason="revoked")
        with self.assertRaises(AuthenticationError):
            self.grant(self.a, new_key, MACHINE_A, self.boot_a)
        self.assertEqual(len(self.rows(self.a)), 1)
        legacy_key = signer()
        with self.repo.transaction(write=True) as tx:
            legacy = tx.create_host(MACHINE_A)
            tx.bind_credential(legacy.host_id, legacy_key.public.credential_ref)
        with self.assertRaises(AuthenticationError):
            self.grant(legacy.host_id, legacy_key, MACHINE_A, fresh_id())

    def test_protected_local_roles_and_audited_removal(self):
        self.a_record()
        for user in (1000, 1001, 1003):
            with self.assertRaises(AuthenticationError):
                self.authority.enroll(user, derived_machine_id=MACHINE_A,
                                      public_key=signer().public.canonical_key, at_us=100, reason="unauthorized")
        with self.assertRaises(AuthenticationError):
            self.authority.local_query(1002, QuerySpec(all_sessions=True))
        self.assertEqual(len(self.authority.local_query(1003, QuerySpec(all_sessions=True))), 1)
        scope = RemovalScope(self.a, key=SessionKey(self.a, self.boot_a, "1"))
        for user in (1000, 1002, 1003):
            with self.assertRaises(AuthenticationError):
                self.authority.local_remove(user, scope, reason="not authorized", at_us=100)
        pending, sig = self.proof(self.a, self.key_a, MACHINE_A, self.boot_a, "generation", GENERATION_DIGEST)
        self.assertEqual(self.authority.local_remove(1001, scope, reason="reviewed", at_us=100), (scope.key,))
        with self.assertRaises(AuthenticationError):
            self.authority.open_generation(pending.nonce, sig, at_us=101)
        with self.repo.transaction() as tx:
            entry, = tx.audit_entries(self.a)
            self.assertEqual((entry.actor_username, entry.actor_uid, entry.reason), ("admin", 1001, "reviewed"))
        self.assertEqual(self.rows(self.a), [])

    def test_attestation_body_tampering_and_nss_failure_still_own_only(self):
        self.a_record()
        self.report(self.b, self.key_b, MACHINE_B, self.boot_b, self.gb, 1, username="admin", uid=1001)
        query = AttestedQuery(UserIdentity("dave", 1000))
        challenge, signature = self.proof(self.a, self.key_a, MACHINE_A, self.boot_a, "read", query.digest())
        with self.assertRaises(AuthenticationError):
            self.authority.remote_query(challenge.nonce, signature,
                                         AttestedQuery(UserIdentity("admin", 1001), QuerySpec(all_sessions=True)), at_us=50)
        with patch.object(self.nss, "groups_for_user", side_effect=OSError("failed")):
            data = self.read(UserIdentity("admin", 1001))
            self.assertEqual(len(data), 1)
            self.assertEqual(data[0].username, "admin")
            with self.assertRaises(AuthenticationError):
                self.read(UserIdentity("admin", 1001), QuerySpec(all_sessions=True))

    def test_signed_rename_addresses_do_not_replace_host_or_sessions(self):
        self.a_record()
        attrs = HostAttributes("renamed", "renamed.example", (("ip", "192.0.2.1"), ("mac", "02:00:00:00:00:01")))
        challenge, signature = self.proof(self.a, self.key_a, MACHINE_A, self.boot_a, "attributes", attrs.digest())
        self.authority.update_attributes(challenge.nonce, signature, attrs, at_us=100)
        with self.repo.transaction() as tx:
            self.assertEqual(tx.host(self.a).hostname, "renamed")
            self.assertEqual(tx.host(self.a).current_boot_id, self.boot_a)
            self.assertEqual(set(tx.host_addresses(self.a)), set(attrs.addresses))
            self.assertIsNone(tx.identity_hold(self.a))
        self.assertEqual(len(self.rows(self.a)), 1)

    def test_audit_failure_rolls_back_enrollment_rotation_approval_and_transition(self):
        self.a_record()
        candidate = fresh_id()
        pending_key = signer()
        with patch.object(RepositoryTransaction, "enrollment_audit", side_effect=RuntimeError("injected")):
            with self.assertRaises(RuntimeError):
                self.enroll(pending_key, machine_derivative("3" * 32))
            with self.assertRaises(RuntimeError):
                self.authority.rotate(1002, self.a, public_key=pending_key.public.canonical_key,
                                      at_us=100, reason="rotate")
            with self.assertRaises(RuntimeError):
                self.authority.approve_instance(1002, self.a, self.a_ref, candidate,
                                                 expected_prior_boot=self.boot_a, at_us=100, reason="verified")
        with self.repo.transaction() as tx:
            self.assertIsNone(tx.credential_binding(pending_key.public.credential_ref))
            self.assertEqual(tx.credential_binding(self.a_ref), (self.a, True))
            self.assertEqual(tx.live_generation(self.a, self.boot_a), self.ga)
            self.assertIsNone(tx.identity_hold(self.a))
            self.assertIsNone(tx.boot_approval(self.a))
        self.authority.approve_instance(1002, self.a, self.a_ref, candidate,
                                         expected_prior_boot=self.boot_a, at_us=101, reason="verified")
        with patch.object(RepositoryTransaction, "enrollment_audit", side_effect=RuntimeError("injected")):
            with self.assertRaises(RuntimeError):
                self.grant(self.a, self.key_a, MACHINE_A, candidate, at_us=102)
        with self.repo.transaction() as tx:
            self.assertEqual(tx.host(self.a).current_boot_id, self.boot_a)
            self.assertIsNotNone(tx.boot_approval(self.a))
            self.assertIsNotNone(tx.identity_hold(self.a))
        self.assertEqual(len(self.rows(self.a)), 1)
        self.grant(self.a, self.key_a, MACHINE_A, candidate, at_us=103)
        self.assertEqual(self.rows(self.a), [])

    def test_restored_snapshot_preserves_enrollment_audit_hold_and_approval(self):
        self.a_record()
        candidate = fresh_id()
        self.authority.approve_instance(1002, self.a, self.a_ref, candidate,
                                         expected_prior_boot=self.boot_a, at_us=100, reason="verified")
        backup = Path(self.tmp.name) / "backup.sqlite3"
        self.repo.backup_to(backup)
        target = Path(self.tmp.name) / "restore"
        target.mkdir(mode=0o700)
        restored = Repository.restore_into_new_directory(backup, target)
        with restored.transaction() as tx:
            self.assertEqual(tx.trusted_key(self.a_ref).public_key, self.key_a.public.canonical_key)
            self.assertEqual(tx.boot_approval(self.a).boot_id, candidate)
            self.assertIsNotNone(tx.identity_hold(self.a))
            self.assertEqual(len(list(tx.sessions(host_id=self.a))), 1)
            self.assertEqual([entry.action for entry in tx.enrollment_audit_entries(self.a)],
                             ["enroll", "approve_instance"])

    def test_approval_and_hold_survive_repository_restart_but_challenges_do_not(self):
        self.a_record()
        reboot = fresh_id()
        self.authority.approve_instance(1002, self.a, self.a_ref, reboot,
                                         expected_prior_boot=self.boot_a, at_us=100, reason="verified")
        earlier, sig = self.proof(self.a, self.key_a, MACHINE_A, reboot, "generation", GENERATION_DIGEST)
        self.authority = CentralAuthority(Repository(Path(self.tmp.name)), AUDIENCE,
                                          authorizer=self.auth, crypto_policy=POLICY)
        with self.assertRaises(AuthenticationError):
            self.authority.open_generation(earlier.nonce, sig, at_us=101)
        self.assertEqual(len(self.rows(self.a)), 1)
        self.grant(self.a, self.key_a, MACHINE_A, reboot, at_us=102)
        self.assertEqual(self.rows(self.a), [])


class SchemaThreeTests(unittest.TestCase):
    def test_v2_upgrade_rollback_preserves_inventory_and_opaque_binding(self):
        with TemporaryDirectory() as directory:
            repo = Repository(Path(directory))
            with patch.object(storage, "SCHEMA_VERSION", 2):
                repo.initialize()
                with repo.transaction(write=True) as tx:
                    host = tx.create_host(MACHINE_A)
                    boot = fresh_id()
                    tx.record_instance(host.host_id, boot, 1)
                    tx.set_current_boot_after_verification(host.host_id, boot)
                    tx.register_generation(host.host_id, boot, 1)
                    key = signer().public.credential_ref
                    tx.bind_credential(host.host_id, key)
                    record = SessionRecord(SessionKey(host.host_id, boot, "1"), "dave", 1000, 1, 2)
                    tx.persist_reconciled_session(record, Position(1, 1))
            backup = Path(directory) / "old.sqlite3"
            repo.backup_to(backup)
            with patch.dict(MIGRATIONS, {3: ("CREATE TABLE partial (x)", "BAD SQL")}):
                with self.assertRaises(sqlite3.OperationalError):
                    repo.initialize()
            with sqlite3.connect(repo.path) as db:
                self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 2)
                self.assertIsNone(db.execute("SELECT name FROM sqlite_master WHERE name='partial'").fetchone())
            repo.initialize()
            self.assertEqual(SCHEMA_VERSION, 3)
            with repo.transaction() as tx:
                self.assertEqual(tx.session(record.key), record)
                self.assertEqual(tx.credential_binding(key), (host.host_id, True))
                self.assertIsNone(tx.trusted_key(key))
                self.assertEqual(tx.authority_revision(host.host_id), 0)
