# SPDX-License-Identifier: AGPL-3.0-only
"""Use vendor-maintained PyCA primitives and existing SSH key formats, never raw crypto."""

import base64
import hashlib
import os
import stat
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from rollcall.common.auth_protocol import AuthenticationError, Challenge, RequestClaim

_MAX_KEY_BYTES = 65536
_MAX_PUBLIC_BYTES = 16384
_MAX_SIGNATURE_BYTES = 1024


@dataclass(frozen=True)
class CryptoPolicy:
    fips_mode: bool
    minimum_rsa_bits: int = 2048

    def __post_init__(self):
        if type(self.fips_mode) is not bool or self.minimum_rsa_bits not in (2048, 3072):
            raise AuthenticationError("Invalid cryptographic policy")

    @classmethod
    def system(cls):
        try:
            flag = Path("/proc/sys/crypto/fips_enabled").read_text(encoding="ascii").strip()
        except FileNotFoundError:
            # Mainstream non-RHEL Linux development runners may not expose this knob.
            flag = "0"
        except (OSError, UnicodeError):
            raise AuthenticationError("Cannot determine system cryptographic policy") from None
        if flag not in ("0", "1"):
            raise AuthenticationError("Cannot determine system cryptographic policy")
        try:
            configured = Path("/etc/crypto-policies/config").read_text(encoding="ascii").strip()
        except FileNotFoundError:
            configured = ""
        except (OSError, UnicodeError):
            raise AuthenticationError("Cannot determine system cryptographic policy") from None
        # The vendor backend still applies its cryptographic restrictions. Honor the
        # documented FIPS, FUTURE and FIPS:OSPP baselines even before a FIPS reboot.
        base, *subpolicies = configured.split(":")
        return cls(flag == "1" or base == "FIPS",
                   3072 if base == "FUTURE" or "OSPP" in subpolicies else 2048)


def _algorithm(public_key, policy: CryptoPolicy):
    if isinstance(public_key, rsa.RSAPublicKey):
        if not policy.minimum_rsa_bits <= public_key.key_size <= 8192:
            raise AuthenticationError("Unsupported RSA key size")
        return "rsa-pss-sha256"
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        curves = {"secp256r1": "ecdsa-p256-sha256", "secp384r1": "ecdsa-p384-sha384",
                  "secp521r1": "ecdsa-p521-sha512"}
        if public_key.curve.name in curves:
            return curves[public_key.curve.name]
    if isinstance(public_key, ed25519.Ed25519PublicKey) and not policy.fips_mode:
        return "ed25519"
    raise AuthenticationError("Unsupported key or cryptographic policy")


def _hash(algorithm):
    if algorithm.endswith("sha256"):
        return hashes.SHA256()
    if algorithm.endswith("sha384"):
        return hashes.SHA384()
    if algorithm.endswith("sha512"):
        return hashes.SHA512()
    raise AuthenticationError("Unsupported signing algorithm")


def _pss():
    # Fixed digest-sized salt is available even on pre-PSS.DIGEST_LENGTH PyCA.
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)


@dataclass(frozen=True)
class PublicCredential:
    canonical_key: str
    credential_ref: str
    algorithm: str


def _public_info(key, policy):
    algorithm = _algorithm(key, policy)
    try:
        canonical_key = key.public_bytes(serialization.Encoding.OpenSSH,
                                         serialization.PublicFormat.OpenSSH)
        blob = base64.b64decode(canonical_key.split()[1], validate=True)
    except (ValueError, TypeError, UnsupportedAlgorithm):
        raise AuthenticationError("Invalid SSH public key") from None
    ref = "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode("ascii").rstrip("=")
    return PublicCredential(canonical_key.decode("ascii"), ref, algorithm)


def _load_public(value, policy):
    if type(value) is not str or len(value) > _MAX_PUBLIC_BYTES or any(c in value for c in "\r\n\x00"):
        raise AuthenticationError("Invalid SSH public key")
    fields = value.split(maxsplit=2)
    if len(fields) < 2 or fields[0] not in (
        "ssh-rsa", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    ):
        raise AuthenticationError("Unsupported SSH public key")
    try:
        encoded = (" ".join(fields[:2])).encode("ascii")
        key = serialization.load_ssh_public_key(encoded)
        info = _public_info(key, policy)
    except (ValueError, TypeError, UnicodeError, UnsupportedAlgorithm):
        raise AuthenticationError("Invalid SSH public key") from None
    return key, info


def parse_public_key(value: str, policy: CryptoPolicy) -> PublicCredential:
    return _load_public(value, policy)[1]


def verify_signature(public_key: str, challenge: Challenge, signature: bytes, policy: CryptoPolicy) -> None:
    if type(challenge) is not Challenge or type(signature) is not bytes or not 0 < len(signature) <= _MAX_SIGNATURE_BYTES:
        raise AuthenticationError("Invalid host proof")
    key, info = _load_public(public_key, policy)
    if info.credential_ref != challenge.claim.credential_ref:
        raise AuthenticationError("Invalid host proof")
    message = challenge.signing_bytes()
    try:
        if info.algorithm == "rsa-pss-sha256":
            key.verify(signature, message, _pss(), hashes.SHA256())
        elif info.algorithm.startswith("ecdsa-"):
            key.verify(signature, message, ec.ECDSA(_hash(info.algorithm)))
        else:
            key.verify(signature, message)
    except (InvalidSignature, ValueError, TypeError, UnsupportedAlgorithm):
        raise AuthenticationError("Invalid host proof") from None


class HostSigner:
    """Trusted privileged component only; signs a validated expected RollCall challenge."""

    def __init__(self, key, policy: CryptoPolicy):
        self._key = key
        try:
            self.public = _public_info(key.public_key(), policy)
        except (AttributeError, ValueError, UnsupportedAlgorithm):
            raise AuthenticationError("Invalid SSH private key") from None

    @classmethod
    def from_private_file(cls, path: Path, policy: CryptoPolicy):
        """Read a configured private key without changing permissions or disclosing material."""
        try:
            fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
            with os.fdopen(fd, "rb") as file:
                metadata = os.fstat(file.fileno())
                if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != os.geteuid()
                        or metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) & 0o077
                        or metadata.st_size > _MAX_KEY_BYTES):
                    raise AuthenticationError("SSH signing key must be a private regular configured file")
                data = file.read(_MAX_KEY_BYTES + 1)
                if len(data) > _MAX_KEY_BYTES:
                    raise AuthenticationError("SSH signing key exceeds size limit")
            if data.startswith(b"-----BEGIN OPENSSH PRIVATE KEY-----"):
                key = serialization.load_ssh_private_key(data, password=None)
            else:
                key = serialization.load_pem_private_key(data, password=None)
            return cls(key, policy)
        except (OSError, ValueError, TypeError, UnsupportedAlgorithm):
            raise AuthenticationError("Cannot load configured SSH signing key") from None

    def sign(self, challenge: Challenge, *, expected: RequestClaim, audience: str) -> bytes:
        """Expected claim must be constructed from locally verified OS/request identity.

        The future HTTPS client must authenticate the configured repository before
        invoking this method; never expose it as unrestricted signing IPC.
        """
        if (type(challenge) is not Challenge or type(expected) is not RequestClaim
                or challenge.claim != expected or challenge.audience != audience
                or expected.credential_ref != self.public.credential_ref):
            raise AuthenticationError("Challenge does not match intended local request")
        message = challenge.signing_bytes()
        try:
            if self.public.algorithm == "rsa-pss-sha256":
                return self._key.sign(message, _pss(), hashes.SHA256())
            if self.public.algorithm.startswith("ecdsa-"):
                return self._key.sign(message, ec.ECDSA(_hash(self.public.algorithm)))
            return self._key.sign(message)
        except (ValueError, TypeError, UnsupportedAlgorithm):
            raise AuthenticationError("SSH key cannot sign under current policy") from None
