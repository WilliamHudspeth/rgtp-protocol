"""Proxy signer + signed attempt envelopes.

The on-chain contract (or our in-memory stand-in) accepts an attempt
only if it's signed by the configured proxy public key. The
signature covers a canonical digest of the attempt fields, so
tampering with any field invalidates the signature.

This is the corrected version of the EIP-712 pattern from the
protocol spec. The spec's `ecrecover == msg.sender` check was a
no-op (the proxy signs every tx anyway). The right check is
`ecrecover(typed_struct) == configured_proxy_admin_key`, which we
express here as `verify_signed_attempt(signed, expected_signer=...)`.

Wire shape: the signature is 65 bytes (Ethereum's compact
`r || s || v` form). This is what an EVM `ecrecover` call would
consume, so a real chain swap-in doesn't have to reformat anything.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from coincurve import PrivateKey, PublicKey

from rgtp.signaling import AttemptSignal


# --- Proxy signer --------------------------------------------------------


@dataclass
class ProxySigner:
    """The proxy's signing key. The corresponding public key is
    configured on the stateful ledger (smart contract or stand-in).
    Only attempts signed by this key are accepted."""

    private_key: PrivateKey

    @classmethod
    def generate(cls) -> "ProxySigner":
        return cls(private_key=PrivateKey())

    @property
    def public_key(self) -> PublicKey:
        return self.private_key.public_key

    def sign_digest(self, digest: bytes) -> bytes:
        """Sign a 32-byte digest. Returns the 65-byte compact
        `(r || s || v)` form (Ethereum-compatible)."""
        if len(digest) != 32:
            raise ValueError(f"digest must be 32 bytes, got {len(digest)}")
        return self.private_key.sign_recoverable(digest, hasher=None)

    def verify_digest(self, digest: bytes, signature: bytes) -> bool:
        """Verify a 65-byte compact signature against this signer's key."""
        if len(digest) != 32 or len(signature) != 65:
            return False
        try:
            recovered = PublicKey.from_signature_and_message(
                signature, digest, hasher=None
            )
        except Exception:  # noqa: BLE001
            return False
        return recovered.format() == self.public_key.format()


# --- Signed attempt envelope ---------------------------------------------


def attempt_digest(attempt: AttemptSignal) -> bytes:
    """Canonical digest of an attempt. The signature covers this
    digest. Any change to agent_id, namespace, request_hash, or
    timestamp invalidates the signature."""
    canonical = json.dumps(
        {
            "agent_id": attempt.agent_id,
            "namespace": attempt.namespace,
            "request_hash": attempt.request_hash,
            "timestamp": attempt.timestamp,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode()
    return hashlib.sha256(canonical).digest()


@dataclass(frozen=True)
class SignedAttempt:
    """An attempt signal bundled with a proxy signature.

    The signature covers a canonical digest of the attempt's
    identifying fields. The receiver verifies the signature against
    the configured proxy public key before accepting the attempt.
    """

    attempt: AttemptSignal
    digest: bytes
    signature: bytes  # 65 bytes, compact (r || s || v)

    @classmethod
    def sign(cls, attempt: AttemptSignal, signer: ProxySigner) -> "SignedAttempt":
        digest = attempt_digest(attempt)
        signature = signer.sign_digest(digest)
        return cls(attempt=attempt, digest=digest, signature=signature)

    @property
    def request_hash(self) -> str:
        return self.attempt.request_hash


def verify_signed_attempt(
    signed: SignedAttempt, expected_signer: PublicKey
) -> bool:
    """True if the signature was produced by `expected_signer` and
    covers a digest matching the attempt's canonical fields."""
    # 1. The digest in the envelope must equal the canonical digest
    #    computed from the attempt. Catches field mutation.
    if signed.digest != attempt_digest(signed.attempt):
        return False
    # 2. The signature must recover to the expected signer.
    if len(signed.signature) != 65:
        return False
    try:
        recovered = PublicKey.from_signature_and_message(
            signed.signature, signed.digest, hasher=None
        )
    except Exception:  # noqa: BLE001
        return False
    return recovered.format() == expected_signer.format()
