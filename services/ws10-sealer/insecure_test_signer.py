"""TEST ONLY. NOT A SIGNATURE.

`InsecureTestSigner` computes an HMAC-SHA256 with a secret it holds in memory.
It exists so the sealer's store and policy can be tested without a crypto
dependency. Its output is not a public-key signature:
- nobody without the secret can check it;
- anyone with the secret can forge it.
A checkpoint "signed" with it proves nothing.

`Sealer` refuses to start with this signer unless it is constructed with
`allow_test_signer=True`, which only tests pass (see `sealer.Sealer`). The
production signer is Ed25519 (ADR-013 decision 2) and lands once the owner
approves its crypto dependency.
"""
from __future__ import annotations

import hashlib
import hmac

from shared import sealing

LABEL = "test only, not a signature"


class InsecureTestSigner:
    """TEST ONLY, NOT A SIGNATURE (see the module docstring)."""

    test_only = True
    label = LABEL

    def __init__(self, secret: bytes):
        if not isinstance(secret, bytes) or not secret:
            raise ValueError("secret must be non-empty bytes")
        self._secret = secret
        # Derived like a real key id, from a 32-byte stand-in "public" value.
        self.key_id = sealing.key_id(hashlib.sha256(b"insecure-test-signer:" + secret).digest())

    def sign(self, body: bytes) -> bytes:
        return hmac.new(self._secret, body, hashlib.sha256).digest()

    def verify(self, body: bytes, sig: bytes) -> bool:
        return hmac.compare_digest(self.sign(body), sig)


def verifier(*signers: InsecureTestSigner):
    """A `log_store.VerifyFn` over test signers. TEST ONLY."""
    by_id = {s.key_id: s for s in signers}

    def verify(key_id: str, body: bytes, sig: bytes) -> bool:
        s = by_id.get(key_id)
        return s is not None and s.verify(body, sig)

    return verify
