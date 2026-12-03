"""WS-10 production checkpoint signer: Ed25519 (ADR-013 decision 2, owner
answer 2), through PyCA `cryptography`. No crypto is implemented here; this
module only adapts the library to the sealer's `Signer` interface and to a
key-id trust map for verification.

Key loading for a deployment (file permissions, KMS) is WP-2b's job. This
module takes a private key object, a 32-byte raw seed, or a PKCS#8 PEM.
"""
from __future__ import annotations

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from shared import sealing


def _raw_public(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class Ed25519Signer:
    """Signs checkpoint bodies with one Ed25519 private key."""

    test_only = False

    def __init__(self, private_key: Ed25519PrivateKey):
        if not isinstance(private_key, Ed25519PrivateKey):
            raise TypeError("an Ed25519PrivateKey is required")
        self._key = private_key
        self.public_key = _raw_public(private_key.public_key())
        self.key_id = sealing.key_id(self.public_key)

    @classmethod
    def from_seed(cls, seed: bytes) -> "Ed25519Signer":
        if not isinstance(seed, bytes) or len(seed) != 32:
            raise ValueError("an Ed25519 seed is 32 bytes")
        return cls(Ed25519PrivateKey.from_private_bytes(seed))

    @classmethod
    def from_pem(cls, pem: bytes, password: bytes | None = None) -> "Ed25519Signer":
        key = serialization.load_pem_private_key(pem, password=password)
        if not isinstance(key, Ed25519PrivateKey):
            raise ValueError("the PEM does not hold an Ed25519 private key")
        return cls(key)

    @classmethod
    def generate(cls) -> "Ed25519Signer":
        return cls(Ed25519PrivateKey.generate())

    def sign(self, body: bytes) -> bytes:
        return self._key.sign(body)


class TrustedKeys:
    """key_id -> Ed25519 public key. `verify` is a `log_store.VerifyFn`: an
    unknown key id, a malformed signature or a wrong signature is False, never
    an exception."""

    def __init__(self, public_keys: list[bytes] | None = None):
        self._keys: dict[str, Ed25519PublicKey] = {}
        for raw in public_keys or []:
            self.add(raw)

    def add(self, raw_public_key: bytes) -> str:
        kid = sealing.key_id(raw_public_key)        # validates the 32-byte length
        self._keys[kid] = Ed25519PublicKey.from_public_bytes(raw_public_key)
        return kid

    def __contains__(self, key_id: str) -> bool:
        return key_id in self._keys

    def verify(self, key_id: str, body: bytes, sig: bytes) -> bool:
        pub = self._keys.get(key_id)
        if pub is None or not isinstance(sig, bytes) or len(sig) != 64:
            return False
        try:
            pub.verify(sig, body)
        except InvalidSignature:
            return False
        return True
