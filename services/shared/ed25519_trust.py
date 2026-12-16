"""Ed25519 checkpoint verification against a pinned key list (ADR-013).

Moved here from `services/ws10-sealer/ed25519_signer.py` (WP-4) so that the
offline verifier (`tools/verify_evidence.py`, `fengarde-verify --trusted-key`)
checks signatures with exactly the sealer's rules, without loading the sealer.
`ed25519_signer` re-exports every name, so WS-10 is unchanged.

Imports only the standard library and PyCA `cryptography` (no `shared`
module), so the verifier can load this file by path. No crypto is
implemented here: the table and the range check below are key hygiene.
"""
from __future__ import annotations

import hashlib

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def key_id(public_key: bytes) -> str:
    """ADR-013 key id: the first 16 hex characters of sha256(public key).
    Equal to `shared.sealing.key_id` (a test pins it)."""
    if not isinstance(public_key, bytes) or len(public_key) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes")
    return hashlib.sha256(public_key).hexdigest()[:16]


# Encodings of the Ed25519 points of small order (order dividing 8), as in
# libsodium's ge25519_has_small_order blocklist: the y-coordinates of the eight
# such points (0, 1, p-1 and the two order-8 values) plus the non-canonical
# y = p and y = p+1, compared with the x-sign bit cleared, so both signs of each
# are covered. A public key from this set cannot authenticate checkpoints,
# so it is refused (key hygiene, as libsodium does).
# This is a published constant table, not curve arithmetic.
_SMALL_ORDER_Y = frozenset(bytes.fromhex(h) for h in (
    "00" * 32,                                                              # y = 0, order 4
    "01" + "00" * 31,                                                       # y = 1, the identity
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",     # order 8
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",     # order 8
    "ec" + "ff" * 30 + "7f",                                                # y = p-1, order 2
    "ed" + "ff" * 30 + "7f",                                                # y = p (non-canonical 0)
    "ee" + "ff" * 30 + "7f",                                                # y = p+1 (non-canonical 1)
))


# A public key encodes y (255 bits, little-endian) plus the x-sign bit; y must
# be below the field prime p, as RFC 8032 section 5.1.3 requires when decoding
# (libsodium refuses y >= p too). Input validation, not curve arithmetic.
_P = 2**255 - 19
_Y_MASK = (1 << 255) - 1


def is_small_order_encoding(raw_public_key: bytes) -> bool:
    """True for the 14 encodings of small-order points (7 y values x 2 signs)."""
    if not isinstance(raw_public_key, bytes) or len(raw_public_key) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes")
    return raw_public_key[:31] + bytes([raw_public_key[31] & 0x7F]) in _SMALL_ORDER_Y


class TrustedKeys:
    """key_id -> Ed25519 public key. `verify` is a `log_store.VerifyFn`: an
    unknown key id, a non-bytes body, a malformed signature or a wrong
    signature is False, never an exception."""

    def __init__(self, public_keys: list[bytes] | None = None):
        self._keys: dict[str, Ed25519PublicKey] = {}
        self._raw: dict[str, bytes] = {}
        for raw in public_keys or []:
            self.add(raw)

    def add(self, raw_public_key: bytes) -> str:
        """Trust a raw 32-byte Ed25519 public key; returns its key id. A
        small-order key is refused, so is a non-canonical encoding (y >= p),
        and so is a different key whose 64-bit key id collides with one
        already trusted."""
        kid = key_id(raw_public_key)                # validates the 32-byte length
        if is_small_order_encoding(raw_public_key):
            raise ValueError("refusing a small-order Ed25519 public key: it cannot authenticate checkpoints")
        if int.from_bytes(raw_public_key, "little") & _Y_MASK >= _P:
            raise ValueError("refusing a non-canonical Ed25519 public key (y >= p): one point, two key ids")
        if kid in self._raw and self._raw[kid] != raw_public_key:
            raise ValueError(f"another public key already has key id {kid}")
        self._keys[kid] = Ed25519PublicKey.from_public_bytes(raw_public_key)
        self._raw[kid] = raw_public_key
        return kid

    def __contains__(self, key_id: str) -> bool:
        return key_id in self._keys

    def key_ids(self) -> list[str]:
        return sorted(self._keys)

    def verify(self, key_id: str, body: bytes, sig: bytes) -> bool:
        pub = self._keys.get(key_id)
        if pub is None or not isinstance(body, bytes) or not isinstance(sig, bytes) or len(sig) != 64:
            return False
        try:
            pub.verify(sig, body)
        except InvalidSignature:
            return False
        return True
