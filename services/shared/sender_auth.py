"""ADR-012 S2 integrity: ws1 signs ``meta.sender_auth``, WS-2 copies it only with a valid signature.

``meta.sender_auth = {method, id}`` is the one input that makes a causal key ``observed``. ws1's HTTP
listener writes it after verifying a per-sender ingest token. The bus itself is not a trust boundary: any
producer that can write ``raw.events`` could write the same field. So ws1 also writes
``meta.sender_auth_sig``, an HMAC-SHA256 under ``FENGARDE_SENDER_AUTH_KEY`` (held by ws1 and WS-2 only),
and WS-2 drops a ``sender_auth`` whose signature is missing or wrong.

The signature covers the sender (method, id) and the event it was stamped on (ingest_id, tenant_id,
received_at, source_type and the raw record), so a genuine value cannot be moved onto another record. No
other meta field is signed: a copy of a signed event keeps its signature (it carries the same ingest_id,
which every consumer already treats as the same event) even when its shipper_ip, shipper_proxy_ip, source,
shipper, format or trace_id differ. WS-2 verifies the payload as received, before a shipper adapter
rewrites it. The spool replay and ``dlq_peek --requeue`` re-produce the payload unchanged, so their
signatures stay valid.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from typing import Any, Optional

ENV_KEY = "FENGARDE_SENDER_AUTH_KEY"
#: A shorter key is treated as no key (ws1 refuses per-sender tokens, WS-2 copies no sender_auth).
MIN_KEY_LEN = 32
#: So is a key with fewer distinct characters ("a" * 32 is long but not a secret).
MIN_KEY_DISTINCT = 8
SIG_FIELD = "sender_auth_sig"
_DOMAIN = "fengarde-sender-auth-v1"
_HEX = frozenset("0123456789abcdef")


def load_key(value: Optional[str] = None) -> Optional[bytes]:
    """The signing key from ``value`` (or ``FENGARDE_SENDER_AUTH_KEY`` when None); None if unset, short, or
    made of fewer than MIN_KEY_DISTINCT distinct characters."""
    raw = os.getenv(ENV_KEY) if value is None else value
    if not isinstance(raw, str):
        return None
    raw = raw.strip()
    return raw.encode("utf-8") if len(raw) >= MIN_KEY_LEN and len(set(raw)) >= MIN_KEY_DISTINCT else None


def _message(method: str, sender_id: str, meta: dict, source_type: Any, raw: Any) -> bytes:
    # One canonical JSON array: injective over its parts, key order fixed at every depth. ASCII-escaped, so any
    # string json.loads accepts (a lone surrogate included) encodes.
    return json.dumps([_DOMAIN, method, sender_id, meta.get("ingest_id"), meta.get("tenant_id"),
                       meta.get("received_at"), source_type, raw],
                      sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def sign(key: bytes, method: str, sender_id: str, meta: dict, source_type: Any, raw: Any) -> str:
    """Hex HMAC-SHA256 over the sender and the event it is stamped on (``meta`` must already hold the
    ingest_id, tenant_id and received_at it will be produced with)."""
    return hmac.new(key, _message(method, sender_id, meta, source_type, raw), hashlib.sha256).hexdigest()


def _is_hex_sig(sig: str) -> bool:
    # What sign() returns: 64 lowercase hex characters. Checked first: compare_digest raises on non-ASCII text.
    return len(sig) == 64 and all(c in _HEX for c in sig)


def verified_sender_auth(key: Optional[bytes], payload: Any) -> Optional[tuple]:
    """``(method, id)`` from a ``raw.events`` payload when its ``meta.sender_auth`` carries a valid
    signature under ``key``; None otherwise (no key, no value, no or wrong signature)."""
    if key is None or not isinstance(payload, dict):
        return None
    meta = payload.get("meta")
    if not isinstance(meta, dict):
        return None
    auth, sig = meta.get("sender_auth"), meta.get(SIG_FIELD)
    if not isinstance(auth, dict) or not isinstance(sig, str) or not _is_hex_sig(sig):
        return None
    method, sender_id = auth.get("method"), auth.get("id")
    if not isinstance(method, str) or not isinstance(sender_id, str):
        return None
    try:
        expected = sign(key, method, sender_id, meta, payload.get("source_type"), payload.get("raw"))
    except (TypeError, ValueError, RecursionError):  # a value json cannot encode: nothing ws1 could have signed
        return None
    return (method, sender_id) if hmac.compare_digest(expected, sig) else None
