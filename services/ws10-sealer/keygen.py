"""Create the WS-10 signing key once (ADR-013 decision 2, owner answer 2).

Runs as the one-shot compose service `ws10-seal-keygen` (same image, no
network) before `ws10-sealer` starts. If the key file exists it is loaded and
checked, and nothing is written. Otherwise a new Ed25519 key is written as a
PKCS#8 PEM, mode 0400, owned by the user this runs as (10001 in the image):

- written to a temporary file opened with O_EXCL, fsynced, then hard-linked to
  its final name, which fails rather than overwrite a key another run made;
- the private key is never printed, logged or put in the environment. Only the
  key id and the raw public key (hex) are printed, so an operator can record
  them for verifiers.

Exit 0 on success (created or already present), 2 when the existing file is
not an Ed25519 private key.

Run: SEAL_KEY_FILE=/run/fengarde/seal-key/signing-key.pem python keygen.py
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from ed25519_signer import Ed25519Signer  # noqa: E402
import log_store  # noqa: E402

DEFAULT_KEY_FILE = "/run/fengarde/seal-key/signing-key.pem"


def ensure_key(path: Path) -> tuple[Ed25519Signer, bool]:
    """Load the key at `path`, or create it if absent. Returns (signer, created)."""
    path = path if isinstance(path, Path) else Path(path)
    if path.exists():
        return Ed25519Signer.from_pem(path.read_bytes()), False
    path.parent.mkdir(parents=True, exist_ok=True)
    signer = Ed25519Signer.generate()
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o400)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(signer.private_pem())
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.link(tmp, path)
        except FileExistsError:            # another run won the race: use its key
            return Ed25519Signer.from_pem(path.read_bytes()), False
        log_store._fsync_dir(path.parent)
        return signer, True
    finally:
        if sys.platform == "win32" and tmp.exists():
            os.chmod(tmp, 0o600)           # a read-only file cannot be deleted on Windows
        tmp.unlink(missing_ok=True)


def main() -> int:
    path = Path(os.getenv("SEAL_KEY_FILE", DEFAULT_KEY_FILE))
    try:
        signer, created = ensure_key(path)
    except (ValueError, TypeError) as exc:
        print(f"ws10-seal-keygen: {path} is not an Ed25519 private key ({type(exc).__name__}); "
              "nothing written", file=sys.stderr)
        return 2
    state = "created" if created else "already present"
    print(f"ws10-seal-keygen: signing key {state}: key_id={signer.key_id} "
          f"public_key={signer.public_key.hex()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
