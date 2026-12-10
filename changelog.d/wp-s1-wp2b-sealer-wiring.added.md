- **Evidence sealer service (ADR-013 WP-2b).** `services/ws10-sealer` now runs as a bus service: it consumes
  `seal.leaves` (group `cg-seal`) and produces signed `seal.checkpoints` and `seal.receipts`
  (contracts/bus-topics.md). Nothing produces `seal.leaves` until WS-3 does (WP-3), so in a running stack it
  idles; evidence packages do not cite checkpoints yet, and the row `evidence-tamper-evident` stays NOT TESTED.
  - At-least-once handling: dedupe on the leaf hash (rebuilt from `leaves.bin` at start), ack only after fsync,
    receipts published once the leaves are durable, invalid messages to `seal.leaves.deadletter` and acked.
  - A failed fsync cuts `leaves.bin` back to its fsynced leaves before the log is reopened and re-verified, so
    the redelivery is appended and fsynced again before its receipt; opening a log fsyncs it. A log that no
    longer verifies stops the service (exit 3), and it refuses to start on it. If the cut-back fails too, the
    service stops and a `HALT` file refuses that tenant's log at every start until an operator removes it.
    Valid leaves are never
    dead-lettered for a disk failure: they stay unacked until the log works. An OS lock allows one writer
    per store.
  - Checkpoints are published in order per tenant, none skipped after a failed publish; a `published` file
    per tenant keeps the count across restarts. `/metrics` reports `leaves_total`: every leaf is held in
    memory (about 1.3 million leaves for one tenant in the homelab profile's 256 MiB, measured).
  - The signing key is a file written once by the `ws10-seal-keygen` one-shot (mode 0400, uid 10001), mounted
    read-only; never env, never logged. Production allow-list: an `Ed25519Signer` and `TrustedKeys.verify` only.
    In prod the sealer refuses OpenSearch settings and a key file with any group/other permission.
  - Compose: `ws10-seal-init`, `ws10-seal-keygen` and `ws10-sealer` in the base file, the hardened profile (volume
    guard checks `seal-log` and `seal-key`), the HA overlay and the homelab profile; Prometheus scrapes port 8010.
    The logs are on the named volume `seal-log`: local, not write-once (ADR-013 decision 2). No Helm chart exists.
  - `tools/hardened_live_check.py` also checks the key file's owner and mode, no OpenSearch setting in the
    sealer, and no key material in any container's configuration.
  - Tests: `test_service_e2e.py` (memory bus, signed checkpoint verified from the message, inclusion proof from
    `leaves.bin`) and `test_poison_restart.py`, both in the gate.
