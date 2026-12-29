- **Evidence sealing: a second copy of the newest signed records on another drive, off by default** (ADR-013 Amendment 4,
  Part A). With `SEAL_COPY_DIR` WS-10 writes each tail record a second time before it sends receipts and acks, and a start
  compares every log with both places. An earlier state of the store that is put back together with its records, a restored
  backup for example, is refused; the message names each tenant and how many leaves are missing.
  - **It does not stop someone who can write to both places,** a host admin first of all, nor cover entries acknowledged while the
    copy was `behind`. More limits: `services/ws10-sealer/INTERFACE.md`, "The second copy".
  - A copy that fails or hangs while WS-10 runs does not stop the sealing: `/health` stays 200 and says `copy: behind`, `/metrics` has
    `copy_*`. **A start without a readable copy is refused,** and a sealer that does not start lets Redis grow: read the operator's
    steps first.
  - A batch waits at most 2 s for the copy, so a slow one slows the sealing by up to that much per batch. If the copy's directory is
    missing on the host, `docker compose up` fails, in the hardened profile for every service.
  - New commands `main.py --copy set-up` and `--copy stop`; `--accept-unsigned --tenant ID` takes `--copy-size N` when there is a copy.
    New overlay `infra/docker-compose.seal-copy.yml` with `SEAL_COPY_HOST_DIR`, and `SEAL_COPY=1` for the hardened `make` targets. A rotation
    refuses if the variable is set and that is missing.
  - **Upgrading:** without the setting nothing changes. To turn it on, build the new image first: one from before the signed
    tail ignores `--copy` and starts as the service.
  - Run on live Compose stacks, 2026-12-25 (`docs/reports/second-copy-live-2026-12-25.md`), not with a real second drive. Tests: `test_copy_start.py`, `test_copy_run.py`, `test_copy_command.py` (stopped or failed at calls in
    both places; all of them and random runs against a model each night, `nightly-sealer.yml`).
