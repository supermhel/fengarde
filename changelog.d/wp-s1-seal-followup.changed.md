- **Evidence sealing: the owner's three follow-up decisions to ADR-013 WP-3 (2026-12-15).**
  - **Every version is sealed: confirmed.** The ADR-013 WP-3 note now records the owner's confirmation and where
    the leaf comes from: WS-3 publishes it after OpenSearch has stored the version and before the ack. A
    receipt shows that the content was sealed at some point, not that it is the newest version; WP-4's
    verifier will give an older sealed version its own "superseded" result, naming the newest sealed hash.
  - **Tenant allow-list.** `ws10-sealer` opens logs only for allowed tenants: `FENGARDE_TENANTS`, else
    `contracts/tenants/allowed-tenants.txt` (the `tenants-config` volume, mounted read-only), else `default`
    plus `TENANT_ID`, read by the new `services/shared/tenant_allowlist.py` and reloaded when the file changes.
    A message for another tenant goes to `seal.leaves.deadletter` (counted in `unknown_tenant_deadlettered`,
    logged at error level, at most 10 lines a minute) and opens no log, so a flood of made-up tenant ids costs
    no memory or disk.
  - **Deferred signing at start.** The sealer opens each stored log fast (sizes, the tree's frontier, the last
    checkpoint) and takes, fsyncs and acks leaves at once. A background thread then verifies every log in
    full; until a log passes, no checkpoint is signed or published for it. A log that fails halts the sealer
    and gets a `HALT` file; a `nodes.bin` that alone differs is rebuilt. Every log is re-checked once a day at
    low priority (`SEAL_REVERIFY_S`, `SEAL_REVERIFY_PAUSE_S`), halting on any mismatch. `/health` reports
    `ingesting` and `vouching` apart (new optional `health_info` in `shared/runner.py`); `/metrics` shows the
    verify progress. Tests: `services/ws10-sealer/test_deferred_verify.py`,
    `services/shared/test_tenant_allowlist.py`.
  - **Stricter input checks.** A tenant id (`shared/envelope.py`, `ws6-inventory`) and a device MAC in
    `ws6-inventory/store.py` must now match their pattern in full: a value ending in a line break (LF, CRLF or
    CR) is rejected instead of being stored as a second key. Tests: `services/shared/test_envelope.py`,
    `services/ws6-inventory/test_tenant_isolation.py`, `services/ws6-inventory/test_contract.py`.
