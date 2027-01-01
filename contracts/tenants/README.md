# Per-tenant rule enablement (M4 multi-tenancy)

One optional file per tenant: `<tenant_id>.yml`, listing rule ids DISABLED
for that tenant (`disabled_rules`) and, for default-off rules, ids the tenant
opts in to (`enabled_rules`). A tenant with no file here gets every global rule
(`contracts/rules/*.yml`) — missing config never silently reduces detection
coverage, same convention as `contracts/allowlists/`.

```yaml
# contracts/tenants/acme.yml
disabled_rules:
  - 6f1c8a2e-0d3b-4c11-9a21-7b5e2f9a1c01   # common_bruteforce.yml's id
```

## Default-off rules and per-tenant opt-in

A rule that ships with `siem.default_enabled: false` is NOT evaluated for any
tenant until that tenant opts in. Today these are
`ot_opcua_write_unauthorized_node` (`e7a14b6d-3c52-4d90-8f1b-5a9c0d2e6b47`) and
`ot_write_unlisted_source` (`1256b853-33fb-425a-b954-f19add35285f`): their
allowlists ship empty, so enabling one before populating its list alerts on
every OPC UA write, or every Modbus/DNP3 write. Opt in per tenant with `enabled_rules`:

```yaml
# contracts/tenants/acme.yml
enabled_rules:
  - e7a14b6d-3c52-4d90-8f1b-5a9c0d2e6b47   # ot_opcua_write_unauthorized_node.yml
```

Rules of the road:

- **Opt-in is explicit.** A missing, unreadable or malformed tenant file (or an
  `enabled_rules` that is not a list) never turns a default-off rule ON, and never
  turns a default-on rule off.
- **`disabled_rules` wins.** A rule listed in both `disabled_rules` and
  `enabled_rules` is OFF for that tenant.
- Listing a default-ON rule in `enabled_rules` is a harmless no-op.
- A `companion_of` rule whose sibling is default-off is itself default-off; opting
  in the sibling does not opt in the companion (list it too).
- Single-tenant installs can skip the tenant file: set the environment variable
  `FENGARDE_OPT_IN_RULES=<rule id>[,<rule id>...]` on the WS-4 detection service to
  opt those rules in for every tenant. (`Detector(opt_in_rules=[...])` does the
  same in tests and the eval harness.)
- Edits to a tenant file are picked up by the hot-reload watcher **when it is
  enabled** (`RULES_RELOAD_INTERVAL_S > 0` on the WS-4 detection service). In
  the compose stack it defaults to `5` (set in `infra/docker-compose.yml`), so
  a console rule toggle takes effect within seconds without restarting WS-4.
  The watcher is OFF only when `RULES_RELOAD_INTERVAL_S=0` is set explicitly
  (byte-identical load-once behavior; on such an install a tenant-file edit
  requires a WS-4 restart, since the per-tenant config is cached — see
  `services/ws4-detection/tenants.py::invalidate_cache`).
- `GET /rules` (WS-3) reports `default_enabled`, `opt_in` and the resulting
  `enabled` per tenant so the dashboard can say why a rule is off.

`tenant_id` comes from envelope v1 (`siem.tenant` on events, `tenant_id` on
alerts — see `services/shared/envelope.py` and `contracts/bus-topics.md`'s
"Envelope v1" section). Loaded and cached by
`services/ws4-detection/tenants.py::load_disabled_rules()`, consumed by
`Detector.process()` in `services/ws4-detection/main.py`.

This directory ships empty (no tenant files) — every deployment's events
carry `tenant_id: "default"` unless something upstream (a per-customer
collector, an explicit `meta["tenant_id"]` override) sets it otherwise, and
`default` has no config file here either, so nothing changes for a
single-tenant install.

## The tenant allow-list (`allowed-tenants.txt`)

A rule file here does not make a tenant known (a tenant with no file gets every
rule). Which tenants a deployment has is a separate, optional file in this
directory, `allowed-tenants.txt`: one tenant id per line (lowercase letters,
digits and hyphens, or `default`), `#` starts a comment. It is read by
`services/shared/tenant_allowlist.py`; the variable `FENGARDE_TENANTS`
(comma-separated) overrides it, and with neither the list is `default` plus
`TENANT_ID`, so a single-tenant install needs no file. A file with a bad
entry, or naming no tenant, is refused, never read as a smaller list.

`ws10-sealer` uses it: leaves for a tenant not on the list are
dead-lettered and get no seal log (`services/ws10-sealer/INTERFACE.md`).
`ws3-indexer` and `ws4-detection` use it too, but only when a list is configured
(`FENGARDE_TENANTS` or this file): then an unlisted tenant's messages are
dead-lettered, not scored or indexed (`services/ws3-indexer/INTERFACE.md`).
`ws6-inventory` does the same for `assets.updates`: the device is not stored
(`services/ws6-inventory/INTERFACE.md`; its HTTP API is not checked). A
multi-tenant install must list every tenant here before its documents are
sealed. In Compose this directory is the `tenants-config` volume, which
ws10-sealer mounts read-only and re-reads when the file's content changes.
If the file is removed or unusable while the sealer runs, it keeps the last
good list, logs an error and sets its `tenant_list_stale` metric, instead of
falling back to `default`. It also saves the last good list in its store
and, restarted while the file is missing or unusable, starts on that copy
(stale, with the metric and an error line). A multi-tenant install must set
`FENGARDE_TENANTS_FILE` (in Compose,
`FENGARDE_TENANTS_FILE=/app/contracts/tenants/allowed-tenants.txt`), so that a
first start without the file is refused instead of running on `default`. Leaves dead-lettered before a tenant was listed can be
replayed with `tools/dlq_peek.py --requeue seal.leaves.deadletter`.

```text
# contracts/tenants/allowed-tenants.txt
default
acme
```

This is an ENABLEMENT list, not a full per-tenant rule-pack system: every
tenant shares the same global rule set and condition logic, just a
different enabled/disabled subset. See
`tools/test_multi_tenant_isolation.py` for the proof this actually changes
detection behavior between two tenants on one shared stack.
