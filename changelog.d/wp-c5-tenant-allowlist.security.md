- `ws3-indexer` and `ws4-detection` now apply the tenant allow-list when one is configured
  (`FENGARDE_TENANTS` or `allowed-tenants.txt`): messages of an unlisted tenant are dead-lettered,
  not scored, indexed or sent to webhooks. `seal.checkpoints` and `seal.receipts` are still stored, so
  a tenant taken off the list keeps the proof of what was already sealed. Without a list nothing
  changes, and the metric `tenant_allow_list_enforced` is 0. Proven on the memory bus; not run on Redis
  or a live stack.
- **Upgrade note:** an install that already has a list (set for sealing) starts refusing every tenant
  the list leaves out, and messages with no tenant if `default` is not listed. Check it before updating.
  Refused messages can be requeued with `tools/dlq_peek.py --requeue <topic>.deadletter`, up to
  `FENGARDE_TENANT_DEADLETTER_MAX` entries per stream (default 10,000). Refused messages above that
  limit, or larger than 16 KiB, are dropped and gone (`unknown_tenant_dropped`,
  `unknown_tenant_dropped_oversize`).
- A tenant that is not a string no longer aborts a fair-consume read batch.
- Limit: a list file at the default path that is deleted before a restart turns enforcement off (every
  tenant is processed again, with a warning). Set `FENGARDE_TENANTS_FILE` to refuse the start instead.
