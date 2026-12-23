- `ws3-indexer` and `ws4-detection` now apply the tenant allow-list when one is configured
  (`FENGARDE_TENANTS` or `allowed-tenants.txt`): messages of an unlisted tenant are dead-lettered,
  not scored, indexed or sent to webhooks. **Before updating:** an install that already has a list
  (set for sealing) must check it names every tenant; refused messages can be requeued with
  `tools/dlq_peek.py --requeue <topic>.deadletter`. Without a list nothing changes, and the metric
  `tenant_allow_list_enforced` is 0. Proven on the memory bus; not run on Redis or a live stack.
