- `ws6-inventory` now applies the tenant allow-list to `assets.updates`, as `ws3-indexer` and
  `ws4-detection` do: with a configured list, a device of an unlisted tenant is not stored or announced,
  and the message is dead-lettered to `assets.updates.deadletter`. Without a list nothing changes. The
  HTTP API is not checked against the list. Proven on the memory bus; not run on Redis or a live stack.
- **Upgrade note:** WS-1's asset observations carry no tenant, so a list without `default` stops the
  inventory from learning devices from the bus. Compose now mounts `tenants-config` read-only into
  `ws6-inventory`; a custom deployment has to give it the variables or the file itself.
