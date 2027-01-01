- **With users in WS-3 (RBAC on):** the console's inventory page shows a user the devices of the own customer, no longer
  those of the one server key, and WS-6 without any API key is no longer open. No new setting with the repository's
  Compose files; update WS-3, WS-6 and WS-7 together. With a Compose file of your own set `WS3_AUTH_URL` for WS-6, or
  only the inventory page stops working for logins (`docs/guides/secure-defaults.md`, "Upgrading"). Without users
  everything stays as it was, except that a demo without any API key answers 503 while WS-3 is down.
- **WS-6 checks a write again when its body has arrived**, for logins, API keys and the demo without keys. If the
  access ended, became read-only or changed its customer in the meantime, the write is refused and nothing is stored;
  before, it still went through with the old rights. A request that waits more than 3 s for the store is checked again
  (a write) or answered with 503 (a read).
- **A device is stored for the customer that was named, or not at all.** `POST /assets/upsert` with an API key of another
  customer answers 403, and adding such a device in the console answers 502 and says what to set; before, both answered
  200 and the device went to the key's own customer. `FENGARDE_API_KEY` stays the inventory key of `default`: for other
  customers set `INVENTORY_API_KEY` to a key for all customers. Scripts that name another customer than their key's have to
  leave `tenant_id` out.
