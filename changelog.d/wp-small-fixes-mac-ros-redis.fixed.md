- **WS-6: one canonical MAC key per device.** The inventory stored a MAC exactly as it arrived, so on the bus path
  from ws2 `aa:bb:..`, `AA:BB:..` and `AA-BB-..` became three asset rows for one device. Upsert, get and list now
  key on the `AA:BB:CC:DD:EE:FF` form from the new shared helper `shared.ip_utils.canonical_mac`, which ws3's admin
  write path also uses. Input that was rejected before is still rejected. Keys stored in another spelling are
  renamed when the store opens, or merged into the canonical row when one exists (newest row's IP and last-seen;
  set fields, IP history and protocols kept; the open IP interval is the one for the merged IP). Proven by
  `services/ws6-inventory/test_mac_canonical.py`, which fails with 17 problems on the previous `store.py`.
- **WS-6: a dash-spelled MAC no longer loses its new-device alert.** The bus consumer announced a new device with
  the MAC as it arrived, but the `inventory_diff` parser takes colons only, so a dash spelling was dropped there
  after the device was already on file. The notification and its partition key now carry the canonical form.
  Proven by `services/ws6-inventory/test_bus_consumer.py` (6 problems on the previous consumer).
- **Tests: the opt-in Redis half of `services/shared/test_sessions.py` no longer counts other processes' sessions.**
  `count()` scans every key under the session prefix, so on a shared Redis (two gate runs, or a run beside the
  live stack) `test_count` failed whenever another process held sessions. The Redis half now uses a run-unique key
  namespace and removes its keys at the end. With one foreign session written during each create (a forced
  interleaving against a throwaway Redis), the previous test failed 5 of 5 runs and the new one passed 5 of 5.
