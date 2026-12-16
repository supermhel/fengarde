- **WS-6: one canonical MAC key per device.** The inventory stored a MAC exactly as it arrived, so on the bus path
  from ws2 `aa:bb:..`, `AA:BB:..` and `AA-BB-..` became three asset rows for one device. Upsert, get and list now
  key on the `AA:BB:CC:DD:EE:FF` form from the new shared helper `shared.ip_utils.canonical_mac`, which ws3's admin
  write path also uses. Input that was rejected before is still rejected. Keys stored in another spelling are
  renamed when the store opens, or merged into the canonical row when one exists (newest row's IP and last-seen;
  set fields, IP history and protocols kept). Proven by `services/ws6-inventory/test_mac_canonical.py`, which fails
  with 17 problems on the previous `store.py`.
