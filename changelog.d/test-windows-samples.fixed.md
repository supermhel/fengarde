- `windows_eventlog` parser: Windows writes `-` for "no value"; a real Winlogbeat 4624 or boot-time 4688 record gave a host or
  an account named `-`. Such a field is now left out (`test_windows_eventlog.py`).
- Docker shipping recipe: `fluent-bit-docker.conf` did not start since 2026-11-11, because `DB` and `storage.type` stood in the
  Lua filter instead of the `[INPUT]`. It runs again; two records it produced are committed as samples, and
  `test_shipping_recipes.py` refuses these options outside an `[INPUT]`.
- `sysmon` parser: a network record (EventID 3) without a reverse lookup result gave a destination host named `-`. The field is
  now left out (`test_sysmon.py`).
