- `windows_eventlog` parser: Windows writes `-` for "no value"; a real Winlogbeat 4624 or boot-time 4688 record gave a host or
  an account named `-`. Such a field is now left out (`test_windows_eventlog.py`).
- Docker shipping recipe: `fluent-bit-docker.conf` did not start since 2026-11-11, because `DB` and `storage.type` stood in the
  Lua filter instead of the `[INPUT]`. It runs again; two records it produced are committed as samples, and
  `test_shipping_recipes.py` refuses these options outside an `[INPUT]`.
- `sysmon` parser: a network record (EventID 3) without a reverse lookup result gave a destination host named `-`. The field is
  now left out (`test_sysmon.py`).
- `windows_eventlog` parser: when a record does not name who acted (`-`, or no Subject at all), the account it was done to is no
  longer shown as the actor (account events, 4688, 4689, 4672, 4697); the message says `(by ?)`. Name, domain and SID of an actor now always
  come from the same side of the record, for logons too, and in the `active_directory` parser (`test_windows_eventlog.py`).
