- `windows_eventlog` parser: Windows writes `-` for "no value"; a real Winlogbeat 4624 or boot-time 4688 record gave a host or
  an account named `-`. Such a field is now left out (`test_windows_eventlog.py`).
