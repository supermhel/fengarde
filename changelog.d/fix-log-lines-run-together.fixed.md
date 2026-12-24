- Logs: two records could end up on one line when `PYTHONUNBUFFERED` is set, which a log collector
  cannot parse. `ws6-inventory` now writes each record and its newline in one call, and the shared
  logger writes one record at a time (lines over 4096 bytes could interleave between threads).
  Proven with `test_log.py` and `test_tenant_allowlist_gate.py`. Other `print()` calls to stderr are
  unchanged.
