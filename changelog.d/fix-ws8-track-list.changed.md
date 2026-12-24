- WS-8: the work for one alert is bounded by the member cap (`CORRELATION_MEMBER_CAP`, default 200) for the
  whole life of a track. A member evicted for the cap also leaves the track's window list, and an alert asks that
  list only about the track's current members. No migration: ids an installation holds in Redis without a member
  behind them are not read, and leave within the horizon (24 h by default). Members are now the newest by time and
  then by alert id, so with equal timestamps a redelivered alert no longer swaps places with another one. The
  lookup for causal keys that another incident also holds stops at the first such incident. Incident ids, tactics,
  first-seen time and the `truncated` flag are unchanged.
  Proven without infrastructure by `services/ws8-correlation/test_track_bounds.py` (entries and calls per alert,
  redelivery, late alerts, two replicas interleaved at every call). The new Redis commands run against real servers
  in CI (`test_window_redis_live.py`, Redis 7 and 6.0). Not measured: alerts per second on a live stack.
