---
date: 2026-11-04
area: [parsers]
prs: []
migrated: true
---
# TCP syslog ingest (WP-1.2, 2026-11-04, branch wp/1.2-tcp-syslog)

Moved verbatim from `SSOT.md` section 1 (old line 65) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **TCP syslog ingest (WP-1.2, 2026-11-04, branch `wp/1.2-tcp-syslog`)** | WS-1 gains a live TCP syslog listener (`collectors/syslog_tcp_server.py`), port 5515 (compose-published `5515:5515/tcp`), RFC 6587 framing — `newline` default, `octet-counting` via `SYSLOG_TCP_FRAMING` — with per-connection reassembly of partial frames, oversize-frame reject (conn closed + counted), idle timeout, bounded concurrent connections, and opt-in spool (`SYSLOG_TCP_SPOOL_PATH`). It shares ONE `SyslogDispatcher` (`collectors/syslog_dispatch.py` — extracted from the UDP path, behaviour and API byte-identical: `test_syslog_udp.py` 54/54 unchanged) for token-bucket rate limiting, spool fallback, counters and per-source metrics; `/health` and `/metrics` cover the TCP listener. Contract tests `test_syslog_tcp.py` 18/18 (both framings, header/body splits, oversize reject, byte-at-a-time trickle, 16 concurrent conns, connection limit, idle close, spool fallback), wired into the fast tier — `GATE_TIER=fast` green on the branch. Operator doc `docs/guides/syslog-tcp.md` (rsyslog/syslog-ng configs). TLS/RFC 5425 = follow-up PR. |
