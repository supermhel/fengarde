---
date: 2026-11-04
area: [parsers]
prs: []
migrated: true
---
# Shipper adapters (WP-1.3, 2026-11-04, branch wp/1.3-shipper-adapters)

Moved verbatim from `SSOT.md` section 1 (old line 62) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Shipper adapters (WP-1.3, 2026-11-04, branch `wp/1.3-shipper-adapters`)** | WS-2 gains `adapters/` — four pure, total adapters (`fluentbit-winevtlog`, `winlogbeat`, `fluentbit-journald`, `docker-json`) rewritting real shipper JSON into the dict the target parser already expects, before `resolve()`; parsers untouched. Selection: `meta.shipper` (new additive `X-Fengarde-Shipper` header / `?shipper=` on the ws1 HTTP ingest edge, validated 1-64 chars of `[A-Za-z0-9._:-]`) with deterministic shape-sniff fallback; unknown → payload unchanged, never raises (3,039-mutation totality sweep, incl. boundary timestamps on every time field; `adapt_record` is itself exception-total). Windows records route per-record (Sysmon provider/EventID → `sysmon`, else `windows_eventlog`) so one mixed Security+Sysmon channel works; journald/docker rebuild the RFC 3164 line from record fields ONLY (sshd identifier → `linux_ssh` via text-sniff; id-less docker json-file lines = documented no-op, not fabricated). Fixture provenance ledger in docs/guides/input-adapters.md: fluent-bit winevtlog = REAL capture (2.0.6, 2023-01-17, ClickHouse post); winlogbeat = template-derived from the official exported-fields catalog; journald = schema-derived from systemd `journal-fields(5)`; docker = docs example. `test_adapters.py` wired into the fast tier (fixtures → full WS-2 path → valid OCSF, sniff negative controls, precedence, sweep). |
