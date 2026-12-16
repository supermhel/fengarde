---
date: 2026-07-22
area: [inventory-ot, parsers]
prs: []
migrated: true
---
# M7 continuous track: OT expansion -- Modbus/TCP protocol-anomaly detector (2026-07-22)

Moved verbatim from `SSOT.md` section 1 (old line 151) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| M7 continuous track: OT expansion -- Modbus/TCP protocol-anomaly detector (2026-07-22) | New `services/ws2-normalization/parsers/modbus_anomaly.py`, the second OT source after `opcua_audit.py`, deliberately scoped DIFFERENTLY: Modbus/TCP has no vendor audit-log format at all (bare request/response control protocol, no login-gated vocabulary the way S7's is), so this parser classifies one *observed* frame's function code against the protocol's own public function-code table (Modbus Application Protocol V1.1b3) for 3 anomaly classes (`exception_response`, `unknown_function_code`, `unauthorized_write` -- the last a small, explicitly-declared "expected safe" address-range heuristic, same shape as `opcua_audit.py`'s `_CONFIG_NODE_MARKERS`) rather than "parsing a vendor log" that doesn't exist to parse -- full scope-boundary reasoning in `docs/archive/superpowers/specs/2026-07-22-modbus-anomaly-scope.md`, written specifically so a future reader doesn't mistake it for a second vendor-log parser. New rule `ot_modbus_unauthorized_write.yml` (ATT&CK-ICS T0855 Unauthorized Command Message / TA0106 Impair Process Control) ships with a real producer fixture, passes `check_rule_producers.py`'s anti-dormancy gate and `eval/attack/fire_check.py`'s empirical firing check on the first try. 10 new tests (`test_modbus_anomaly.py`), `tools/coverage_gate.py`'s WS-2 test list updated. Parsers 15->16, rules 26->27. |
