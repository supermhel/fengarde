---
date: 2026-08-11
area: [ha]
prs: []
migrated: true
---
# Proven vs. claim: Acked events survive a real Redis PRIMARY failover (the class make chaos structurally cannot see)

Moved verbatim from `SSOT.md` section 2 (old line 216) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Claim | Status | Evidence |
|---|---|---|
| Acked events survive a real Redis PRIMARY failover (the class `make chaos` structurally cannot see) | **Proven live (2026-08-11)** | `make ha-verify` → `tools/chaos_failover_test.py` + `tools/chaos_failover_probe.py`. Contract under test, stated precisely: **every `produce()` that RETURNED SUCCESS must be readable after the promotion**; a produce that RAISED is not covered, because refusing the write is FIX 23's guarantee working rather than a violation — so successes and refusals are tracked separately and only successes are asserted on. Live run against the HA profile: 20 baseline writes, primary `siem-bus-ha-2` (172.28.0.12) SIGKILLed mid-produce, Sentinel promoted 172.28.0.11, **22 acked / 22 present after failover / 0 lost**, with 1 write refused mid-election (`TimeoutError`) — exactly the min-replicas-to-write trade-off holding the line instead of acking an unreplicated write. Read-back uses a FRESH client against the promoted node, so it reflects that node's actual state rather than anything cached on the producer's connection. Needs the HA profile (`make ha-up`); skips cleanly otherwise. |
