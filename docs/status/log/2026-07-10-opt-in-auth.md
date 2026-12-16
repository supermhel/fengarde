---
date: 2026-07-10
area: [hardened-access]
prs: []
migrated: true
---
# Opt-in auth (v0.4 Track S)

Moved verbatim from `SSOT.md` section 1 (old line 132) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| Opt-in auth (v0.4 Track S) | `FENGARDE_API_KEY` shared-secret on the WS-3 triage + WS-6 inventory APIs (`services/shared/authz.py`); opt-in dashboard basic-auth via `infra/docker-compose.auth.yml` override; opt-in Redis `AUTH` via `REDIS_PASSWORD`. All default OFF (unset = fully open, matching v0.1-v0.3 behavior) — a real deployment opts in. OpenSearch/Redis/Dashboards ports now bound to `127.0.0.1` by default (were `0.0.0.0`); OpenSearch's own security plugin stays disabled (documented scope cut, see `SECURITY.md` §2). |
