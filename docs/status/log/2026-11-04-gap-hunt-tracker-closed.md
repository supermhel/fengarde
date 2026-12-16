---
date: 2026-11-04
area: [governance]
prs: []
migrated: true
---
# Gap-hunt tracker closed (2026-11-04, branch fix/gap-hunt-open-rows)

Moved verbatim from `SSOT.md` section 1 (old line 66) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Gap-hunt tracker closed (2026-11-04, branch `fix/gap-hunt-open-rows`)** | Every open and partial row of `docs/archive/gap-hunt-status.md` and all 61 numbered MINOR findings were re-checked against `main` and fixed or decided; three tasks (GH-1 R4-129 real GeoIP data, GH-2 R4-52 session-gated API-key bootstrap, GH-3 re-verify the FIXED rows) went to the private roadmap. **Fixed, each with a test:** the ws4 image never ran its poison-pill rule guard (the Dockerfile lacked `tools/validate_rules.py` AND `engine`'s `parents[2]` walk resolved to `/` there; `ws4-detection/test_poison_pill_image_layout.py` rebuilds the image layout); the mutmut baseline was RED on `main` (2 tests, stale `RedisWindowCounter` fake after the 2026-10-29 window changes) and CI now runs it blocking before `mutmut run`; `fengarde_bench.py` exits 1 when most events are dropped and the live bench burst ids are unique per run (`tools/test_bench_gates.py`); the live MFA e2e now attempts a TOTP replay; ws6 stores share one write lock when they share a SQLite file; rule file names are validated against `FILENAME_FAMILIES`; `FENGARDE_GEOIP_PATH` selects the geo map and WS-2 warns while the sample map is active. **Not proven here:** the live MFA e2e ran in-process, not in the Docker stack; nothing was mutation-tested; R4-52 and a full GeoIP dataset are not done. |
