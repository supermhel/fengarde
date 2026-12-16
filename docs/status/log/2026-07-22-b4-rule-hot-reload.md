---
date: 2026-07-22
area: [detection]
prs: []
migrated: true
---
# B4 rule hot-reload (v0.5, done)

Moved verbatim from `SSOT.md` section 1 (old line 124) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| B4 rule hot-reload (v0.5, done) | Opt-in mtime-poll watcher (`RULES_RELOAD_INTERVAL_S`, default 0 = off, byte-identical to pre-B4 behavior): `Detector.reload()` re-parses `contracts/rules/`+allowlists and atomically swaps in the new set, fail-closed on a malformed edit (old set kept, logged loudly). Window-state semantics documented in `services/ws4-detection/main.py`: counters key by rule id, so unchanged rules keep in-flight windows across a reload. `services/ws4-detection/test_hot_reload.py` (zero-infra). **Caveat surfaced by this work**: `contracts/` is baked into the ws4-detection image via Dockerfile `COPY`, not volume-mounted, so hot-reload as shipped only fires on a bind-mount/non-Docker deployment or after an image rebuild — a live-Docker demo of hot-reload picking up a host-side edit with no rebuild is a real follow-up gap, tracked here rather than silently assumed to work. |
