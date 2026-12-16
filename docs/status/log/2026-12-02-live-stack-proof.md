---
date: 2026-12-02
area: [pipeline-core, demo]
prs: []
migrated: true
---
# Live-stack proof (roadmap L1, 2026-12-02, branch wp/l1-live-proof, on main 44254c39)

Moved verbatim from `SSOT.md` section 1 (old line 22) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Live-stack proof (roadmap L1, 2026-12-02, branch `wp/l1-live-proof`, on main `44254c39`)** | Recorded in `docs/reports/live-verification-2026-12-02.md` (Docker Desktop 29.6.1, fresh volumes per compose project, owner's `infra_*` volumes untouched). `make demo`: first alert 78.4 s and 84.9 s after `compose up` with built images, a third run of about 10 min was a timing-script fault, not a stall (the script left Compose's output pipe unread; Compose blocked until it exited; found in a same-day follow-up) -> claim try-make-demo FAIL. `make chaos` on a fresh cluster: exit 0, lost=0, duplicated=0 -> cap-chaos PASS. `check.mjs` 93/93 (one wrong rule-restore check fixed in the test) and `mfa.mjs` 7/7 -> cap-console PASS. Prometheus profile: `prom.mjs` 3/3, 7/7 targets up with event rates -> notdone-prometheus FAIL (the README's "not proven" no longer holds; follow-up the same day moved the README row to Works, claim PASS). B8: UDP 5514/TCP 5515 never set `siem.sender`; HTTP 8554 sets the Docker gateway `172.21.0.1` for every outside sender, so `FENGARDE_WS1_DIRECT=1` would bind `observed` keys to one shared address on Docker Desktop; a forged UDP source produced no key (default unchanged; input for S2). Lab demo re-recorded with the S10 wording in a separate PR. |
