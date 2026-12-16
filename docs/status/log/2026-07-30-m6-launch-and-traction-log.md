---
date: 2026-07-30
area: [governance]
prs: [23, 24]
migrated: true
---
# M6 launch (2026-07-30), traction log to 2026-11-26 and the launch gate criteria

Moved verbatim from `SSOT.md` section 5 (old lines 511-571) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

> ## 5. M6 launch — EXECUTED 2026-07-30 (real outcome, needs periodic follow-up)

**Launched, to 2 communities — corrected 2026-08-21.** The owner manually posted FENGARDE to
**r/selfhosted and r/blueteamsec** on 2026-07-30 and personally answered comments/questions
there. This section previously claimed "4 communities," inferred from
`docs/posts/launch-checklist.md`'s planned sequence (historical, moved out of this repo
2026-07-21, §4) without per-post confirmation — that inference was wrong. r/netsec,
r/cybersecurity, and Show HN were **skipped at post time**, not posted: the posting account was
too new to clear those platforms' anti-spam/karma/account-age thresholds. A follow-up wave
(retrying the 3 skipped posts now that the account has aged, plus German/European community
candidates matching this project's own Germany-first positioning) is planned — see
`fengarde-sec/docs/from-public-repo/posts/launch-checklist.md`'s "Next wave" section for the
detail; not tracked here since it's launch-planning content, per §4's standing rule.

**Traction log** (mechanism per `fengarde-sec/docs/2026-07-30-forward-plan-v2.md` §5.2 — a dated
table here, not a new file; cadence weekly for the first month, then monthly). Each row a real
`gh api repos/supermhel/fengarde` check, not a guess:

| Date | Stars | Forks | Open issues/PRs | Notable inbound |
|---|---|---|---|---|
| 2026-07-30 | 8 | 0 | 0 | Launch day, 2 communities posted (r/selfhosted, r/blueteamsec — see correction above) |
| 2026-08-06 | 10 | 0 | 0 | No inbound design-partner or MSSP contact yet |
| 2026-08-21 | 11 | 0 | 0 | No inbound design-partner or MSSP contact yet; weekly cadence lapsed since 2026-08-06, this row catches it up |
| 2026-08-28 | 11 | 0 | 0 | **WP-0.4 distribution restart started** (owner, 2026-08-28) — the roadmap's Phase 0.4 weekly cadence (r/netsec / Show HN / r/cybersecurity retry + German/EU + optional 5th) is in motion; post outcomes + URLs to be logged here as they land. Cadence restored. |
| 2026-10-14 | 12 | 0 | 3 issues, 0 PRs (2026-10-20: 12 stars, 0 forks, 0 issues, 3 open PRs (#105-#107, mine)) | **Credibility pack shipped** (public detection benchmark in-repo, OSS-Fuzz files ready, SECURITY-INSIGHTS.yml + DCO landed). Traffic (14 days to 2026-10-12, `gh api repos/supermhel/fengarde/traffic/views`): 9 views / 9 uniques — the clean signals remain small and the clone counts stay CI-contaminated (not reported as evidence); no inbound design-partner or MSSP contact yet. Cadence lapsed since 2026-08-28; this row catches it up. |
| 2026-11-26 | 20 | 5 | 0 issues, 0 open PRs | `v0.12.0` released 2026-11-19 (`gh release list`). Traffic (`gh api repos/supermhel/fengarde/traffic/views`, the 14-day window ending at check time): 100 views / 43 uniques. Clone counts are still CI-contaminated and are not reported as evidence. This file records no inbound design-partner or MSSP contact; this check did not search for one. Cadence lapsed again since 2026-10-14; this row catches it up. |

Still a point-in-time signal, not a verdict — track the trend across check-ins, don't over-read
any single row.

The gate-criteria table below records the readiness assessment that was true going into
launch (all green since 2026-07-19, per the "Bottom line" note) — kept as the historical record
of what launch was actually gated on, now superseded by the fact that launch has happened.

**Gate criteria (combined plan, M6): M1 chaos gate + M2 bench/badges + M4 MSP-grade green.**

| Gate | Status | Why |
|---|---|---|
| M4 MSP-grade | **Green** | Multi-tenancy, RBAC, versioned API, webhooks, plugins, ops lifecycle all built, tested zero-infra AND live (Track X closeout, PR#23) — the ILM/ISM policy-schema gap this row used to flag is now **fixed and live-verified** (§2). |
| M2 bench numbers + quality floor | **Green — CLOSED 2026-07-22** | Real, reproducible EPS/RSS numbers in README; ruff + coverage + **mypy now blocking** (re-measured 47 real findings, all fixed) + **mutmut baseline measured** (142 mutants on `services/shared/sessions.py`, 72% kill rate, informational) — see §1's "Forward roadmap" row for the full account. |
| M2 badges (CI/CodeQL/Scorecard) | **Green — fired 2026-07-19** | All three workflows have run on `main` and are green; Scorecard's findings drove a supply-chain pinning pass (54→19 accepted alerts, see §1's CI row). No longer "wired, not fired" — this was true as of 2026-07-18 and is now stale in the other direction; corrected here 2026-07-23. |
| M1 `make chaos` | **GREEN — PASS (2026-07-18)** | `scenarios=40 lost=0 duplicated=0`, all 5 pipeline services SIGKILLed mid-replay on a fresh live stack (Docker Desktop 4.80.0). Getting here burned down 4 real harness bugs across 4 runs (compose-kill restart suppression, killer-thread race, future-timestamped scenarios tripping the P0 window-poisoning guard, shared-username triggering the spray rule cross-scenario) — full history in §2's chaos row and `tools/chaos_test.py`'s honesty note. The interim "34/40 lost" scare was the P0 far-future guard doing its job against the harness, not a pipeline defect. |

**Bottom line: all four gate criteria were green going into launch** (M1 chaos closed
2026-07-18, M2 badges fired 2026-07-19, M2 quality floor closed 2026-07-22, M4 green since
PR#23). **M7's continuous tracks (MITRE empirical fire-check, Prometheus/Grafana
observability, Modbus OT expansion) were also substantially done as of PR#24 (2026-07-23)**,
though M7 was never a launch gate to begin with. The owner made the launch call on 2026-07-30
with all four gates green — this file recorded the facts, the owner made the decision, per
the standing division of responsibility.

M5 (NIS2 template layer) was strongly preferred in the launch narrative per the plan and is
also done (§1) — it shipped as part of what got launched.

**The launch-sequencing plan (relocated out of this repo, §4) has been partly executed** — the
owner ran 2 of its 4 planned posts (r/selfhosted, r/blueteamsec) on 2026-07-30 and engaged with
the resulting comments; r/netsec and Show HN were skipped at the time (account-age thresholds,
see the correction above), not run. What remains open is both the 2 skipped core posts (plus
German/European communities the original English-only sequence never covered) and ongoing
traction tracking (star count, inbound interest) — not the launch decision itself, which stands.
