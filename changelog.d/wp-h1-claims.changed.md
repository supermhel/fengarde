- Claim register (`docs/claims.yml`, H1): ten rows that had only a hand-recorded run, or nothing, now
  run automatically. Gate (tier fast, new `tools/test_claim_guards.py`): `callout-opensearch`,
  `notdone-parsers`, `notdone-s7`, `cap-static-demo`, `intro-limits`. CI: `hero-siem-anchor`, `cap-console`,
  `notdone-prometheus` and `cap-chaos` in CI job `container-smoke`, `eval-detection` in the scheduled Nightly Eval
  workflow. `notdone-parsers` and `notdone-s7` move from NOT TESTED to PASS, because a gate check now shows
  that the parsers are still missing. `notdone-s7`'s summary now gives the README's reason (the old one
  still gave the outdated Siemens-login reason) and names what `siemens_netsyslog` reads: SCALANCE and RUGGEDCOM
  RX1400, synthetic lines only. No README claim changed.
- `tools/claims.py --check`: a `runs_in: manual` row must name its last recorded run (`recorded:` date,
  command, an output path that exists) and say why it is not automated (`why_manual`). A row that is not
  manual may not carry either field. Six rows that other work packages own are exempt, and the
  exemption list may only shrink. `docs/CLAIMS.md` shows both fields in the evidence column. Tests:
  `tools/test_claims.py` (ten new cases). Still manual, with a reason: `cap-ha`, `intro-built-for`,
  `perf-ci-envelope`, `try-make-demo`.
- CI job `container-smoke` now runs more steps on the stack it boots. It sends a two-stage lab attack and waits
  for the incident. It turns RBAC on, creates the analyst and read_only accounts with generated, masked
  passwords (`tools/console_e2e/ci_accounts.mjs`), and runs `check.mjs` (strict), `mfa.mjs` and `prom.mjs`,
  with the observability profile's Prometheus started for the last one. The chaos test runs last.
  `check.mjs` gains `FENGARDE_E2E_STRICT=1`: with it set, no alarm row, incident or graph edge to open is a
  failure instead of a skipped check. CI job `console` also builds the demo mode from source and checks its
  recorded-data labels.
  `prom.mjs` now reads the scrape targets from `infra/prometheus.yml` (eight since `ws10-sealer`; it expected
  seven and missed two-digit service names; any `- host:port` item now counts). The chaos step runs on its own IP block (`CHAOS_IP_OFFSET`). The
  first run (CI run 49471941192, 2026-12-15) passed every new step; the four rows cite it.
