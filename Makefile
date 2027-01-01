# FENGARDE — developer entry points.
# Quick start:  make preflight && make demo
# Contributor loop (no Docker):  make test

COMPOSE := docker compose -f infra/docker-compose.yml

.PHONY: help preflight demo up-hardened down-hardened rotate-hardened check-surfaces console-readable test adversarial e2e one-minute nis2-demo up down ha-up ha-down chaos test-live ha-verify ha-recovery attack-scorecard eval-detection eval-blind-recall mutation-test bench loadtest scorecard scorecard-run

PYTHON ?= python3

help:
	@echo "FENGARDE targets:"
	@echo "  make preflight  - check this machine is ready (vm.max_map_count, Docker RAM, free ports)"
	@echo "  make demo       - preflight + bring up the full stack (see banner for current limits)"
	@echo "  make test       - run the full zero-infra contract test suite (no Docker needed)"
	@echo "  make e2e        - zero-infra ACCEPTANCE test: SSH brute-force -> real alert (no Docker)"
	@echo "  make one-minute - zero-infra: raw lines -> incident -> verified evidence -> NIS2 draft DE+EN"
	@echo "  make nis2-demo  - zero-infra: bank-DB priv-esc alert -> German NIS2 draft (no Docker)"
	@echo "  make up         - start the DEMO stack detached (no login, OpenSearch security off; not for real data)"
	@echo "  make up-hardened - start the hardened profile: TLS edge, console login, OpenSearch security (needs infra/hardened.env)"
	@echo "  make rotate-hardened - rotate the hardened secrets of the running stack (ROTATE_ARGS=--dry-run to preview)"
	@echo "  make check-surfaces - list open surfaces of the demo and hardened profiles (reads config, starts nothing)"
	@echo "  make console-readable - for developers: build the console unminified, with source maps (Node 22; docs/guides/console-debugging.md)"
	@echo "  make down       - stop the stack and remove volumes"
	@echo "  make ha-up      - OPT-IN: Sentinel + 3-node OpenSearch HA profile (needs the Redis passwords, docs/guides/redis-users.md)"
	@echo "  make ha-recovery - kill and restart the HA stack under traffic, count losses (about 40 min)"
	@echo "  make ha-down    - stop the HA profile and remove its volumes"
	@echo "  make chaos      - M1 correctness gate: kill each service mid-replay,"
	@echo "                    assert zero lost/duplicate alerts (needs 'make up' first)"
	@echo "  make test-live  - OPT-IN: real Redis + OpenSearch (needs 'make up' or REDIS_URL/OPENSEARCH_URL)"
	@echo "  make attack-scorecard - P3-2: declared ATT&CK/ATLAS coverage + Navigator layer export (zero infra)"
	@echo "  make eval-detection   - P3 eval lane: EVTX/Splunk oracle-replay detection accuracy (needs datasets, see eval/detection_accuracy/README.md)"
	@echo "  make eval-blind-recall - blind-recall lane: fetch pinned third-party corpora, score FENGARDE against dataset-author ATT&CK labels (needs network + git-lfs)"
	@echo "  make scorecard  - step 7: render eval/SCORECARD.md, then --check it against the artifacts (--check is what 'make test' runs)"
	@echo "  make scorecard-run - step 7: re-run EVERY instrument first, then --check (writes shared gitignored artifacts; NEVER run concurrently with 'make test')"

# DX3 — the "doctor". Fails fast with plain-English remedies before anything starts.
preflight:
	@sh infra/preflight.sh

# v0.4 Track D1: the 10-minute quickstart. `devkit-feeder` (DX2-live) injects
# a real SSH brute-force burst into the live pipeline on every `up`, so a
# fresh stack shows a REAL alert in the dashboard with no manual step.
demo: preflight
	@echo ""
	@echo "=================================================================="
	@echo " Bringing up the full stack. A real SSH brute-force alert appears in"
	@echo " the console -- http://localhost:8080 -- no manual step (devkit-feeder)."
	@echo " Measured with images built and the machine not overloaded: 42-61 s on a"
	@echo " quiet Windows laptop, 20-22 s on a cloud machine (one start of 18: 51 s);"
	@echo " on a page that is already open 47-68 s and 20-31 s. The first start also"
	@echo " builds the images; a busy machine can take several minutes."
	@echo " Zero-Docker proof of the same pipeline logic: make e2e"
	@echo "=================================================================="
	@echo ""
	$(COMPOSE) up

# Contributor inner loop — zero infrastructure.
test:
	@bash run_all_tests.sh

# For developers only. The build that ships is `npm run build`; nothing publishes this one, and
# tools/check_console_build.py fails when a source map turns up in docs/. The result is git-ignored.
console-readable:
	cd services/ws7-dashboard/app && { [ -d node_modules ] || npm ci --no-audit --no-fund; }
	cd services/ws7-dashboard/app && npx vite build --sourcemap --minify false --outDir dist-readable --emptyOutDir

# Phase 1 twin (WP-1-F): full AI-to-OT attack-chain scorecard, zero infra.
# Runs eval/twin/report.py (PLC sim -> real parsers -> real detector -> oracle
# grading), writes eval/twin/report.json, appends one row to eval/trend.jsonl.
twin:
	@$(PYTHON) eval/twin/report.py

# Phase 4 (WP-4-A): adversarial system-level validation lane, zero infra.
# Deterministic + BLOCKING: mutation matrix via Layer A (real
# WS-2->WS-4->WS-8), curated corpus via Layer B, mutation-robustness landing
# in the twin scorecard. Layer C (adaptive LLM adversary) NEVER runs here --
# it is the nightly workflow's alone (.github/workflows/nightly-adversary.yml).
adversarial:
	@$(PYTHON) eval/adversarial/mutate.py --selfcheck
	@$(PYTHON) eval/adversarial/layer_a.py --seed 7
	@$(PYTHON) eval/adversarial/corpus_b.py
	@$(PYTHON) eval/adversarial/test_layer_a.py

# v0.1 acceptance test — proves SSH brute-force -> real alert in the index,
# idempotent under replay, with no Docker/Redis/OpenSearch.
e2e:
	@$(PYTHON) tools/demo_e2e.py

# R2: one command, raw log lines -> verified incident -> NIS2 draft DE+EN (zero infra).
# Same as `fengarde-demo` after `pip install -e .`.
one-minute:
	@$(PYTHON) tools/fengarde_demo.py

# M5: proves the NIS2 public template layer end to end -- a real alert
# (bank_db_priv_esc.yml) becomes a German NIS2/SS32 BSIG notification
# draft, zero infra, zero manual steps (docs/guides/nis2-report-generator.md).
nis2-demo:
	@$(PYTHON) tools/demo_nis2.py

up: preflight
	@echo "FENGARDE DEMO profile: no login, OpenSearch security off. For real data use 'make up-hardened' (docs/guides/hardened-profile.md)."
	$(COMPOSE) up -d

# S3: the hardened profile, the default for any install that is not a demo. Secrets come from
# infra/hardened.env (python tools/hardened_env.py --write infra/hardened.env); the strict
# open-surface check runs first and stops the start if anything is OPEN.
HARDENED_ENV ?= infra/hardened.env
# ADR-012 S2-M: MTLS=1 adds ws1's client-certificate listeners (infra/docker-compose.mtls.yml, needs FENGARDE_MTLS_DIR).
MTLS ?=
# ADR-013: SEAL_COPY=1 adds the sealer's second copy (infra/docker-compose.seal-copy.yml, needs SEAL_COPY_HOST_DIR). Once
# the copy is set up, every target below needs it: without it ws10-sealer refuses to start (up and rotate say so first).
SEAL_COPY ?=
HARDENED_COMPOSE := docker compose -f infra/docker-compose.yml -f infra/docker-compose.tls.yml -f infra/docker-compose.hardened.yml $(if $(MTLS),-f infra/docker-compose.mtls.yml) $(if $(SEAL_COPY),-f infra/docker-compose.seal-copy.yml) --env-file $(HARDENED_ENV)

up-hardened: preflight
	$(PYTHON) tools/check_open_surfaces.py --profile hardened --env-file $(HARDENED_ENV) --observability $(if $(MTLS),--mtls) $(if $(SEAL_COPY),--seal-copy) --strict
	$(HARDENED_COMPOSE) up -d

down-hardened:
	$(HARDENED_COMPOSE) down

# S3b e: rotate the hardened secrets of a running stack (OpenSearch users through the security API,
# Grafana through its API, then the env file and a restart). ROTATE_ARGS="--dry-run" or
# ROTATE_ARGS="--only FENGARDE_INGEST_TOKEN"; see tools/rotate_hardened.py.
rotate-hardened:
	$(PYTHON) tools/rotate_hardened.py --env-file $(HARDENED_ENV) $(if $(MTLS),--mtls) $(if $(SEAL_COPY),--seal-copy) $(ROTATE_ARGS)

check-surfaces:
	$(PYTHON) tools/check_open_surfaces.py --profile demo
	@echo
	$(PYTHON) tools/check_open_surfaces.py --profile hardened --env-file $(HARDENED_ENV) $(if $(MTLS),--mtls) $(if $(SEAL_COPY),--seal-copy)

down:
	$(COMPOSE) down -v

# Opt-in HA profile: Redis Sentinel (1 primary + 2 replicas + 3 Sentinels) +
# 3-node OpenSearch, on top of the default single-instance stack. Requires
# REDIS_PASSWORD to be set. See infra/docker-compose.ha.yml's header comment.
ha-up:
	$(COMPOSE) -f infra/docker-compose.ha.yml --profile ha up -d

ha-down:
	$(COMPOSE) -f infra/docker-compose.ha.yml --profile ha down -v

# M1 (combined roadmap) correctness gate: proves effectively-once alerting
# (at-least-once delivery + idempotent alert_id) survives a service dying
# mid-replay, not just the zero-infra unit tests. Requires the live stack
# ('make up') already running -- this is not part of the zero-infra 'make test'.
chaos:
	@$(PYTHON) tools/chaos_test.py

# P2.6 — opt-in live-infra lane. The default `make test` gate is entirely
# zero-infra (MemoryBus + MemoryStore); this exercises the two paths that
# only exist against real backends: _RedisBus consume/ack/XAUTOCLAIM/DLQ
# (services/shared/test_runner.py, redis-parametrized) and OpenSearchStore's
# real HTTP wire format + optimistic-concurrency 409
# (services/ws3-indexer/storage/test_opensearch_live.py). Both SKIP cleanly
# (not fail) if their backend isn't reachable, so this target is safe to run
# without infra up -- it just proves nothing that time. Bring up real infra
# first: `make up`, or point REDIS_URL/OPENSEARCH_URL at your own instances.
#
# The session line needs FENGARDE_SESSION_SECRET because RedisSessionStore
# refuses to construct without it (mandatory session signing, FIX 5). CI has
# always supplied one; this target did not, so `make test-live` failed at that
# step for anyone running it locally while CI stayed green -- found 2026-08-11
# by running the lane by hand. Throwaway default, overridable, never a real
# credential: it signs only the rows this test creates.
SESSION_TEST_SECRET ?= local-test-session-secret-not-for-production

test-live:
	@BUS_BACKEND=redis $(PYTHON) services/shared/test_runner.py
	@BUS_BACKEND=redis $(PYTHON) services/shared/test_bus_trim_acked.py
	@BUS_BACKEND=redis $(PYTHON) services/shared/test_bus_lag.py
	@BUS_BACKEND=redis $(PYTHON) services/shared/test_bus_read_count.py
	@$(PYTHON) services/ws3-indexer/storage/test_opensearch_live.py
	@$(PYTHON) services/ws3-indexer/storage/test_opensearch_ha_failover_live.py
	@$(PYTHON) services/ws3-indexer/storage/test_opensearch_cas_concurrency_live.py
	@$(PYTHON) services/ws3-indexer/storage/test_opensearch_shared_store_concurrent_live.py
	@SESSION_TEST_REDIS=1 FENGARDE_SESSION_SECRET=$(SESSION_TEST_SECRET) $(PYTHON) services/shared/test_sessions.py

# Failover-scoped live proofs (2026-08-11). Separate from `test-live` because
# these KILL a Redis primary and need the HA profile up (`make ha-up`), not the
# default single-instance stack -- running them against `make up` would prove
# nothing and stop the only broker. Both skip cleanly if the HA profile isn't
# active. Each drives an in-network probe over `docker exec` while performing
# the kill from the host, because the HA Redis nodes are not host-published and
# the defect classes both need ONE long-lived client spanning the promotion.
ha-verify:
	@$(PYTHON) tools/test_redis_rights_live.py --compose siem-bus-ha-1
	@$(PYTHON) tools/sentinel_failover_live.py
	@$(PYTHON) tools/chaos_failover_test.py

# What is lost or doubled at each service after a failover, and after the whole cluster is restarted then. Counts
# numbered messages, five rounds per scenario (about 40 minutes for all four), so it is not part of ha-verify.
# Boot the profile with INVENTORY_BASELINE_SECONDS=0. One scenario: tools/ha_recovery_live.py --scenario failover
ha-recovery:
	@$(PYTHON) tools/ha_recovery_live.py --rounds $${HA_RECOVERY_ROUNDS:-5}

# P3-2 (2026-07-21 audit fix plan) -- declared ATT&CK/ATLAS coverage
# scorecard + MITRE ATT&CK Navigator layer export. Zero infra, zero
# prerequisites: pure metadata parsed from contracts/rules/*.yml's `mitre:`
# blocks. This is DECLARED coverage only -- see eval/attack/coverage_layer.py's
# module docstring for why that's a different (and lesser) claim than the
# empirical `make eval-detection` number below.
attack-scorecard:
	@$(PYTHON) eval/attack/coverage_layer.py
	@$(PYTHON) eval/attack/test_coverage_layer.py
	@$(PYTHON) eval/attack/fire_check.py
	@$(PYTHON) eval/attack/test_fire_check.py

# P3 eval lane (Test-data integration section of the audit fix plan) --
# independent-oracle detection-accuracy replay against real EVTX-ATTACK-
# SAMPLES / Splunk attack_data corpora. OPT-IN and dataset-gated: these
# corpora are third-party (their own licenses, not vendored into this repo --
# see eval/detection_accuracy/README.md), so this target SKIPS cleanly (not
# fail) when the datasets aren't present locally, same "safe to run with no
# setup, just proves nothing that time" convention as `make test-live`.
eval-blind-recall:
	@$(PYTHON) eval/detection_accuracy/fetch_corpora.py
	@$(PYTHON) eval/detection_accuracy/blind_recall.py --require-corpus

eval-detection:
	@$(PYTHON) eval/detection_accuracy/evtx_eval.py
	@$(PYTHON) eval/detection_accuracy/splunk_eval.py
	@$(PYTHON) eval/detection_accuracy/test_evtx_eval.py

# Phase 5 item 8 (2026-10-14): package the latest trend rows into the public
# benchmark/results.json (see benchmark/methodology.md). After a fresh
# eval-detection + twin run, this regenerates the committed results.json seed.
benchmark:
	@$(PYTHON) tools/generate_benchmark.py
	@$(PYTHON) tools/test_generate_benchmark.py
	@$(PYTHON) tools/test_append_trend_row.py

# M2 mutation-testing gate (see pyproject.toml [tool.mutmut]). Scoped narrow
# for its first pass (services/shared/sessions.py only) -- informational in
# CI, not blocking, until a real number exists to gate against. Native
# Windows mutmut isn't supported (upstream issue #397); this target assumes
# a POSIX shell (Linux CI, macOS, or WSL on Windows).
mutation-test:
	@python3 -m mutmut run || true
	@python3 -m mutmut results

# M2 public proof artifact (PLAN_C Tier 2.1): reproducible throughput /
# footprint benchmark for the normalize->detect->index path. Zero infra
# (memory bus + MemoryStore) by design -- see tools/fengarde_bench.py's
# docstring for exactly what these numbers ARE and are NOT.
#
# Gap-hunt finding (2026-08-23): this and its live sibling were wired to NO
# make target and NO CI job -- hand-runnable only, silently absent from
# `make help`. `make bench` now runs the zero-infra harness (fast, --events
# 2000) and is wired into CI (contract-tests gate). The LIVE sibling
# tools/fengarde_bench_live.py is deliberately MANUAL-ONLY: it needs the
# full Docker/Redis/OpenSearch stack up and produces real latency numbers
# that are host-dependent and not CI-deterministic -- same opt-in convention
# as `make test-live`/`make chaos`.
bench:
	@$(PYTHON) tools/fengarde_bench.py --events 2000

# Zero-infra per-stage + paced end-to-end load test (46 rules). Results and the
# live-stack procedure: benchmark/loadtest.md. `make loadtest` is a quick smoke;
# the committed numbers used `--repeat 3 --max-events 20000`.
loadtest:
	@$(PYTHON) tools/fengarde_loadtest.py --quick

# Step 7 scorecard. `scorecard` checks the committed card against the artifacts
# the last gate run produced (cheap; this is the in-gate path). `scorecard-run`
# is for a developer who holds stale artifacts: it re-runs EVERY instrument in
# the gate's order first. That replay writes the SHARED gitignored artifacts
# (eval/adversarial/out/, eval/attack/out/, eval/twin/report.latest.json,
# eval/twin/out/) and takes several minutes, so it MUST NOT be run concurrently
# with `make test` / run_all_tests.sh -- two writers would race on the same
# paths. report.py keeps --no-trend, so eval/trend.jsonl stays clean.
scorecard:
	@$(PYTHON) tools/generate_scorecard.py --check
	@$(PYTHON) tools/generate_scorecard.py --lint-docs

scorecard-run:
	@$(PYTHON) tools/generate_scorecard.py --run --check
	@$(PYTHON) tools/generate_scorecard.py --lint-docs
