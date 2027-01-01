# CI gates: what each one catches, and the proof that it can fail

A gate that has never been seen to fail proves nothing. Every CI job here names the defect it exists for. The
table records the time that defect was planted and the job went red. Audit of 2026-12-16 (branch
`wp/ci-gate-audit`). The job layout itself is in [CONTRIBUTING.md § CI layout](../../CONTRIBUTING.md#ci-layout).

Method: each defect was planted on a scratch branch cut from main 719422db, and the `CI` workflow was dispatched
on it (runs 49766388103, 49766899209 and 49769230240, plus fuzz run 49766927076). Within one run the planted
files don't overlap, and every red result in the tables was traced to its plant in the job log. Evidence is given as
job ids; the job log holds the failing line.

The jobs that no plant could reach are the controls. They stayed green, with one exception: `ha-live` in run
49769230240 (job 153323758230), a flake described [below](#weak-spots-found-and-fixed-in-this-audit). A job without a
plant of its own is no control where another row's plant reaches it, and these were red for that reason:

- run 49766388103: `hardened-boot`, `container-smoke` and `ha-live` build the image that the ws9 Dockerfile plant broke;
- runs 49766899209 and 49769230240: `gitleaks` found the secret of the first run again, because on a manual dispatch it
  scans every branch;
- the same two runs: `full-gate` and `contract-tests` (in the first of them `fast-gate` too) run the whole suite, so the
  parser plant and the ratchet plant failed them.

## Required checks

These are the branch-protection contexts. A pull request cannot merge while one is red.

| Gate | The defect it exists for | Planted | Red? | Evidence |
|---|---|---|---|---|
| `contract-tests` (aggregator of fast-gate and full-gate) | any test-suite regression | the OPC UA parser emits OCSF class 3002 instead of 6003 (`opcua_audit.py:147`) | yes | fast-gate 153313796627 (`test_opcua_audit.py` and `check_rule_producers`: rules that can never fire); full-gate 153313796337; aggregator 153329462130 `FAIL: fast-gate = failure` |
| `quality`, ruff | lint errors | unused `import fnmatch` in `tools/check_dco.py` | yes | 153313796761 `F401` |
| `quality`, mypy | type errors | `def count() -> int: return "not an int"` | yes | 153323435071 `Incompatible return value type` |
| `attack-scorecard` | a detection rule that never fires on its attack | the certutil rule matches `certutil-canary.exe` | yes | 153313797029 `[FAIL] 4 rule(s) ... never fire` (the plant, plus the 3 OT rules hit by the OPC UA plant) |
| `docker-build` | an image that doesn't build | `COPY` of a missing path in the ws9 Dockerfile | yes | 153313796834 `"/services/ws9-resolver-canary": not found` |
| `redis-integration` | a bus defect seen only on real Redis | `_RedisBus.ack_batch` acks only the first message | yes | 153313796756 `XPENDING still reports 11 pending` (`test_ack_batching.py`) |
| `gitleaks` | a committed secret | a fake API key in a fixture `.ini` | yes | 153313795651 `leaks found: 1` |
| `pip-audit` | a pinned dependency with a known CVE | `idna==3.6` (PYSEC-2024-60), hash-pinned | yes | 153313796692 `idna 3.6 PYSEC-2024-60` |
| `actionlint`, actionlint step | a broken workflow expression | `runs-on: ${{ matrix.canary_undefined.os }}` | yes | 153313796878 `property "canary_undefined" is not defined` |
| `actionlint`, pin-honesty step | an action SHA whose version comment lies | the scorecard-action comment says v2.4.0 on the v2.6.0 SHA | yes | 153323436065 `which is v2.6.0, but its comment says v2.4.0` |
| `hardened-boot` | the hardened profile publishing a port on all interfaces | OpenSearch `0.0.0.0:9200:9200` | yes, at the static check | 153315531453 `OPEN published-on-all-interfaces ... opensearch`. The static check stops it before boot, so the live port check is proven only by its fake-stack self-test (`test_hardened_live_check.py`) |
| `container-smoke` | a scrape target that is down | an eighth Prometheus target, `ws9-resolver:8099  # CANARY`, that nothing serves | yes, for the wrong reason until this audit | 153315531200: the wait step printed `7 of 7 configured` and passed, and only the console panel test failed (8 rows, 7 expected). Fixed below |
| `console` | a TypeScript error in the alert console | `export const canary: number = "not a number"` | yes | 153313796875 `TS2322` |

## Other jobs

These are not branch-protection contexts, except the coverage step: it runs in the required `quality` job. They are
proven the same way. A plant in brackets was made for another row and turned this job red too.

| Gate | The defect it exists for | Planted | Red? | Evidence |
|---|---|---|---|---|
| `ha-live` | Redis failover slower than the claimed bound | Sentinel `down-after-milliseconds` 12000 on all three | yes | 153315633545 `[FAIL] promotion took 12.95 s ... under 8 s` |
| `fuzz` (dispatch and nightly) | a parser that crashes on malformed input | `k8s_audit` raises on a verb longer than 12 characters | yes | fuzz run 49766927076, job 153315796066 `k8s_audit parser crashed on fuzzed input` (the other 22 targets stayed green) |
| `ratchet-integrity` | a baseline atom lowered without a waiver | `causal/controls/key_collide_ok` true to false, with no history entry | yes | 153323435880 `[FAIL] baseline atom lowered without waiver or evidence` |
| `ratchet-integrity`, stale stamp | (by design, not a failure; see below) | a rule change makes the stamp stale | no, as designed | run 49766388103 green |
| `quality`, coverage step | a parser suite that crashes | (the k8s_audit plant) | yes | 153315531222 |
| `env-file-acl-windows` | the strict open-surface check | (the hardened port plant) | yes | 153315531465 |
| `ot-new-device-live-e2e` | an image that doesn't build | (the ws9 Dockerfile plant) | yes | 153313796929 |
| `npm-audit` (`npm-audit.yml`, also weekly; added 2026-12-25, after the audit) | an npm package with a known weakness, dev packages included; a registry that gives no usable answer | `lodash` 4.17.20 as a dev package in the console's lock file; npm in offline mode; a registry that is unreachable; one that answers with an empty body, `{}`, `null`, `[]` or an unknown format; a lock file of version 1; a tracked `yarn.lock`; `lodash` in the lock file without a version, with `null` and with `latest` | yes, run locally, not in CI | `python tools/check_npm_audit.py`: exit 1 `GHSA-35jh-r3h4-6jhm` for the package, exit 2 `could not be checked` for all others. Plain `npm audit` exits 0 with "found 0 vulnerabilities" offline. The logic is held by `tools/test_check_npm_audit.py` (fast tier) |

`one-minute-path`, `redis-legacy`, `opensearch-integration`, `ws3-mfa-live-e2e` and `ha-compose-config` got no plant
of their own and stayed green in all three runs.

## Weak spots found and fixed in this audit

Each fix comes with a control that plants the defect, and the control must fail.

| Gate | What let it pass | Fix | Control that plants the defect |
|---|---|---|---|
| Scorecard freshness (`tools/generate_scorecard.py --check`, eval-gates) | It compared file mtimes. git does not keep them, so on a CI checkout the check judged nothing, and `touch` defeated it locally. | Each artifact's recorded input fingerprint (`eval/twin/fingerprint.py`) must equal the fingerprint of the tree being checked. An artifact without one is refused. The fingerprint's inputs are narrower than the old mtime globs: `services/**/*.py`, `contracts/**`, eval/{twin,adversarial,attack} and four files under `tools/`, not every `services/**/*.{yml,yaml,json}` or all of `eval/**/*.py`. None of the dropped files is read by the seven producers today, but a data file a producer starts reading under `services/` would not be stamped until it is added to `_FINGERPRINT_GLOBS`. | `tools/test_generate_scorecard.py::test_freshness_is_by_content_not_mtime`: an input changes after stamping, then every artifact is touched into the year 2100. All seven artifacts must be STALE. |
| Fuzz scoping (`tools/ci_fuzz_matrix.py`) | The dynamic-import fallback was a list of call names, and `sys.modules[...]`, `getattr(importlib, ...)`, `find_spec`, `runpy` and `exec` got around it. The test did not pin that the stop token is random. | A wider list of capability names decides. A parser module runs the full matrix when it imports a loader module or `builtins`, names `__builtins__` or a code-running builtin, reads `sys.modules`, or uses `sys` (or an alias) other than as a plain public attribute (`getattr(sys, ...)`, `vars(sys)`, `sys.__dict__`, `s = sys`). It is still a list of names. Not caught: a loader reached through an object graph, via another module (`os.sys`, `from os import sys`), through `globals()['__builtins__']`, or through sys import machinery (`meta_path`, `path_importer_cache`); the nightly `--all` run fuzzes such a parser within a day. The stop token must come from `secrets.token_hex(>=16)`. | `tools/test_ci_fuzz_matrix.py`: each bypass form (nine more after the #339 review, all missed by the first capability list), and a fixed token. The previous filter, the first capability list, and `stop=fixedtoken` all fail it. |
| `ha-live` (OpenSearch node kill) | It was flaky, not vacuous: red on main 714f6f0e, on PR #335 and in canary run 3 (job 153323758230), which planted nothing for it. The kill came 0.34 s after the index was created, while the replica was still recovering from the killed node. The shard had no started copy, and the cluster stayed RED. | Wait for green with at least one replica before the kill (fail, never skip, if that never comes). Then check that the survivors still hold every acknowledged document. | `services/ws3-indexer/storage/test_opensearch_ha_failover_order.py` (fast tier): it reports 6 failures against the old test. |
| `container-smoke`, Prometheus wait (`ci.yml`) and the console panel test (`tools/console_e2e/prom.mjs`) | The expected target count came from a pattern that required the line to end after `host:port`. A target with a trailing comment or quotes dropped out of the count, so the wait printed `7 of 7 configured` and passed with one of eight targets down. The first fix, a wider pattern, still missed single quotes and flow lists (`targets: ['a:1']`), reported by kubbsdev. | No line pattern: both take the list from `tools/prom_targets.py`, a YAML parse that exits non-zero on an empty list or a target that is not `host:port`. | `tools/test_prometheus_target_count.py` (fast tier) runs the helper on the real file and on planted jobs (a trailing comment, double quotes, single quotes, flow lists), checks, with comments removed, that the wait step's one assignment to `want` is exactly the helper line ending `|| exit 1` and that `prom.mjs` assigns `TARGETS` once, by exactly the helper call wrapped in `Object.freeze`, and never changes it. Node runs that statement and every write to the list (`TARGETS.length = 0`, `Object.assign(TARGETS, {length: 1})`, `push`, an index write, `splice`) must throw; without the freeze none of them does. It plants nine bypasses to prove that check goes red, among them `|| want=0`, a later `want=7` and a hard-coded list naming the helper in a comment (#339 review L2). IP-literal targets (`10.0.0.5:9100`, `[::1]:9100`) are accepted. Left to code review, not checked: other ways a shell step can change `want` or weaken the wait (`(( want-- ))`, `printf -v want`, a function with a parameter that shadows it, a loop that tests `-ge 1` instead of `-ge "$want"`). The previous `ci.yml` and `prom.mjs`, a grep after the helper call, a line-reading helper, and a helper that exits 0 on no targets each fail it. |
| Gate summary (`run_all_tests.sh`) | Not a pass-when-it-should-fail defect, but it hid which stanza failed: `$FAILED` was split on spaces, so the summary printed single words (`==`, `S3`, `extreme-value`). | Split on section-header boundaries, so each failing header prints whole, once. | `tools/test_gate_summary.py` (fast tier) runs the summary block with two planted failing headers. The old block fails it. |
| `fast-gate`, ws1 silence watchdog (`test_syslog_udp.py`) | It was flaky (red once in #333's fast gate under load). The test gave the recovery between two outages a 40 ms wall-clock window. A starved watchdog thread could miss it, never see the recovery, and never warn again. | Every wait is on ticks the watchdog actually took: five silent ticks before counting warnings, and a tick that saw the recovery before the second outage. | `test_watchdog_recovery_survives_a_starved_thread` delays every read by five ticks; the old window fails it every time. A warn-every-tick watchdog and a never-reset watchdog each fail both tests. |
| `fast-gate`, ws1 TCP burst | It was flaky. A closed but unaccepted connection keeps its backlog slot. With a starved accept thread, more than 128 queued, and Windows refused the rest (`ConnectionRefusedError` 10061). | The burst keeps at most 64 connections unaccepted (half the backlog). | Section 6b of `services/ws1-collectors/test_syslog_tcp_hardening.py` starts the accept thread 1.5 s late and checks the bound itself: the most connections ever waiting for `accept()` at once must be at most 64. Refusals alone were a weak control (the unbounded burst was refused in 1 of 13 runs on idle Windows, and Linux never refuses). The peak check fails on every run: `BURST_IN_FLIGHT = 10**9` and a `room()` that ignores the bound were each red 6 of 6 on Windows, with peaks of 129 to 134. |

### Ratchet stamp: stale on main, and why it does not fail

`eval/twin/ratchet.py check` prints `[STALE-STAMP]` and a `::warning` when the committed baseline was measured on
other inputs. It does not fail. On main 719422db (full-gate job 153300564935) it read `refreshed 2026-12-11 ... stale
since 4dfe4974`, and the gate passed. The design (PR #297) is deliberate:

- The verdict comes from the atoms, and `check` re-measures every atom on the current tree. The artifacts must
  carry the current fingerprint, or the check fails.
- A regressed atom, a new atom, a changed pinned atom and an improvement that was not recorded each fail the check.
  So when the stamp is stale and the check is green, the baseline's numbers are exactly what this tree measures.
- Failing on a stale stamp would force a restamp on almost every PR, because `services/**/*.py` is an input. The
  PRs would then conflict on `eval/twin/baseline_scenarios.json` without catching any defect.

The stamp is provenance, and it is never silent. `eval/twin/test_ratchet.py` plants a stale stamp and requires the
warning. Open proposal for the owner: require a current stamp when a release is cut.

## Flake policy

A red job is never routine. When a job fails without a code defect, there are three ways out:

1. **Fix it.** A flake is a defect in the test or the job, so it gets a root cause and a control that reproduces
   it. The three flakes above went this way.
2. **Quarantine it, with a name and a date.** Add an entry to
   [`.github/flaky-quarantine.yml`](../../.github/flaky-quarantine.yml) within one working day of the red run. The
   entry needs the job or test, an owner, the failing line, the run ids, the PR that fixes it, and an expiry at most
   14 days out. `tools/check_flaky_quarantine.py` runs in the fast tier and fails when an entry is incomplete, runs
   longer than 14 days, or is past its expiry. A quarantine therefore ends with a fix, a renewal with a new reason,
   or the test's removal. It cannot be left open quietly.
3. **Delete it.** A test that cannot be made reliable and proves nothing the other jobs don't is removed in a
   reviewed PR that says so.

A quarantine entry tracks the flake; it does not hide the job. The job still shows red, and the entry is what makes
that red known and owned. Re-running a red job until it passes doesn't count as a way out.

### ha-live: required or not

`ha-live` is not a branch-protection context today. Its comment in `ci.yml` leaves that choice to the owner. Proposal: make it required after
**ten consecutive green runs on main** with the fix above. Before that, it stays visible and any red run goes
through the policy above. Its job-level `if` skips it on PRs that touch nothing the HA profile boots. GitHub
counts a skipped job as passing for a required check, so requiring it costs those PRs nothing.

## Nightly checks

No nightly workflow is a required check: a red run is a finding under the policy above.

- **Rule health** (`nightly-eval.yml`, `tools/rule_health_check.py`): every rule WS-4 loads, default-off rules
  included, is replayed with real parser output through `Detector.process`. A companion rule is replayed without
  its sibling, which would otherwise suppress it. A distinct-count rule only gets events in which the parser's own
  output carries its `distinct_field`. A rule that never fires turns the job red and is printed as
  `rule_never_fired:<id>`. It does not scrape a running daemon's `/metrics/prom`, and it does not see:
  - a threshold or window that real traffic never reaches: the replay sends exactly as many events as the rule asks
    for, packed inside its window;
  - a fault in event times: the replay rewrites them;
  - a parser change behind a hand-written or derived fixture (`tools/check_rule_producers.py` has some), or what
    real attack traffic looks like. The distinct values are made up.
- **Determinism** (`nightly-adversary.yml`, `tools/determinism_check.py`): the seeded Layer C stub runs twice, with
  different `PYTHONHASHSEED` values and the second grading in reverse order. Compared are the grades and the raw
  data behind them: every parsed event (as parsed and after detection, with or without an alert), detections,
  alerts and incidents, with no field left out. Any difference turns the job red
  and is named. It covers the four cases of seed 7, not LLM mode, not every input order, and not two different
  days or machines.
- **Corpus versions**: `eval/detection_accuracy/corpus_manifest.json` pins each third-party corpus to a full commit
  id. `fetch_corpora.py` fails on a missing pin and on a checkout that is not the pinned commit. To move a pin on,
  change it there and publish the new numbers in the same change.

- **The sealer's second copy** (`nightly-sealer.yml`, `services/ws10-sealer/test_copy_run.py` and
  `test_copy_command.py`): the gate stops WS-10 in one way at each call to the copy and at every second call to the
  store. The nightly stops it in every way at every call, and compares 600 random runs with a model. Their seed is the
  date, and the job prints it. A failed check turns the job red. It runs on one file system of a Linux runner, never on
  a real second drive.

`tools/test_nightly_checks.py` (in the gate) checks that all of these can go red. The ratchet's `trend-diff`
subcommand still exits 0 on a difference; no workflow calls it now.

## Monthly check

- **Age of the CI tool locks** (`tool-lock-age.yml`, `tools/check_lock_markers.py --age`): red when the last
  `--upgrade` of `.github/ci-requirements/` is more than 30 days old, with the command to run. Not a required check.
  `tools/test_check_lock_markers.py` (in the gate) shows with fixed dates that day 30 passes and day 31 fails. It
  trusts the date in `uv-markers.lst`; a date edited by hand goes unnoticed. The job itself has not run on GitHub yet.

## Found, not yet fixed

The canary runs found more weak spots. They are follow-ups outside this audit's fixes:

- `services/shared/test_runner.py` on real Redis passed while `ack_batch` acked only the first message of each batch,
  and with that fault it passes on the memory bus too. For one-message handlers the daemon path now has two guards,
  `test_ack_batching.py` and `test_ack_daemon_path.py`. The first runs no `handle_batch` handler. The second does, and
  has been seen red on the memory bus only.
- `services/ws2-normalization/test_contract.py` passed with OPC UA writes emitted as OCSF class 3002 instead of 6003.
  It proves the events are schema-valid, not that the class is right; the per-parser test caught it.
- The hardened live port check is proven only against a fake stack, because the static check stops a published
  port before boot.
- `full-corpus.yml` and `capacity-envelope.yml` run on manual dispatch only; they last ran on 2026-12-02 and
  2026-12-03. A claim citing them is as old as those runs.
- On a manual dispatch, `gitleaks` scans every branch (`git log --all`), so a secret on any branch turns it red
  for every dispatch. Pull request and push runs scan only their commit range.
- The `quality` job runs ruff, mypy and the coverage step in order, so a ruff failure hides a mypy failure until
  it is fixed. This is expected, but a PR shows one class of problem at a time.
