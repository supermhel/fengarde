# Contributing to FENGARDE

Thanks for your interest in FENGARDE. This guide gets you productive fast — and the
fastest, highest-value contribution is **adding a parser**.

---

## The zero-infra inner loop

**You do NOT need Docker or OpenSearch to add a parser.** The entire inner loop is
one command that runs in seconds on Python with PyYAML (`pip install pyyaml`):

```sh
cd services/ws2-normalization && python test_contract.py
```

That test parses every registered source's sample, validates the output against the
OCSF schema (Contract A), and runs the full bus loop on the in-memory bus — no Redis,
no OpenSearch, no containers. Write your parser, run that command, see it pass. That's
the whole loop.

The repo-wide gate needs no Docker either, but it takes longer (the full run is about half an hour) and needs Node.js and
the Python packages in `.github/ci-requirements/yaml-hypothesis-redis.txt`:

```sh
make test          # or: ./run_all_tests.sh
```

It runs the contract validator, every workstream's tests and the evaluation harness on the
memory bus / in-memory stores / stub LLM. No infrastructure required.

Want to watch the whole pipeline produce a real alert end-to-end (still no Docker)?

```sh
make e2e           # or: python tools/demo_e2e.py
```

This injects a 10-event SSH brute-force burst and asserts a real alert reaches the
index and is idempotent under replay. It's the v0.1 acceptance test — a good thing to
run before and after your change.

---

## Add a parser (the best first contribution)

23 parsers ship today (Linux SSH, Cisco ASA, Active Directory, VMware vSphere,
generic syslog, Windows Event Log, DB audit, MCP/AI-agent, OPC UA/OT, n8n, DNS query log,
Kubernetes audit, CEF, AWS CloudTrail, Sysmon, Modbus/TCP, inventory-diff OT device,
mail gateway, M365 audit, Suricata EVE, Zeek JSON, Siemens syslog, RuggedCom ROS). A new
source parser is a self-contained module with a clean extension point — adding one never
touches an existing parser. Good candidates still open:

- SNMP
- NetFlow *(binary format — bigger lift)*
- Proxy / web-gateway logs *(DNS query log already ships — this is the HTTP-proxy sibling)*
- Custom JSON
- S7/PROFINET *(deferred: S7-1200/1500 messages are defined in each PLC program, so there is no fixed
  vocabulary to parse; see the [capability table](docs/guides/capabilities.md#not-done))*

**Step-by-step walkthrough:** [docs/guides/adding-a-parser.md](docs/guides/adding-a-parser.md).

In short, it's three small edits:

1. Add a new parser module under `services/ws2-normalization/parsers/`, subclassing
   `Parser` (copy `linux_ssh.py` as your template).
2. Register it in `services/ws2-normalization/parsers/__init__.py` (the `_REGISTRY` dict).
3. Add a sample + expectation so `test_contract.py` exercises it.

Then verify with `python test_contract.py`. Done.

---

## Add a detection rule

Rules are YAML (`contracts/rules/*.yml`), evaluated against the normalized OCSF
schema so one rule works across every source of that class. Copy an existing rule
(`common_bruteforce.yml` is the simplest) and adjust the `detection` selections,
`condition`, and `siem` block. Grammar (operators, allowlists, time-of-day) is
documented in [`contracts/sigma-convention.md`](contracts/sigma-convention.md).

Before opening a PR, run the two rule gates — both are part of `make test`, but
run them directly for a fast, targeted check:

```sh
python tools/validate_rules.py        # schema, condition parse, operator safety, references
python tools/check_rule_producers.py  # anti-dormancy: some parser must actually emit your fields
```

`validate_rules.py` rejects a malformed rule at contribution time with a clear
message (unknown operator, undefined selection in the `condition`, missing
allowlist, broken time window, bad UUID/score) instead of letting it silently
never fire at runtime. `check_rule_producers.py` catches the opposite trap: a
rule keyed on a `class_uid`/field no shipped parser produces (a "dormant" rule
that passes every unit test but can never match real data).

A new rule also moves generated tables and pins in the eval harness (technique matrix,
evasion-cost table and floor, producer fixture, coverage row, waivers or a storyline, rule
counts). Run the helper instead of finding them one 30-minute gate run at a time:

```sh
python tools/rule_cascade.py               # new rule files = added vs origin/main, plus uncommitted
python tools/rule_cascade.py --no-generate # report only, writes nothing
```

It runs the generators (`technique_matrix.py --write-doc`, `evasion_cost.py --seed 7
--write-doc`, and `--update-floor` only when a *stateful* rule is new; never `--allow-lower`).
The floor update goes through a guard: it runs on a scratch copy of `eval/adversarial/evasion_floor.yaml`
and is written back only if it purely *adds* rule-set keys (a bare `--update-floor` also re-baselines the
fingerprint of every other rule-set whose numbers did not get worse, so any change to an existing key is
refused and listed). Then it runs the cheap gates that fail first (`validate_rules`, `check_rule_producers`,
`check_lane_coverage`, the technique matrix, the evasion-cost gate). It prints a checklist:
`TODO` is proven missing by a gate, `CHECK` is a reminder no cheap gate can verify (oracle pins,
rule counts in README/docs/index.html/console_e2e). A generator or gate that fails (non-zero exit,
timeout) is a `TODO` and a non-zero exit. The only files it writes are the two generated blocks of
`contracts/detection-coverage.md` and new keys in `eval/adversarial/evasion_floor.yaml` (a ratchet
*output*: review that diff). It never edits an oracle, a waiver, the findings register, a fixture or the
ratchet baseline (`eval/twin/baseline_scenarios.json`): those are decisions and stay yours.

---

## Project scope — read this before filing a feature request

FENGARDE is built in versioned slices; the pipeline, AI triage, and the parsers
described elsewhere in this doc are **all shipped today**, not aspirational —
see the [capability table](docs/guides/capabilities.md) for the current parser/rule
counts (they change often enough that hardcoding a number here would go stale
fast). For
current status, and what's real vs. still a claim, **read
[SSOT.md](SSOT.md) first** — it's the canonical, continuously updated index and
supersedes any version scope described in an individual spec doc under
`docs/archive/superpowers/specs/`. The plan for
the next 12 months is in [ROADMAP.md](ROADMAP.md).

In short, for triage purposes:

- A request to **improve the pipeline, a parser, a rule, the dashboard, AI
  triage, multi-tenancy, RBAC, or the report/NIS2 generator** → all in scope,
  very welcome; these are existing, working subsystems, not future milestones.
  AI triage is the exception on quality: it runs, but all four models measured
  miss its bar (`eval/llm_triage/README.md`).
- The five parsers listed as 🚧 Planned/Deferred in the
  [capability table](docs/guides/capabilities.md#not-done) (SNMP, NetFlow,
  custom JSON, proxy/web-gateway, S7/PROFINET) are the current deferred/"good
  first issue" set — check there for what's actually still open before filing
  a duplicate.

See [SSOT.md](SSOT.md) §3 for the full current doc index and each doc's trust
level. The original v0.1 build plan is historical context only (it describes
the project's first slice, not its current scope) and is no longer kept in
this repo's working tree — see SSOT.md §4.

---

## CI layout

`./run_all_tests.sh` is still the whole gate, and `make test` runs all of it. CI runs the same
script as **tiers** (`GATE_TIER=<name>`; stanzas are wrapped in `tier_on` blocks, and
`tools/test_gate_tiers.py` fails if any command between the first tier block and the pass/fail summary sits in no tier, so the tiers together are the full gate):

| Job (`.github/workflows/ci.yml`) | Runs | When |
|---|---|---|
| `fast-gate` | tier `fast`: contract validator, parsers, rules, services, producer and lane-coverage guards, DCO tests, console typecheck | every PR and push |
| `eval-twin`, `eval-layers`, `eval-matrix` | tiers of the eval harness (`eval/twin`, `eval/adversarial`, `eval/detection_accuracy`), in parallel | PRs that touch an eval-affecting path |
| `eval-report` | tier `eval-report`; downloads `eval-layers`' `matrix.latest.json` | after `eval-layers` |
| `eval-gates` | ratchet check + baseline guard + scorecard check/lint; downloads every artifact above | after all four |
| `full-gate` | the unmodified `bash run_all_tests.sh` | every push to `main`, and manual runs |
| `contract-tests` | aggregator and the **required** check name: green only if every tier that should have run is green | always |

A new push to a PR cancels the runs for its previous commit. Runs on `main`, scheduled and manual runs are never
cancelled (`tools/test_ci_concurrency.py`).

Artifacts move between jobs with `actions/upload-artifact` / `download-artifact`
(`eval/adversarial/out/`, `eval/twin/out/`, `eval/twin/report.latest.json`); they are stamped with
`eval/twin/fingerprint.py`, so a stale one fails loudly. The eval jobs run when the diff (both sides of a
rename) touches anything `eval/twin/fingerprint.py` hashes (`contracts/` data, `services/**/*.py`, `eval/`
sources, `tools/validate_contract.py`, `tools/validate_rules.py`, `tools/check_rule_producers.py`, ...), the whole
`eval/` tree, `README.md` / `SSOT.md` / `docs/guides/capabilities.md` (linted by the scorecard),
`contracts/detection-coverage.md`, `tools/generate_scorecard.py`, `run_all_tests.sh`, the CI workflow and its
`.github/ci-requirements/`, or the filter itself. The list is DERIVED from the fingerprint in
`tools/ci_eval_filter.py`, and its test fails if they diverge. A PR that touches none of those (other docs, console
sources, tests outside `eval/`) skips them and `contract-tests` still goes green; `main` runs the
full gate regardless. Run one tier locally with `GATE_TIER=eval-layers bash run_all_tests.sh`
(tiers `eval-report` and `eval-gates` need the earlier tiers' artifacts in the same checkout).

Each job's proof that it can go red, the defect planted for it, and the flake policy (quarantine with an owner and
an expiry) are in [docs/guides/ci-gates.md](docs/guides/ci-gates.md).

### Running the gate locally

Owner decision of 2026-12-15: before you push, run only the fast tier, plus ruff and mypy as CI's `quality` job runs
them (that job also runs `tools/coverage_gate.py` and `tools/generate_sbom.py --check`):

```sh
GATE_TIER=fast bash run_all_tests.sh
ruff check services/ tools/
# mypy: the per-directory loop in ci.yml's "quality" job (mypy <dir> --explicit-package-bases --ignore-missing-imports)
```

To see where a run's time goes, wrap it: `GATE_TIER=fast python tools/gate_timing.py -- bash run_all_tests.sh`.
The output is unchanged, the exit code is the gate's, and the slowest stanzas are listed at the end.

CI gates the eval tiers. It runs them as parallel jobs (table above), so there is no need to run them on your machine
first. Run one locally only to reproduce a CI failure.

Several gate runs can share one machine. The tests that start a server and connect to it bind port 0 and read the
OS-assigned port back (`shared.runner.serve(on_health_bound=...)`, `ModbusServer.serve(on_bound=...)`, the ws1
daemon's own log lines), and temporary files go to per-run `tempfile` directories. `tools/test_gate_concurrency.py`
(fast tier) starts two copies of each of those suites at once and needs both to pass; a fixed-port control shows it
fails when a suite shares a port. Two places still take a free port by probing first, because the code under test
needs a number: the `SYSLOG_EXTRA_LISTENERS` spec strings in `services/ws1-collectors/test_port_source_type.py` (the
grammar rejects port 0) and the closed-port URL in `services/ws3-indexer/test_inventory_write.py`. Another process
would have to take the same port within milliseconds to break one.

A run writes its outputs into the checkout: the fast tier writes `eval/attack/out/`, and the eval tiers write
`eval/twin/out/`, `eval/adversarial/out/` and the `*.latest.json` files, which `eval-report` and `eval-gates` read
back. So run the same tier twice, or eval tiers that feed each other, from separate checkouts or worktrees; `fast`
and `eval-twin` were run side by side in one checkout when this was written (PR #328). The shared lock some contributors use,
`~/.fengarde-gate.lock`, is no longer needed for correctness. Keep it only to limit CPU load when several runs would
start at once.

### Monthly upgrade of the CI tools

The tools CI installs (ruff, mypy, pytest and others) are locked in `.github/ci-requirements/` and upgraded by hand;
automatic version updates are off there. On the 2nd of each month the workflow `tool-lock-age.yml` turns red when the
last upgrade is more than 30 days old (`MAX_AGE_DAYS` in `tools/check_lock_markers.py`). It blocks no pull request. You
need [uv](https://docs.astral.sh/uv/) and the network. On a new branch from `main`:

```sh
python tools/check_lock_markers.py --upgrade
python -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r .github/ci-requirements/quality.txt
ruff check services/ tools/
# now mypy, with the loop from ci.yml's "quality" job
pip install --require-hashes -r .github/ci-requirements/yaml-hypothesis-redis.txt
GATE_TIER=fast bash run_all_tests.sh
```

Keep that order: with `redis` installed, mypy checks more than it does in CI. `--upgrade` prints every version that
changed; put that list in the pull request.

- It takes no release younger than 14 days, so that a hijacked release has time to be noticed. A pin that is already
  younger stays as it is; no pin moves back.
- **A fix for a known vulnerability does not wait 14 days:** take that one package with the command under
  [Dependabot relocks](#dependabot-relocks) and name the advisory in the pull request.
- PyYAML, redis and cryptography do not move: their `.in` files pin them to the version the services ship.
  `cffi` and `pycparser` can move; `tools/check_lane_coverage.py` then turns red until the services follow (next section).
- `--upgrade` writes today's date into `uv-markers.lst`, also when nothing newer exists. Bumping one package does not.
  Do not edit the date by hand: nothing can detect that.
- Fix what a newer tool finds. Do not silence it.

### Dependabot relocks

The locks in `.github/ci-requirements/` are written by uv; line 2 of each records the command. Dependabot relocks them
with its own resolver, which has dropped environment markers and a whole marked pin. Its routine version PRs are
therefore off for this folder (`open-pull-requests-limit: 0` in `.github/dependabot.yml`): a maintainer
[upgrades these tools once a month](#monthly-upgrade-of-the-ci-tools). The limit does not cover security
updates, but Dependabot opens those PRs only when "Dependabot security updates" is on in the repository settings. It was
off on 2026-12-22; while it is off, an advisory shows only as an alert under Security > Dependabot.
`tools/check_lock_markers.py` (in the fast tier) compares the locks' markers with
`.github/ci-requirements/uv-markers.lst` and fails a PR that lost some. To bump by hand, or to redo a Dependabot PR:

1. Make your own branch from `main`. In `.github/ci-requirements/`, run this for every `<f>.in` that needs the package
   (`hypothesis`, for example, is in two of them):

   ```sh
   uv pip compile <f>.in --universal --python-version 3.12 --generate-hashes --no-annotate -o <f>.txt --upgrade-package <name>
   ```

   PyYAML and redis are pinned in the `.in` files on purpose, because they must match the services: bump them in the
   `.in` files and all `requirements.txt` files in one PR. Without `-o`, uv only prints the result and the lock stays
   as it was.

   `cryptography` is pinned in `yaml-hypothesis-redis.in` too, at the version ws10-sealer and ws3-indexer ship, and
   `tools/check_lane_coverage.py` (A6) fails when a CI lock and a service differ on any package both pin. So a PR
   that bumps it in one service alone is red until the other service and the CI lock follow:
   `--upgrade-package` cannot move a pin that
   stands in the `.in` file. Edit the version in `yaml-hypothesis-redis.in` and regenerate
   `services/ws10-sealer/requirements.txt` in the same PR, then relock. The command in that file's header writes
   the versions out itself (`printf 'cryptography==...\nredis==...\n' | uv pip compile -`), so change
   `cryptography==` there first, or it resolves the old version again. It has no `-o` and only prints the result:
   replace the pins below the header with the printed pins and hashes, keep the header (with its new version), and
   keep redis's two hash lines in the order the header asks for. Then copy the `cffi`, `cryptography` and
   `pycparser` pins with their hashes into `services/ws3-indexer/requirements.txt`.

   `cffi` and `pycparser` come with `cryptography`. Neither is pinned in the `.in` file or named in that command, so
   each lock resolves them on its own. When one differs, relock the CI lock with `--upgrade-package cffi` or
   `--upgrade-package pycparser`, regenerate the ws10-sealer file, and check that both show the same version.
2. Run `python tools/check_lock_markers.py --relock` (needs [uv](https://docs.astral.sh/uv/) and the network). It runs
   every lock's recorded command, keeps the existing pins where they still resolve, and rewrites `uv-markers.lst`.
3. Read the diff: apart from the bump, only markers, marked pins and extras uv strips should change. A change to
   `uv-markers.lst` means the markers really differ now; say why in the PR.
4. Commit with `git commit -s`, open your PR and close Dependabot's if there is one.

Run step 2 on any Dependabot PR for these files that adds or removes a package: the offline check cannot see a marker or
dependency that a new version needs for the first time. The `services/*/requirements.txt` and `eval/requirements.txt`
files are not uv locks and are not covered.

---

## Pull request expectations

- **Open an issue first** for anything beyond a small fix, so we can agree on the
  approach. Use the [issue templates](.github/ISSUE_TEMPLATE/) — there's a dedicated
  one for parser requests. Ran FENGARDE and want to report how it went, failed runs
  included? [TESTING.md](docs/guides/testing.md) says which template fits.
- **Tests pass.** `make test` (i.e. `./run_all_tests.sh`) must be green. New behavior
  needs a contract test or sample that exercises it.
- **Changelog: add a fragment, do not edit `CHANGELOG.md`.** Put your entry in a new file
  `changelog.d/<pr-or-branch>.<type>.md` (`added`, `changed`, `fixed`, `security`, `docs`);
  the format is in [changelog.d/README.md](changelog.d/README.md). CI fails a PR that edits
  `CHANGELOG.md`, except a release PR made with `python tools/changelog.py --build <version>`.
- **One logical change per PR.** A new parser is one PR; don't bundle unrelated
  refactors.
- **Match the existing style.** Keep parsers isolated (one module per source), derive
  `type_uid` (never hand-set it), and keep the output validating against Contract A.
- **Honest status.** Don't claim a capability works if it's stubbed. Accuracy over
  impressiveness is a core project value — especially for a security tool.
- **License.** By contributing, you agree your contribution is licensed under the
  project's [Apache-2.0 License](LICENSE).
- **Developer Certificate of Origin (DCO).** Every commit in a PR must carry a
  `Signed-off-by:` trailer whose email matches the commit's author email
  (checked per commit by the `DCO` workflow via `tools/check_dco.py` — PR-gated
  only, never retroactive on merged history; merge commits count too, so rebase
  rather than using GitHub's "Update branch" merge). The trailer certifies the
  [Developer Certificate of Origin v1.1](https://developercertificate.org/) —
  that you have the right to submit the contribution under the project's license.
  Add it with `git commit -s`; fix your own branch with `git rebase --signoff <base>` (the sign-off must be the author's own).
- **Security.** If you found a vulnerability, do **not** open a public PR/issue —
  follow [SECURITY.md](SECURITY.md). Remember the detection engine executes rule
  files, so review any contributed rule's `condition` carefully.

---

## Dependencies

State of 2026-12-24. FENGARDE uses few outside packages on purpose: HTTP servers, password hashing, TOTP and webhook
signatures come from the Python standard library.

**What is used at runtime.** The Python services need `redis` and, where they read YAML, `PyYAML`. WS-10 and WS-3 also need
`cryptography` (with `cffi` and `pycparser`). The console needs `react`, `react-dom` and two font packages.

**How a dependency is chosen.** These six rules apply to every new dependency; the owner approved them on 2026-12-24:

1. **Needed.** The standard library or a package already in use cannot do the job. The pull request says why.
2. **Licence.** It fits Apache-2.0. No GPL or AGPL.
3. **Maintained.** It had a release in the last 12 months or is clearly stable, and it has no known open vulnerability.
4. **Small.** The packages it brings along meet the same rules.
5. **Pinned.** An exact version with hashes. Images and GitHub Actions by digest or commit.
6. **Tracked.** It is covered by the SBOM (`sbom.json`), by the audit in CI and by Dependabot, or the pull request names
   the gap.

No automatic check enforces all six: the author and the reviewer of the pull request go through them. Before you add a
heavy dependency, ask the maintainer first ([docs/design/adr/README.md](docs/design/adr/README.md)).

What was in use before that date was **not** checked against the rules one by one. Known gaps, described below: the
ready-made images and one GitHub Action are pinned by tag (rule 5), the SBOM covers only the Python packages of the
services, and the audits cover those and the npm packages, but not the CI tools or the images (rule 6).

**How it is obtained.**

- Services: `services/*/requirements.txt`, exact versions with hashes, installed with `pip install --require-hashes`.
- CI tools: uv locks with hashes in `.github/ci-requirements/`.
- Console: exact versions in `services/ws7-dashboard/app/package.json` and `package-lock.json`, installed with `npm ci`.
- Service images: base images pinned by digest in each `Dockerfile`. The ready-made images in the Compose files (Redis,
  OpenSearch, Caddy and others) are pinned by tag only.
- GitHub Actions: pinned by commit, checked by `tools/verify_action_pins.py`; the one exception is the SLSA generator,
  which has to be named by tag.
- `pip install -e .` on your machine takes the newest `PyYAML` that `pyproject.toml` allows, without hashes.

**How it is tracked.**

- `sbom.json` lists the Python runtime packages; CI fails when it is out of date (`tools/generate_sbom.py --check`). The
  npm packages and the images are not in it.
- CI runs `pip-audit --strict` over every `services/*/requirements.txt`, so a pinned version with a known vulnerability
  turns the build red.
- CI runs `npm audit` over every tracked `package-lock.json` (`tools/check_npm_audit.py`, job `npm-audit`), on each pull
  request and once a week. A known vulnerability of any severity turns the job red, in dev packages too. So does a
  registry that gives no usable answer. The job is not a required check. If it is red and your pull request changes no
  npm package, that is not your fault and not yours to fix.
- Dependabot proposes updates each week for the service requirements, `eval/` and GitHub Actions. `PyYAML` and `redis`
  are left out, because every file must pin the same version (`tools/check_lane_coverage.py`); a maintainer bumps them by
  hand. The CI tools are upgraded by hand too, with a monthly reminder: see "Monthly upgrade of the CI tools" above.
- Not covered by any check in CI today: licences, and vulnerabilities in the images. New versions of npm packages and
  images are not proposed either.

---

## Governance, review rights and how merges happen

FENGARDE has one maintainer today. [GOVERNANCE.md](GOVERNANCE.md) has the contributor ladder (first
contribution, regular contributor, reviewer) with the criteria for each step, and states the current
merge policy plainly: until a second reviewer qualifies, merges use an admin bypass of the required
review, each with the owner's recorded OK for that pull request. There is no paid or swapped review.
Who is a maintainer or reviewer is in [MAINTAINERS.md](MAINTAINERS.md); review requests follow
[`.github/CODEOWNERS`](.github/CODEOWNERS). Results that only their author has run are labelled
`author-verified` (GOVERNANCE.md says how that label comes off).

---

## Code of conduct

Be respectful and constructive. We want FENGARDE to be a welcoming project for
first-time open-source contributors. The full policy is in [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
