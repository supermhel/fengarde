# Testing FENGARDE and telling us how it went

This page is for anyone who wants to run FENGARDE on their own machine and report back: a security
engineer kicking the tyres, an evaluator checking a claim, a student, a possible contributor. You do not
need to know the codebase.

**Failed runs are welcome.** A report that says "it broke at step 2 on my machine" tells us more than
silence. Run reports count, failed ones included: they are the project's first measure of outside use
(owner decision on the roadmap). Nobody is graded on whether their run worked.

## Pick a path

| Path | Needs | Time | What it shows | What it does not show |
|---|---|---|---|---|
| **One-minute path**: `pip install -e .` then `fengarde-demo` | Python 3.11+, a clone, a venv | seconds after install | 32 synthetic raw lines become OCSF events, two alerts, one incident, a hash-chained evidence package that is built and verified, and German and English NIS2 drafts. Real service code on an in-memory bus. | Real data (the input is synthetic), a real model (AI triage is the offline stub), scale, or anything about Docker. |
| **`make e2e`** | Python 3.11+ | seconds | An SSH brute-force burst raises a real alert and replaying it adds no duplicate. | The other rules, the console, the live stack. |
| **`make test`** (the full zero-infra gate) | Python 3.11+ plus the pinned packages in [`.github/ci-requirements/yaml-hypothesis-redis.txt`](../../.github/ci-requirements/yaml-hypothesis-redis.txt) (no Redis server needed) | long: it also runs the evaluation harness | Every contract and workstream test, the claim register check, the evaluation gates. This is what CI runs. | The live stack (Redis, OpenSearch, containers). |
| **Full stack**: `make preflight` then `make demo` | Docker with 4 GB or more for containers; Linux, macOS, or Windows via WSL2 | minutes | The real pipeline in containers, the console at http://localhost:8080; with the images built and the machine not overloaded, a brute-force alert on a console page opened once it exists 42 to 61 seconds after the start of the demo on a quiet Windows laptop and 20 to 22 seconds after it on a cloud machine, on a page that was already open 47 to 68 and 20 to 31 seconds (one of 18 starts on the cloud machine: 51 seconds) ([more](running-the-stack.md#how-long-the-demo-takes)). | Production fitness: this is laptop scale on synthetic traffic. |
| **[Project page](https://supermhel.github.io/fengarde/)** | A browser | minutes | The console on a recording of a lab run. | Anything live: it is static. [`docs/guides/console-demo.md`](console-demo.md) says what is real. |

Commands, from a fresh clone:

```sh
git clone https://github.com/supermhel/fengarde.git && cd fengarde
python3 -m venv .venv && . .venv/bin/activate   # Windows: python -m venv .venv && .venv\Scripts\activate
pip install -e . && fengarde-demo
make e2e            # Windows without make: python tools/demo_e2e.py
make preflight && make demo   # only with Docker; on Linux/WSL2 see docs/guides/running-the-stack.md for vm.max_map_count
```

**Before `python3 -m venv`:** on Debian and Ubuntu install the venv module first (`sudo apt install python3-venv`),
otherwise it stops with "ensurepip is not available". On macOS use a Python 3.11+ from Homebrew or python.org: the
`python3` that comes with Apple's command-line tools can be older, and `pip install -e .` refuses anything below 3.11.
The venv itself is needed: without it, `pip install` is refused on Debian 12+, Ubuntu 23.04+ and Homebrew Python.

On Windows the `Makefile` calls `python3`; use `make PYTHON=python ...` or run the scripts directly.

To debug the console, `make console-readable` builds it with readable code and source maps:
[console-debugging.md](console-debugging.md).

## Tell us how it went

Open an issue with the template that fits. Each one asks for the few facts we need to reproduce.

| You want to report | Template |
|---|---|
| Any run, worked or failed: OS, Python, Docker or not, which path, what happened | [Run report](https://github.com/supermhel/fengarde/issues/new?template=run_report.yml) |
| It would not install (venv, pip, Docker, preflight, ports) | [Install problem](https://github.com/supermhel/fengarde/issues/new?template=install_problem.yml) |
| A demo shows less than it claims, or confused you | [Demo feedback](https://github.com/supermhel/fengarde/issues/new?template=demo_feedback.yml) |
| A rule fired wrongly, missed something, or scored oddly | [Detection feedback](https://github.com/supermhel/fengarde/issues/new?template=detection_feedback.yml) |
| You checked a published number or claim | [Evaluation finding](https://github.com/supermhel/fengarde/issues/new?template=evaluation_finding.yml) |

Useful in every report:

- the exact command and the last lines of its output;
- OS, `python3 --version`, and Docker version if you used Docker;
- the commit (`git rev-parse --short HEAD`) or release tag.

Please **do not paste secrets, customer logs, real IP addresses or user names**. Replace them with
shape-preserving fakes (203.0.113.x, user `alice`). A security vulnerability is never a public issue:
report it privately as described in [SECURITY.md](../../SECURITY.md).

Every public claim has a row with its status and evidence in [CLAIMS.md](../CLAIMS.md). If your result
contradicts a row, name the row; that is the fastest way to get a claim corrected. To check claims
yourself (release signatures, the claim register, the scorecard, the causal-link gate, the offline
evidence verifier `fengarde-verify`), follow [REPRODUCE.md](reproduce.md).

## What happens to your report

FENGARDE has a single maintainer today, so replies are best effort, not a service level. A report is
read, labelled, and either answered, linked to a fix, or recorded as a known limit (in
[SSOT.md](../../SSOT.md) or a claim row). A run report is not closed as "works for me": a failure on your
machine is a failure.

## For contributors: running the tests

Everything below runs without Docker, Redis or OpenSearch (in-memory bus, in-memory store, stub LLM).

```sh
make test                                          # the whole gate (= bash run_all_tests.sh)
GATE_TIER=fast bash run_all_tests.sh               # the tier CI runs on every PR
cd services/ws2-normalization && python test_contract.py   # one workstream
python tools/claims.py --check                     # claim register is current
python tools/check_counts.py                       # README counts match contracts/rules and the parser registry
```

New behaviour needs a test that would fail without it, and every `test_*.py` must be wired into
`run_all_tests.sh` (`tools/check_test_wiring.py` enforces it). CI layout, tiers and the pull request
rules are in [CONTRIBUTING.md](../../CONTRIBUTING.md).
