# OpenSSF Scorecard and OSPS Baseline: gap analysis (snapshot 2026-12-09)

A dated snapshot. It is not refreshed automatically. It records what the public evidence
showed on 2026-12-09, for repository commit `2fa40983` (the `main` merge of PR #302). Re-run
the reads below before quoting any number from it later.

**Result in one line:** FENGARDE does **not yet meet OSPS Baseline Level 1 or Level 2** in
full. At Level 1, 20 of 24 requirements are MET and 4 are PARTIAL. At Level 2, 11 of the 19
added requirements are MET and 8 are PARTIAL. None is NOT MET. The OpenSSF Scorecard score is
**8.7 / 10**. Every PARTIAL item and every Scorecard check below 10 has a path to yes, and
each path names who can do it.

Status words: **MET** means the evidence named in the row shows the requirement holds.
**PARTIAL** means part holds and the row says which part is missing. **NOT MET** means nothing
holds. **N/A** means the requirement does not apply. A row is never marked MET on an
assumption: anything this pass could not read is named as unread.

**Changed since the snapshot (2026-12-24):** five Level 2 rows, with the new count, under section 3; and one Level 1
row, LE-03.02, which is still PARTIAL.

**Changed since the snapshot (2026-12-25), after owner decisions of that day:** VM-01.01 is MET. AC-01.01, AC-03.01,
BR-06.01 and LE-01.01 have new facts and are still PARTIAL; QA-03.01 was read again. At Level 1 the count stays 20 MET
and 4 PARTIAL. These rows were judged by the paraphrase in this file; the Baseline's own text was not read again.
The settings were read with `gh api` on 2026-12-25:

- **`main`** has **classic branch protection**, not a ruleset: a pull request with 1 approving review, 12 required checks
  (`dco` is one of them), up to date with `main`, no force push, no deletion. **It does not bind admins**
  (`enforce_admins` false).
- **Release tags** (`refs/tags/v*`) have an active **tag ruleset**, "Release tags": no update, no deletion, no force push,
  and nobody can bypass it.

## Sources and how they were read

| What | Source | Read | Notes |
|---|---|---|---|
| Scorecard result | `api.securityscorecards.dev/projects/github.com/supermhel/fengarde`, one `gh api` call | 2026-12-09 | Scan dated 2026-12-08T22:15Z, commit `2fa40983`, Scorecard v5.7.0. This is the result that `.github/workflows/scorecard.yml` publishes (`publish_results: true`). |
| OSPS Baseline text | <https://baseline.openssf.org/>, release **v2026.08.28** (version page and its checklist) | 2026-12-09 | Control IDs are cited; control text is paraphrased. Each row gives the level at which the requirement first applies; a level includes every requirement of the levels below it. |
| Repository settings | `gh api repos/supermhel/fengarde` and `.../rulesets` | 2026-12-09 | Visibility public, Discussions on, Issues on, secret scanning and push protection on, Dependabot *security* updates off, **no repository rulesets**. |
| Branch protection on `main` | `gh api .../branches/main/protection` | **failed** 2026-12-09 (TLS handshake timeout) | Not retried, per the session's network rule. Rows that depend on it use the last recorded read: SSOT.md §1, 2026-11-26: 8 required checks, strict, 1 approving review, `enforce_admins` false, signed commits not required, force pushes and deletions blocked. `docs/claims.yml` adds that `hardened-boot` is a required check (read 2026-12-04). |
| Releases | `gh release list` | 2026-12-09 | v0.13.0, v0.12.0, v0.11.3, v0.11.2, v0.11.1, v0.11.0. |

## 1. Scorecard now (8.7 / 10)

| Check | Score | Scorecard's reason | What would raise it | Who |
|---|---|---|---|---|
| Code-Review | 0 | 0 of the last 9 changesets had an approving review | A qualified second reviewer approving changes. **Roadmap decision 7: Code-Review stays at 0 until a second reviewer qualifies through the contributor ladder** ([GOVERNANCE.md](../../GOVERNANCE.md), steps 1 to 3). No workaround is proposed: no review swapping, no paid review, no bot approvals. The independent AI review recorded on each PR is not counted as a qualified review, and GOVERNANCE.md says so. | Owner (ladder), contributors |
| Branch-Protection | -1 | Internal error: the workflow's `GITHUB_TOKEN` cannot read **classic** branch protection rules | Either (a) move the `main` protection into a **repository ruleset**, which Scorecard can read with the default token, or (b) give the action a fine-grained read-only token as `repo_token`. (a) is preferred because it needs no new secret, and it also serves OSPS-AC-03.01 below. Once the check can read the rules, expect a score below 10 while the admin bypass exists (decision 7), not a 10. | Owner (repository settings) |
| Contributors | 3 | Contributions from 1 company or organization (`anthropics`) | Contributors from more organizations, through the ladder. Not something to engineer. | Organic growth |
| CII-Best-Practices | 5 | Badge detected: Passing | Silver gives 7, Gold gives 10. A Silver criteria review against the repo is agent-doable (follow-up F8); submitting the form is the owner's. Gold requires two-person review and a bus factor of 2 or more, so it is blocked by decision 7 for the same reason as Code-Review. | Agent (review), owner (form) |
| Signed-Releases | 8 | 4 of the last 5 releases carry signed artifacts; v0.11.1 is unsigned, has no provenance, and is not immutable | Nothing to fix in the workflow: v0.11.2 and later carry cosign signatures and SLSA provenance (`fengarde-<tag>.tar.gz.intoto.jsonl`), which is what Scorecard counts. Consumer-verifiable with the documented tag-identity commands only from v0.11.3: v0.11.2 was re-run by `workflow_dispatch` and signs as `release.yml@refs/heads/main` (`SECURITY.md` "Verifying release artifacts", scope note). The next signed release pushes v0.11.1 out of the 5-release window. Scorecard's score is then expected to reach 10, but only the next scan can show it. | Owner (cut the next release) |
| Pinned-Dependencies | 9 | Dependencies not pinned by hash were found | Four findings at this snapshot. **(2) changed since (update 2026-12-10, PR #310):** `ci.yml:289` as Scorecard reports it (the `pip install -e .` step was lines 287–288 at `2fa40983`). The required `one-minute-path` job now installs PyYAML 6.0.2 and the setuptools build backend from the hash lock `.github/ci-requirements/one-minute-path.txt` with `--require-hashes`, then `pip install --no-deps --no-build-isolation -e .`, plus `pip check`. That tests the locked install, not the newcomer's (a plain `pip install -e .` resolves the newest PyYAML in `>=6.0.2,<7` and builds in isolation). The README command itself, unpinned, moved to the non-required `.github/workflows/newcomer-path.yml` (weekly, on demand, on PRs touching the packaging inputs), which stays a deliberate, commented exception: hash-pinning it would test the lock instead of the newcomer path. Code-scanning alert #120 closes only after the Scorecard workflow re-runs on `main`; that run is expected to report the new file's install line instead, and only it shows whether Scorecard accepts the hash-locked form. The other three stay deliberate and are commented at the line: (1) `release.yml:200`, the SLSA generator, must be referenced by tag (a SHA pin broke v0.11.1/v0.11.2 provenance; that file's comment records it); (3) and (4) `tools/fuzz/oss-fuzz/Dockerfile:17` and `:29`, the OSS-Fuzz project files, which follow OSS-Fuzz's floating base-image practice. Pinning (3) by digest is possible, but it would freeze one of two moving parts (the file explains why). Kept as accepted exceptions: 10 is not the goal here. | None proposed: (2) moved to a weekly non-required job (PR #310); (1), (3), (4) unchanged. |
| Maintained | 10 | 30 commits and 4 issue activities in 90 days | — | — |
| Dangerous-Workflow | 10 | No dangerous patterns | — | — |
| Dependency-Update-Tool | 10 | Dependabot (`.github/dependabot.yml`) | — | — |
| Security-Policy | 10 | `SECURITY.md` with disclosure text | — | — |
| Binary-Artifacts | 10 | No binaries found | — | — |
| Token-Permissions | 10 | Workflow tokens follow least privilege | — | — |
| Packaging | 10 | `release.yml` packages releases | — | — |
| Vulnerabilities | 10 | 0 known vulnerabilities | — | — |
| SAST | 10 | CodeQL on all 30 commits checked | — | — |
| License | 10 | Apache-2.0 `LICENSE` | — | — |
| Fuzzing | 10 | Atheris integration (`tools/fuzz/_common.py`) | — | — |
| CI-Tests | 10 | 9 of 9 merged PRs checked by CI | — | — |

**Already in place, nothing to add:** workflow token permissions (every one of the 12
workflows sets a top-level `permissions:` block), SAST (CodeQL, `codeql.yml`), fuzzing
(`fuzz.yml`, nightly Atheris), and SHA pinning of actions (83/83 GitHub-owned and 9/10
third-party actions, checked on every PR by `tools/verify_action_pins.py`).

**Agent-doable raises:** the CII Silver criteria review (F8 below). Nothing else above is
agent-doable without contradicting a recorded decision.

**Owner-only raises:** Branch-Protection (ruleset or token), Signed-Releases (next release),
Code-Review (a second reviewer, decision 7).

**A stale copy at the time of the snapshot:** `SECURITY-INSIGHTS.yml` (its `third-party` assessment)
recorded the 2026-10-22 read: 8.6 at `f9065dd`, Signed-Releases 6, Pinned-Dependencies 9. It was
refreshed on 2026-12-24 (follow-up F7).

## 2. OSPS Baseline Level 1 (24 requirements: 20 MET, 4 PARTIAL)

| ID | Requirement (paraphrased) | Status | Evidence | Path to yes, and who |
|---|---|---|---|---|
| OSPS-AC-01.01 | MFA is required for anyone who reads or changes sensitive resources of the repository | PARTIAL | A personal-account repository cannot enforce MFA on others. GitHub itself requires 2FA for accounts that contribute code on github.com, but this pass did not and cannot verify the owner account's 2FA from the repository. **Update 2026-12-25:** two-factor sign-in is on for the only account with write access: **stated by the owner, not checked by us** (`MAINTAINERS.md`). Still PARTIAL: "on" is not "required", nothing in the repository enforces it. | The owner's statement is recorded. Lasting fix: move the repository to a GitHub organization with "require two-factor authentication" turned on. **Owner.** |
| OSPS-AC-02.01 | New collaborators get permissions assigned by hand, or the least privilege by default | MET | No collaborators besides the owner (`MAINTAINERS.md`). Collaborators on a personal repository can only be added one by one, by invitation. | Note for later: a personal repository has a single collaborator role, which includes write access. The first reviewer (ladder step 3) is a natural point to move to an organization, where Triage/Write/Maintain roles exist. **Owner.** |
| OSPS-AC-03.01 | Direct commits to the primary branch are prevented by an enforced control | PARTIAL | Classic protection on `main`: PR required, required checks, 1 review (SSOT.md §1, read 2026-11-26). But `enforce_admins` is false, so the admin account can push directly; the admin bypass is the documented merge route ([GOVERNANCE.md](../../GOVERNANCE.md), merge policy). **Update 2026-12-25:** read again, unchanged on this point: classic protection, `enforce_admins` false. New is the tag ruleset for `v*`, which does not cover `main`. | Replace the classic rule with a **repository ruleset** on `main` (require PR, required checks, block force push and deletion) whose only bypass actor is Repository admin, with bypass mode **"pull requests only"**. Direct pushes are then refused for everyone, and the documented admin-bypass merge of a reviewed PR keeps working. The tag ruleset for `v*` is done (2026-12-25). The ruleset on `main` also fixes Scorecard Branch-Protection = -1. **Owner.** |
| OSPS-AC-03.02 | Deleting the primary branch needs explicit confirmation | MET | Deletions of `main` are blocked (SSOT.md §1, read 2026-11-26; again with `gh api`, 2026-12-25). | Keep it blocked in the ruleset above. **Owner.** |
| OSPS-BR-01.01 | Untrusted CI metadata (branch names, commit messages, PR titles) is sanitized before use | MET | No workflow interpolates `github.event.pull_request.title/body/head.ref`, `head_commit.message`, issue or comment text, or `github.head_ref` into a script (grep across `.github/workflows/*.yml`, 2026-12-09). `actionlint` runs in CI. Scorecard Dangerous-Workflow = 10. | Keep `actionlint` required. **Agent** (already wired). |
| OSPS-BR-01.03 | Privileged CI credentials stay away from untrusted code | MET | No `pull_request_target` anywhere. PR runs get `contents: read`. Writes and `id-token: write` exist only in `release.yml` (tag push, `workflow_dispatch`) and `scorecard.yml` (main, schedule). The former `workflow_run` triggers on verify-release were removed before v0.13.0 (comment in `release.yml`). | — |
| OSPS-BR-03.01 | Official project URIs are served over encrypted channels only | MET | github.com, `supermhel.github.io/fengarde` (GitHub Pages, HTTPS), ghcr.io, bestpractices.dev. | — |
| OSPS-BR-03.02 | Official distribution channels authenticate what they serve | MET | GitHub Releases and GHCR over TLS. Since v0.11.2, tarball and images are signed keyless with cosign, with SLSA provenance. From v0.11.3 on, consumers verify them with `SECURITY.md` "Verifying release artifacts" (tag identity), and `verify-release.yml` runs the same checks against each published release. v0.11.2's signatures carry the `refs/heads/main` identity, so the documented commands do not verify it as written; `SECURITY.md` says to use v0.11.3 or later. | — |
| OSPS-BR-07.01 | Unencrypted secrets are kept out of version control | MET | `gitleaks` is a required CI check (`ci.yml`, `.gitleaks.toml`, full history). GitHub secret scanning and push protection are enabled (repository settings, 2026-12-09). | — |
| OSPS-DO-01.01 | User guides cover the basic functionality | MET | `README.md` (Try it, Quickstart, Console), `docs/guides/deployment.md`, `docs/guides/console-demo.md`, `docs/guides/hardened-profile.md`, `docs/guides/mssp-quickstart.md`, the Pages site. | — |
| OSPS-DO-02.01 | There is a guide for reporting defects | MET | `.github/ISSUE_TEMPLATE/` (bug report, install problem, run report and 7 other templates, plus `config.yml`), `CONTRIBUTING.md` "Pull request expectations", `docs/guides/testing.md`. | — |
| OSPS-GV-02.01 | There is a public forum for proposed changes and usage problems | MET | GitHub Issues and Discussions, both enabled (repository settings, 2026-12-09). | — |
| OSPS-GV-03.01 | The contribution process is documented | MET | `CONTRIBUTING.md`, `GOVERNANCE.md`. | — |
| OSPS-LE-02.01 | The source license is OSI/FSF approved | MET | `LICENSE`, Apache-2.0 (Scorecard License = 10). | — |
| OSPS-LE-02.02 | The license on released assets is OSI/FSF approved | MET | The same Apache-2.0 covers the tarball and the images. | — |
| OSPS-LE-03.01 | The source license is in a standard file at the repository root | MET | `LICENSE`. | — |
| OSPS-LE-03.02 | The license ships with released assets | PARTIAL | The release tarball is `git archive` of the tagged tree (`release.yml:105`), so it contains `LICENSE`. At the snapshot, no service Dockerfile copied `LICENSE` or set an `org.opencontainers.image.licenses` label (grep, 2026-12-09). Updated 2026-12-24 (F1): the final stage of all 11 `services/*/Dockerfile` sets the label to `Apache-2.0` (it names FENGARDE's own licence, not those of the base image or the packages in it) and copies `LICENSE` to `/usr/share/licenses/fengarde/LICENSE`. `tools/test_image_licence.py`, part of the gate, reads the Dockerfiles and fails if either line is missing, or if an ignore file or a build context would leave `LICENSE` out. **Not proven:** no image was built for this change, so neither the label nor the file has been seen in an image; images released before it were built without these lines. | Build the images and read the label and the file in them (**Agent**, where Docker runs), then cut a release (O4) and read them in the published images (**Owner**). |
| OSPS-QA-01.01 | The repository is publicly readable at a static URL | MET | <https://github.com/supermhel/fengarde>, public. | — |
| OSPS-QA-01.02 | Change history is public, with author and time | MET | Public git history. DCO sign-offs are checked on PRs (`dco.yml`). | — |
| OSPS-QA-02.01 | Direct dependencies are listed where the ecosystem supports it | MET | `pyproject.toml`, `services/*/requirements.txt`, the uv locks under `.github/ci-requirements/`, `services/ws7-dashboard/app/package.json` and `package-lock.json`, `sbom.json` (its freshness is gated in `ci.yml`). | — |
| OSPS-QA-04.01 | A project with several repositories lists them | MET | One public codebase. `SECURITY-INSIGHTS.yml` (`project.repositories`) names it and says that the separate private repository (the paid LLM layer) is outside this project. `projects/fengarde/` is the OSS-Fuzz project definition, kept in this repository. | — |
| OSPS-QA-05.01 | No generated executable artifacts in version control | PARTIAL | No compiled binaries (Scorecard Binary-Artifacts = 10; `git ls-files` shows no exe/dll/so/jar/whl/pyc). But `docs/console/assets/` holds the **generated, minified JavaScript bundle** of the Pages demo console, built from `services/ws7-dashboard/app`. `docs/console.build-stamp` and `tools/check_console_build.py` tie it to its source inputs, but it is still build output committed to git. | Build the demo console from source in a Pages deploy workflow (`actions/upload-pages-artifact` + `actions/deploy-pages`) and stop committing `docs/console/assets/`. Follow-up F2: the agent writes the workflow; the owner switches the Pages source to "GitHub Actions". **Agent + owner.** |
| OSPS-QA-05.02 | No unreviewable binary artifacts in version control | MET | The only binary files tracked are media and fonts: PNG/SVG images, WOFF2 fonts, the demo videos in `docs/video/*.mp4` and their four JPG poster frames (`docs/video/*.jpg`). The asciinema `.cast` file is text. None is executable, and each one's source is named in the docs that embed it. | — |
| OSPS-VM-02.01 | Security contacts are documented | MET | `SECURITY.md` (private advisory link and email), `SECURITY-INSIGHTS.yml` (`vulnerability-reporting.contact`). | — |

## 3. OSPS Baseline Level 2 (19 more requirements: 11 MET, 8 PARTIAL)

**Update 2026-12-24 (roadmap E20).** The heading counts the snapshot of 2026-12-09. Since then DO-06.01, SA-01.01,
SA-02.01, SA-03.01 and VM-04.01 went from PARTIAL to MET, which makes 16 MET and 3 PARTIAL (BR-06.01, LE-01.01,
VM-01.01). Only these five rows were checked again; the other rows of this section still show the snapshot.

**Update 2026-12-25.** VM-01.01 is MET, which makes **17 MET and 2 PARTIAL** (BR-06.01, LE-01.01).

| ID | Requirement (paraphrased) | Status | Evidence | Path to yes, and who |
|---|---|---|---|---|
| OSPS-AC-04.01 | CI jobs without explicit permissions get the lowest permissions | MET | All 12 workflows set a top-level `permissions:` block (`contents: read`), and jobs raise permissions individually (Scorecard Token-Permissions = 10). The repository-level default token setting was not read in this pass. | Owner can confirm Settings → Actions → Workflow permissions = "Read repository contents". **Owner** (confirmation only). |
| OSPS-BR-02.01 | Each release has a unique version identifier | MET | Semver tags v0.11.0 to v0.13.0, one per release (`gh release list`). | — |
| OSPS-BR-04.01 | Each release carries a log of functional and security changes | MET | `CHANGELOG.md`, which has `### Security` sections; `changelog.d/` fragments with a `security` type (`changelog.d/README.md`, checked by `tools/changelog.py --check`). | — |
| OSPS-BR-05.01 | The build pulls dependencies with standard tooling | MET | pip with hash-pinned requirements, uv locks, npm with `package-lock.json`, Docker. | — |
| OSPS-BR-06.01 | Each release is signed, or listed in a signed manifest of hashes | PARTIAL | v0.11.3, v0.12.0 and v0.13.0 are signed keyless with cosign, carry SLSA provenance, and verify with the documented tag-identity checks (`verify-release.yml` runs them as a consumer would). v0.11.2 is signed and has provenance, but as `release.yml@refs/heads/main` (a `workflow_dispatch` re-run), so the documented commands and `verify-release.yml` do not verify it as written. **v0.11.1 and v0.11.0 carry no signature or provenance** (Scorecard Signed-Releases warning; `SECURITY.md` discloses it). **Update 2026-12-25:** the release pages say so too. v0.11.0 begins with "No signed provenance. Use v0.11.3 or later.", v0.11.1 with "No verifiable signed provenance. Use v0.11.3.", v0.11.2 with "Do not use this release for verification. Use v0.11.3.". Still PARTIAL: a note does not sign a release, and v0.11.0 and v0.11.1 are still published without a signature. | The workflow already does this for every new release, and the notes are marked. What remains are the two unsigned releases themselves: keep them as they are, with this row PARTIAL, or withdraw them. **Owner** decides. |
| OSPS-DO-06.01 | Docs explain how dependencies are selected, obtained and tracked | MET | *Obtained and tracked* are documented: hash pinning, uv locks and Dependabot relocks (`CONTRIBUTING.md` "Dependabot relocks"), `pip-audit --strict` in CI, `sbom.json` freshness gate. *Selection* (which criteria a new dependency must meet) is not written down. **Update 2026-12-24:** `CONTRIBUTING.md` "Dependencies" now describes how dependencies are obtained and tracked today, and what no check in CI covers (licences, vulnerabilities in npm packages and images). It also holds the six rules for choosing a new dependency, which the owner approved on 2026-12-24. No check enforces them, and the packages already in use were not checked against them one by one. | Apply the rules in the review of each new dependency. F3, done. |
| OSPS-DO-07.01 | Docs explain how to build the software, with its dependencies | MET | `README.md` Quickstart, `CONTRIBUTING.md` "The zero-infra inner loop", `Makefile`, `pyproject.toml`, `docs/guides/deployment.md`. | — |
| OSPS-GV-01.01 | Docs list the members with access to sensitive resources | MET | `MAINTAINERS.md` (one maintainer; no reviewers yet). `GOVERNANCE.md` states that AI sessions run `gh` with the owner's credentials. | — |
| OSPS-GV-01.02 | Docs describe members' roles and responsibilities | MET | `GOVERNANCE.md` (roles table, contributor ladder, merge policy), `.github/CODEOWNERS`. | — |
| OSPS-GV-03.02 | A contributor guide sets requirements for acceptable contributions | MET | `CONTRIBUTING.md` "Pull request expectations" (tests, DCO, no claim stronger than its evidence), `GOVERNANCE.md` ladder step 1. | — |
| OSPS-LE-01.01 | Contributors assert their right to contribute on every commit | PARTIAL | DCO is the mechanism: `dco.yml` runs on every pull request, and `CONTRIBUTING.md` requires `git commit -s`. But `dco` is **not** in the required-check list last read (SSOT.md §1, 2026-11-26: 8 checks, without `dco`), so a PR without sign-off could still be merged. **Update 2026-12-25:** `dco` is one of the 12 required checks on `main` (`gh api`). Still PARTIAL: the protection does not bind admins, so the owner's account can push or merge a commit without a sign-off. For everybody else a missing sign-off blocks the merge. Dependabot's own commits are exempt (`tools/check_dco.py`): a bot cannot certify anything. | The ruleset on `main` from AC-03.01 closes the direct push. The bypass in a pull request stays possible, so the merge policy ([GOVERNANCE.md](../../GOVERNANCE.md): no merge with a red required check) has to cover it. **Owner.** |
| OSPS-QA-03.01 | Status checks must pass, or be bypassed by hand, before a merge to the primary branch | MET | Required status checks on `main` (SSOT.md §1, read 2026-11-26; `hardened-boot` added per `docs/claims.yml`, read 2026-12-04). GOVERNANCE.md: no merge with a red required check. **Update 2026-12-25:** read again with `gh api`: 12 required checks, `contract-tests`, `quality`, `attack-scorecard`, `docker-build`, `redis-integration`, `gitleaks`, `pip-audit`, `actionlint`, `hardened-boot`, `container-smoke`, `console` and `dco`; the branch must be up to date with `main`. | Done: the protection was read again. |
| OSPS-QA-06.01 | CI runs at least one automated test suite before a commit is accepted | MET | `ci.yml` `contract-tests` / `run_all_tests.sh` tiers are required checks; Scorecard CI-Tests = 10. | — |
| OSPS-SA-01.01 | Design docs cover all actions and actors in the system | MET | The architecture is documented across `README.md` "Architecture", `docs/design/adr/001` to `013`, `contracts/bus-topics.md` and the per-service `INTERFACE.md` files; the user roles are in `SECURITY.md` §2 (RBAC). There is no single document listing every actor (human roles, services, external senders, LLM, admin tools) and the actions each may take. **Update 2026-12-24:** `docs/security/actors-and-actions.md` lists people, senders, services, infrastructure and outside systems, with their actions, the authentication that is enforced and its default. Checked by hand against the code at `d44b1581`; no test ties it to the code. | Keep it current when authentication, roles, listeners or topics change; the release step for the threat assessment includes it. F4, done. |
| OSPS-SA-02.01 | Docs describe every external software interface of the released assets | MET | Each interface has its own doc: `contracts/triage-api.yaml` (OpenAPI, 17 paths), `contracts/inventory-api.yaml` (5 paths), `docs/guides/ingest-http.md`, `docs/guides/syslog-tcp.md`, `docs/guides/webhooks.md`, `docs/guides/plugin-development.md`, `contracts/ocsf-event.schema.json`, `contracts/bus-topics.md`, and the CLI tools in `README.md`. There is no single index of them. This pass did not check whether every route served by WS-3 appears in `triage-api.yaml`. **Update 2026-12-24:** `docs/security/external-interfaces.md` is the index: ports, web paths, outgoing connections, files and command-line tools. The check of the WS-3 routes found 10 of 29 operations missing in `triage-api.yaml`; they are added (now 26 paths), and `services/ws3-indexer/test_route_contract.py` compares contract and code in both directions in the gate. It does not compare bodies, parameters or status codes. The 5 WS-6 operations were compared by hand. | A route test for `inventory-api.yaml` like the one for WS-3. F5, done. |
| OSPS-SA-03.01 | A security assessment of the likeliest, highest-impact problems is done | MET | `SECURITY.md` "Threat boundary" (detailed, per surface), the threat-model section of `docs/design/adr/013-evidence-sealing.md`, `docs/guides/hardened-profile.md`, `tools/check_open_surfaces.py`. The self-assessment that `SECURITY-INSIGHTS.yml` points to is dated 2026-10-14 and was not redone for v0.12.0 or v0.13.0. **Update 2026-12-24:** `docs/security/threat-assessment.md`, dated and bound to a commit: what is protected, from whom, twelve risks with likelihood, impact, what holds and what remains. It is a self-assessment, not an outside audit. `changelog.d/README.md` "Release" has the step that renews it before each release; no check enforces the step, and no release has used it yet. | Renew it at the next release. `SECURITY-INSIGHTS.yml` points to this assessment since 2026-12-24 (F7). F6, done. **Agent** drafts, **owner** signs off with the pull request. |
| OSPS-VM-01.01 | A coordinated disclosure policy with a clear response timeframe | MET | `SECURITY.md` "Reporting a vulnerability": private channel, acknowledgement "within a few business days", "a coordinated disclosure timeline" for confirmed issues. These timeframes are not concrete. **Update 2026-12-25:** the owner decided on three times, and `SECURITY.md` and `SECURITY-INSIGHTS.yml` name them: acknowledgement within 5 business days, a first assessment within 14 days, a fix or publication within 90 days. They are a promise; no report has tested them yet as far as this repository shows. | Keep the times when a report arrives. O3, done. |
| OSPS-VM-03.01 | A private channel for reporting vulnerabilities | MET | GitHub private vulnerability reporting (enabled; `SECURITY.md` link), plus email. | — |
| OSPS-VM-04.01 | Data about discovered vulnerabilities is published | MET | `CHANGELOG.md` has `### Security` sections, and Scorecard Vulnerabilities = 10. But no document says where vulnerability data is published, and this pass did not query the repository's published advisories. **Update 2026-12-24:** `SECURITY.md` "Where vulnerabilities are published" names the two channels that exist: `### Security` in `CHANGELOG.md`, in use, and GitHub Security Advisories, never used so far (0 published, read with `gh api` on 2026-12-24). Changelog entries do not always name the affected versions. | Use an advisory for the first confirmed vulnerability in a released version. F9, done. |

## 4. Follow-ups

Agent-doable. Each is a small PR of its own, none is in this one:

- **F1** OSPS-LE-03.02: an OCI licence label and a `LICENSE` copy in each service image.
  In the Dockerfiles since 2026-12-24 (`tools/test_image_licence.py` reads them and builds
  nothing). Still open: see both in built images, then in published ones.
- **F2** OSPS-QA-05.01: build the Pages demo console in a deploy workflow, and stop
  committing `docs/console/assets/`. Needs the owner's Pages setting switch.
- **F3** OSPS-DO-06.01: a "Dependencies" section in `CONTRIBUTING.md` (the owner approves the
  criteria). *Done 2026-12-24, criteria approved the same day.*
- **F4** OSPS-SA-01.01: `docs/security/actors-and-actions.md`. *Done 2026-12-24.*
- **F5** OSPS-SA-02.01: an external-interface index, and a test that WS-3 routes match
  `contracts/triage-api.yaml`. *Done 2026-12-24 (`docs/security/external-interfaces.md`,
  `services/ws3-indexer/test_route_contract.py`).*
- **F6** OSPS-SA-03.01: a dated per-release threat assessment, plus a release-checklist step.
  *Done 2026-12-24 (`docs/security/threat-assessment.md`, `changelog.d/README.md` "Release").*
- **F7** Refresh the stale Scorecard entry and dates in `SECURITY-INSIGHTS.yml`. **Done 2026-12-24** (on
  `main` once merged): read against specification v2.2.0 and Scorecard 8.7 at `d44b1581`.
- **F8** Scorecard CII-Best-Practices: review the OpenSSF Best Practices **Silver**
  criteria against the repository (the owner submits the form). **Review done 2026-12-24** (on `main` once
  merged): [best-practices-silver-review.md](best-practices-silver-review.md). Silver itself is **not** met.
- **F9** OSPS-VM-04.01: a "where vulnerabilities are published" section in `SECURITY.md`.
  *Done 2026-12-24.*

Owner-only:

- **O1** OSPS-AC-03.01, AC-03.02, LE-01.01 and Scorecard Branch-Protection: move `main` to a
  repository ruleset (admin bypass in "pull requests only" mode), add `dco` to the required
  checks, and add a `v*` tag ruleset. *Two of three done 2026-12-25: `dco` is required, and the tag
  ruleset "Release tags" is active. **Open:** `main` still has classic protection that does not bind admins.*
- **O2** OSPS-AC-01.01: record 2FA for every account with write access; consider moving to an
  organization with 2FA required (this also gives the roles that AC-02.01 needs later).
  *Recorded 2026-12-25: on for the only account with write access, stated by the owner, not checked by us.
  **Open:** the organization.*
- **O3** OSPS-VM-01.01: decide concrete response timeframes. *Done 2026-12-25: 5 business days, 14 days, 90 days.*
- **O4** OSPS-BR-06.01: mark the v0.11.0 and v0.11.1 release notes as unsigned, and v0.11.2's as
  not verifiable with the documented commands (all three superseded by v0.11.3); cut the next
  release (which also raises Scorecard Signed-Releases). *The three notes are marked (read
  2026-12-25). **Open:** the next release, and what happens to the two unsigned ones.*
- **O5** OSPS-AC-04.01: confirm the repository's default workflow token is read-only.
- **Decision 7, unchanged:** Code-Review stays at 0, and Gold-level Best Practices stays out of
  reach, until a second reviewer qualifies through the ladder.

## How to re-check

```sh
gh api https://api.securityscorecards.dev/projects/github.com/supermhel/fengarde \
  --jq '.date, .repo.commit, .score, (.checks[] | "\(.name) \(.score)")'
gh api repos/supermhel/fengarde/branches/main/protection   # owner token; or the ruleset:
gh api repos/supermhel/fengarde/rulesets
```

Requirement texts: <https://baseline.openssf.org/versions/2026-08-28>. A newer Baseline release
may renumber or move requirements, so check the version before comparing with this snapshot.
