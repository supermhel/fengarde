# OpenSSF Best Practices, level Silver: review against the repository (2026-12-24)

A dated self-review of repository commit `d44b1581`, corrected after an outside review and read again against
`main` at `d391b03b`. Dated figures keep the commit they were read at. It is not refreshed automatically, it is not an
assessment by OpenSSF or anyone outside the project, and **no form was submitted**. The project holds the
level **passing** only.

**Result:** of 55 criteria, **30 are met, 17 not met, 4 need the owner and 4 do not apply**.
Silver is not reached. Among the open ones, 14 are MUST, 6 SHOULD and 1 SUGGESTED.
A MUST has to be met (or N/A where the form allows it); a SHOULD may be left unmet with a written reason.

**How it was judged.** Criteria from <https://www.bestpractices.dev/en/criteria/1> (read 2026-12-24, short
requirement texts; the detailed texts were read afterwards for a few criteria only). Strict rule: without evidence that was looked at,
a criterion is not met. Evidence was read, not executed, except where a CI run or a count is named. Whether the
form accepts each N/A and justification is decided when it is filled in.

**Cheapest open ones:** `installation_development_quick` (name Node.js and npm in one document),
`documentation_current` (that and one paragraph of `SECURITY.md`), `coding_standards` (one section in `CONTRIBUTING.md`).

**Since #382** (merged, `main` at `d391b03b`): the dependency rules and the security documents are used as evidence
below. They change evidence and next steps, not the status of any criterion.

## Basics and oversight

| Criterion | Level | Status | Evidence | Smallest step |
|---|---|---|---|---|
| `achieve_passing` | MUST | Met | Project 14443 on bestpractices.dev: level passing, achieved 2026-10-21 (project JSON read 2026-12-24); badge in `README.md`. | - |
| `contribution_requirements` | MUST | Met | `CONTRIBUTING.md` "Pull request expectations" and "Dependencies". | - |
| `dco` | SHOULD | Met | `CONTRIBUTING.md` requires `git commit -s`; `.github/workflows/dco.yml` checks each commit on a PR. Whether the check is *required* is a separate point (gap analysis, OSPS-LE-01.01). | - |
| `governance` | MUST | Met | `GOVERNANCE.md` "Roles" and "Decisions". | - |
| `code_of_conduct` | MUST | Met | `CODE_OF_CONDUCT.md` at the root. | - |
| `roles_responsibilities` | MUST | Met | `GOVERNANCE.md` roles table and contributor ladder; `MAINTAINERS.md`; `.github/CODEOWNERS`. | - |
| `access_continuity` | MUST | Not met | `MAINTAINERS.md`: one maintainer, no reviewer. No document says who could merge and release without that person. | Owner: give a second person the access needed to manage issues, merge and release within a week, and record it in `GOVERNANCE.md`. |
| `bus_factor` | SHOULD | Not met | `MAINTAINERS.md`: one person. | Owner: a second maintainer (`GOVERNANCE.md` ladder). On the form, a SHOULD may be answered "unmet" with a reason. |

## Documentation

| Criterion | Level | Status | Evidence | Smallest step |
|---|---|---|---|---|
| `documentation_roadmap` | MUST | Not met | `README.md` points to `SSOT.md` for "status and roadmap", but `SSOT.md` states current state; no document found says what is planned for the next year. | Owner decides the content; add a short public `ROADMAP.md` covering 12 months, including what will not be done. |
| `documentation_architecture` | MUST | Met | `docs/design/architecture.md` (WS-1 to WS-10; the sealer was added to it with this review), `README.md` "Architecture", `docs/security/actors-and-actions.md`. | - |
| `documentation_security` | MUST | Met | `SECURITY.md` "Threat boundary", "Out of scope" and "Where vulnerabilities are published"; `docs/security/threat-assessment.md`. | - |
| `documentation_quick_start` | MUST | Met | `README.md` "Quickstart". | - |
| `documentation_current` | MUST | Not met | Out of date and corrected with this review: the supported versions and the health port in `SECURITY.md`, the parser count, the sealer in the architecture text, two lines of the gap analysis. Still known: `SECURITY.md` says under "What M4.2's RBAC does NOT give you" that multi-replica session sharing is not built, while the same section documents the Redis session backend; the Node.js requirement below is missing from the setup documents. | Correct the RBAC paragraph and name Node.js and npm in `docs/guides/testing.md`. |
| `documentation_achievements` | MUST | Met | `README.md` links the Best Practices and Scorecard badges. | - |
| `accessibility_best_practices` | SHOULD | Not met | The console has some ARIA attributes, but no accessibility statement and no automated check was found. | Run an automated accessibility check on the console build in CI and fix what it reports. |
| `internationalization` | SHOULD | Met | Console strings are separated by language (EN, DE): `services/ws7-dashboard/app/src/lib/i18n.ts`, `views/events.i18n.ts`, language switch in `App.tsx`. | - |
| `sites_password_security` | MUST | N/A | The project sites (GitHub repository, static Pages site) store no passwords of their own. | - |

## Change control, reporting, quality

| Criterion | Level | Status | Evidence | Smallest step |
|---|---|---|---|---|
| `maintenance_or_update` | MUST | Met | `docs/guides/upgrade.md` (upgrade, migration, rollback; its own header says what was not tested). | - |
| `report_tracker` | MUST | Met | GitHub Issues, templates in `.github/ISSUE_TEMPLATE/`. | - |
| `vulnerability_report_credit` | MUST | Needs owner | `SECURITY.md` offers credit. No security advisory is published (API read 2026-12-24). The repository cannot show whether a private report by email arrived in the last 12 months. | Owner: confirm. No outside report: N/A. Otherwise name the reporter (unless they declined) in `CHANGELOG.md`. |
| `vulnerability_response_process` | MUST | Met | `SECURITY.md` "Reporting a vulnerability": private channel, what to include, acknowledgement, assessment and disclosure, credit. The timeframes are not concrete (OSPS-VM-01.01), which this criterion does not ask for. | - |
| `coding_standards` | MUST | Not met | `CONTRIBUTING.md` says "match the existing style" and names no style guide for Python or TypeScript. | Add a "Coding style" section to `CONTRIBUTING.md` naming the guide per language (for Python: PEP 8 with the exceptions in `pyproject.toml`) and requiring it. |
| `coding_standards_enforced` | MUST | Not met | CI runs `ruff` (rule sets E and F) on `services/` and `tools/`, not on `eval/`. The console has a type check but no style checker; `black` is configured and not enforced. | After naming the style: add `eval/` to `ruff` and add one linter for the console to CI. |
| `build_standard_variables` | MUST | N/A | No native binaries are built (Python, TypeScript). | - |
| `build_preserve_debug` | SHOULD | Needs owner | No native binaries. The Python images ship source files. The console bundle is minified; source maps were not tried. The form's N/A text speaks of projects without a build or installation system, which does not describe this one. | Owner: choose the answer and its justification; or add a source-map build option for the console and test it. |
| `build_non_recursive` | MUST | Met | There is a build system (`Makefile`), and it does not build subdirectories recursively. | - |
| `build_repeatable` | MUST | Not met | `SECURITY.md` calls the source tarball a deterministic `git archive`. For the console bundle a second build was byte-identical once (`changelog.d/wp-console-rebuild-266.fixed.md`, not repeated here); no CI job repeats it (`tools/check_console_build.py` compares a source stamp). Nothing shows it for the service images. | Build each artifact twice in CI and compare; fix the differences (for images: fixed timestamps). |
| `installation_common` | MUST | Met | Docker Compose: `make up` / `make down` (`docs/guides/running-the-stack.md`); the demo command installs and uninstalls with `pip` (`pyproject.toml`). | - |
| `installation_standard_variables` | MUST | N/A | The stack runs from the checkout in containers; no own installer places files in system locations. The demo command uses `pip`, which has its own location options. | - |
| `installation_development_quick` | MUST | Not met | Met in part. `CONTRIBUTING.md` "The zero-infra inner loop" and `docs/guides/testing.md` name Python and the pinned packages. `make test` also needs Node.js and npm (`run_all_tests.sh` fails without `npm`; CI uses Node 22), and neither document says so. | Name Node.js 22 and npm in `docs/guides/testing.md`. |
| `external_dependencies` | MUST | Met | `services/*/requirements.txt`, `pyproject.toml`, `package.json` with `package-lock.json`, `sbom.json`. | - |
| `dependency_monitoring` | MUST | Met | `ci.yml` runs `pip-audit --strict` on the service requirements on each PR and push; `scorecard.yml` runs weekly and its Vulnerabilities check asks the OSV service about the repository's dependencies (10, none found, 2026-12-24); Dependabot alerts are on in the settings. That the OSV scan reads the npm lockfile was not proven, and container images are not scanned. | Open step, not built: `npm audit` in CI, which would prove the npm side. An image scan would cover the containers. |
| `updateable_reused_components` | MUST | Met | Components come through pip and npm with pinned versions; `.github/dependabot.yml` proposes pip and Actions updates. | - |
| `interfaces_current` | SHOULD | Not met | No check for deprecated APIs was found in `ci.yml`, `pyproject.toml` or `run_all_tests.sh`. | Run the Python tests with deprecation warnings as errors in one CI job. |
| `automated_integration_testing` | MUST | Met | `.github/workflows/ci.yml` runs on every PR and every push to `main`. | - |
| `regression_tests_added50` | MUST | Met | Since 2026-06-24, 403 of 497 non-merge commits with a `fix` subject also change a test file (count at `d44b1581`). A commit is not the same as a bug; the margin over 50% is wide. | - |
| `test_statement_coverage80` | MUST | Not met | `benchmark/methodology.md` section 6 publishes 81.23% statement coverage, measured once on 2026-10-14 (no artifact kept) over the gate's source folders only: WS-2, WS-3, WS-4, WS-6, WS-8, WS-9 and `services/shared`. WS-1, WS-5, WS-10, `tools/`, `eval/` and the console are outside it. It was not reproduced for this review (run not completed), so it is not counted. CI run 51534180627 (commit `902ef572`) prints per-folder figures that mix statements and branches (ws2 96, ws3 76, shared 52, ws4 94, ws6 86, ws8 94, ws9 75), from which no statement total follows. | Run `python tools/coverage_summary.py` on the current commit, over all of the project's code, and keep the output (a CI job would do both); add tests if the total is below 80%. |
| `test_policy_mandated` | MUST | Met | `CONTRIBUTING.md`: new behavior needs a contract test or sample. | - |
| `tests_documented_added` | MUST | Met | `CONTRIBUTING.md` "Pull request expectations" and `.github/PULL_REQUEST_TEMPLATE.md`. | - |
| `warnings_strict` | MUST | Not met | `ruff` selects E and F only; `mypy` is not in strict mode; the console's `tsconfig.json` is strict. The project's badge entry already says "Unmet". | Add more `ruff` rule sets (B, W) and fix or justify each finding. |

## Security and analysis

| Criterion | Level | Status | Evidence | Smallest step |
|---|---|---|---|---|
| `implement_secure_design` | MUST | Needs owner | Some principles are visible (fail-closed rules, ADR-005; least-privilege workflow tokens; hardened profile). The demo profile leaves authentication off by default (`SECURITY.md`), which goes against fail-safe defaults. No document goes through the principles. | Owner: decide whether the demo default is an accepted justification; then write the mapping as part of the assurance case. |
| `crypto_weaknesses` | MUST | Needs owner | TOTP uses HMAC-SHA1 (`services/shared/mfa.py`), the default of RFC 6238. The criterion names SHA-1 as an example of a known weakness. | Owner: either justify it on the form (HMAC use, authenticator compatibility) or have SHA-256 added. |
| `crypto_algorithm_agility` | SHOULD | Not met | One algorithm each was found for TOTP (HMAC-SHA1) and password hashing (scrypt); no switch is offered. | Answer "unmet" with a reason, or store an algorithm name with each secret and accept a second one. |
| `crypto_credential_agility` | MUST | Met | Secrets come from environment variables, key files and a separate user database, not from code; `tools/rotate_hardened.py` rotates the hardened ones. | - |
| `crypto_used_network` | SHOULD | Not met | The demo profile, which is the default, serves plain HTTP and syslog without TLS (`SECURITY.md`). TLS is opt-in. | Answer "unmet" with a reason, or make the hardened profile the default. |
| `crypto_tls12` | SHOULD | Met | `services/ws1-collectors/collectors/tls_identity.py` sets TLS 1.2 as minimum; outgoing calls use the Python defaults. | - |
| `crypto_certificate_verification` | MUST | Met | No switch that turns verification off was found in the service code; `storage/opensearch.py` uses `ssl.create_default_context`. Node-to-node hostname checking inside the OpenSearch cluster is off (`infra/opensearch/opensearch.hardened.yml`); that is not the product's client. | - |
| `crypto_verification_private` | MUST | Met | Same: the standard library verifies the certificate during the handshake, before headers are sent. | - |
| `signed_releases` | MUST | Met | `release.yml` signs keyless with cosign; `SECURITY.md` "Verifying release artifacts"; `verify-release.yml`. No private signing key exists. Releases before v0.11.3 cannot be verified this way. | - |
| `version_tags_signed` | SUGGESTED | Not met | The tags v0.1.0 to v0.13.0 are annotated and carry no signature. | Owner: sign the next tag (`git tag -s`) and document how to verify it. |
| `input_validation` | MUST | Not met | Single inputs are checked (rule validation, OCSF schema, triage status values, size caps). `docs/security/external-interfaces.md` lists the interfaces and their authentication, not the allowlist each input is checked against. | Add that check and its test for every untrusted input to the interface index; close the gaps it shows. |
| `hardening` | SHOULD | Met | Console security headers (`services/ws7-dashboard/templates/default.conf.template`); hardened profile; ten of the eleven service images run as `USER app`. The console image (`services/ws7-dashboard/Dockerfile`, nginx) sets no `USER`. | - |
| `assurance_case` | MUST | Not met | `docs/security/threat-assessment.md` has assets, attackers and risks, `docs/security/actors-and-actions.md` the trust zones. Nothing argues that secure design principles were applied and common implementation weaknesses countered. | Add those two arguments, in `docs/security/assurance-case.md` linking the existing documents. |
| `static_analysis_common_vulnerabilities` | MUST | Met | CodeQL with `security-extended` for Python (`codeql.yml`). It does not analyse the console's TypeScript. | - |
| `dynamic_analysis_unsafe` | MUST | N/A | No memory-unsafe language in the project's code. | - |

## What only the owner can settle

None of these is counted as met.

| Criterion | Question for the owner |
|---|---|
| `vulnerability_report_credit` | Has anyone outside the project reported a security problem to you in the last 12 months, by email or any other way? If yes, did they want to be named? |
| `implement_secure_design` | The demo install has no login. Do you accept that and want it justified in writing, or should login be on by default? |
| `crypto_weaknesses` | One-time login codes use SHA-1, as authenticator apps expect. Should that be justified on the form, or changed to SHA-256? |
| `build_preserve_debug` | The console is built minified. How should the form question about keeping debug information be answered? |
| `access_continuity`, `bus_factor` | Is there a second person who could close issues, merge and release within a week if you could not? |
| `documentation_roadmap` | What do you plan, and not plan, for the next 12 months, and may it be published? |
| `version_tags_signed` | Will you sign the next release tag with your own key? |

