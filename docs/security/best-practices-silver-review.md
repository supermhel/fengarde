# OpenSSF Best Practices, level Silver: review against the repository (2026-12-24)

A dated self-review of repository commit `d44b1581`, checked by a separate AI session that did not write it, then
corrected and read again against `main` at `d391b03b`. Read again later: on 2026-12-25 the rows that name
that date and the two written answers below, on 2026-12-28 `assurance_case` and the list of SHA-1 uses, against `main` at
`13ac563f`, on 2026-12-29 `build_preserve_debug`, against `main` at `e744acbd`. Dated figures keep the commit they were read at. It is not refreshed automatically, it is not an assessment by OpenSSF or anyone outside the project, and
**no form was submitted**. The project holds the level **passing** only.

**Result:** of 55 criteria, **33 are met, 16 not met, 1 needs the owner and 5 do not apply**.
Silver is not reached. Among the open ones, 10 are MUST, 6 SHOULD and 1 SUGGESTED.
A MUST has to be met (or N/A where the form allows it); a SHOULD may be left unmet with a written reason.

**How it was judged.** Criteria from <https://www.bestpractices.dev/en/criteria/1> (read 2026-12-24, short
requirement texts; the detailed texts were read afterwards for a few criteria only). Strict rule: without evidence that was looked at,
a criterion is not met. Evidence was read, not executed, except where a CI run or a count is named. Whether the
form accepts each N/A and justification is decided when it is filled in.

**Cheapest open ones:** `installation_development_quick` (name Node.js and npm in one document),
`documentation_current` (the same step), `coding_standards` (one section in `CONTRIBUTING.md`).

**Since #382** (merged, `main` at `d391b03b`): the dependency rules and the security documents are used as evidence
below. They change evidence and next steps, not the status of any criterion.

## Basics and oversight

| Criterion | Level | Status | Evidence | Smallest step |
|---|---|---|---|---|
| `achieve_passing` | MUST | Met | Project 14443 on bestpractices.dev: level passing, achieved 2026-10-21 (project JSON read 2026-12-24); badge in `README.md`. | - |
| `contribution_requirements` | MUST | Met | `CONTRIBUTING.md` "Pull request expectations" and "Dependencies". | - |
| `dco` | SHOULD | Met | `CONTRIBUTING.md` requires `git commit -s`; `.github/workflows/dco.yml` checks each commit on a PR. It is a required check on `main` (read 2026-12-25; the admin account can still get past it: gap analysis, OSPS-LE-01.01). | - |
| `governance` | MUST | Met | `GOVERNANCE.md` "Roles" and "Decisions". | - |
| `code_of_conduct` | MUST | Met | `CODE_OF_CONDUCT.md` at the root. | - |
| `roles_responsibilities` | MUST | Met | `GOVERNANCE.md` roles table and contributor ladder; `MAINTAINERS.md`; `.github/CODEOWNERS`. | - |
| `access_continuity` | MUST | Not met | `MAINTAINERS.md`: one maintainer, no reviewer. Stated by the owner on 2026-12-25: there is no second person who could merge and release within a week. | Owner: give a second person the access needed to manage issues, merge and release within a week, and record it in `GOVERNANCE.md`. |
| `bus_factor` | SHOULD | Not met | `MAINTAINERS.md`: one person, and no second one (stated by the owner on 2026-12-25). | Owner: a second maintainer (`GOVERNANCE.md` ladder). On the form, a SHOULD may be answered "unmet" with a reason. |

## Documentation

| Criterion | Level | Status | Evidence | Smallest step |
|---|---|---|---|---|
| `documentation_roadmap` | MUST | Met | `ROADMAP.md` says what the project intends to do and not do in the next 12 months; `README.md` links it. On `main` since 2026-12-25. | - |
| `documentation_architecture` | MUST | Met | `docs/design/architecture.md` (WS-1 to WS-10; the sealer was added to it with this review), `README.md` "Architecture", `docs/security/actors-and-actions.md`. | - |
| `documentation_security` | MUST | Met | `SECURITY.md` "Threat boundary", "Out of scope" and "Where vulnerabilities are published"; `docs/security/threat-assessment.md`. | - |
| `documentation_quick_start` | MUST | Met | `README.md` "Quickstart". | - |
| `documentation_current` | MUST | Not met | Out of date and corrected with this review: the supported versions, the health port and the statement on session sharing in `SECURITY.md`, the session sentence in `README.md`, the parser count, the sealer in the architecture text, two lines of the gap analysis. Still known: the Node.js requirement below is missing from the setup documents. | Name Node.js and npm in `docs/guides/testing.md`. |
| `documentation_achievements` | MUST | Met | `README.md` links the Best Practices and Scorecard badges. | - |
| `accessibility_best_practices` | SHOULD | Not met | The console has some ARIA attributes, but no accessibility statement and no automated check was found. | Run an automated accessibility check on the console build in CI and fix what it reports. |
| `internationalization` | SHOULD | Met | Console strings are separated by language (EN, DE): `services/ws7-dashboard/app/src/lib/i18n.ts`, `views/events.i18n.ts`, language switch in `App.tsx`. | - |
| `sites_password_security` | MUST | N/A | The project sites (GitHub repository, static Pages site) store no passwords of their own. | - |

## Change control, reporting, quality

| Criterion | Level | Status | Evidence | Smallest step |
|---|---|---|---|---|
| `maintenance_or_update` | MUST | Met | `docs/guides/upgrade.md` (upgrade, migration, rollback; its own header says what was not tested). | - |
| `report_tracker` | MUST | Met | GitHub Issues, templates in `.github/ISSUE_TEMPLATE/`. | - |
| `vulnerability_report_credit` | MUST | N/A | Stated by the owner on 2026-12-25: nobody outside the project reported a security problem in the last 12 months, by email or any other way. The repository cannot show that. It fits what can be read: no security advisory is published (API read 2026-12-24). `SECURITY.md` offers credit. | - |
| `vulnerability_response_process` | MUST | Met | `SECURITY.md` "Reporting a vulnerability": private channel, what to include, acknowledgement within 5 business days, first assessment within 14 days, a fix or publication within 90 days (concrete since 2026-12-25), credit. | - |
| `coding_standards` | MUST | Not met | `CONTRIBUTING.md` says "match the existing style" and names no style guide for Python or TypeScript. | Add a "Coding style" section to `CONTRIBUTING.md` naming the guide per language (for Python: PEP 8 with the exceptions in `pyproject.toml`) and requiring it. |
| `coding_standards_enforced` | MUST | Not met | CI runs `ruff` (rule sets E and F) on `services/` and `tools/`, not on `eval/`. The console has a type check but no style checker; `black` is configured and not enforced. | After naming the style: add `eval/` to `ruff` and add one linter for the console to CI. |
| `build_standard_variables` | MUST | N/A | No native binaries are built (Python, TypeScript). | - |
| `build_preserve_debug` | SHOULD | Needs owner | No native binaries. The Python images ship source files. The console that ships is minified, without source maps. Developers can build it with readable code and source maps: `make console-readable` ([guide](../guides/console-debugging.md)); `tools/test_console_readable_build.py` makes that build and checks it. The form's N/A text speaks of projects without a build or installation system, which does not describe this one. | Owner: choose the answer and its justification. |
| `build_non_recursive` | MUST | Met | There is a build system (`Makefile`), and it does not build subdirectories recursively. | - |
| `build_repeatable` | MUST | Not met | `SECURITY.md` calls the source tarball a deterministic `git archive`. For the console bundle a second build was byte-identical once (`changelog.d/wp-console-rebuild-266.fixed.md`, not repeated here); no CI job repeats it (`tools/check_console_build.py` compares a source stamp). Nothing shows it for the service images. | Build each artifact twice in CI and compare; fix the differences (for images: fixed timestamps). |
| `installation_common` | MUST | Met | Docker Compose: `make up` / `make down` (`docs/guides/running-the-stack.md`); the demo command installs and uninstalls with `pip` (`pyproject.toml`). | - |
| `installation_standard_variables` | MUST | N/A | The stack runs from the checkout in containers; no own installer places files in system locations. The demo command uses `pip`, which has its own location options. | - |
| `installation_development_quick` | MUST | Not met | Met in part. `CONTRIBUTING.md` "The zero-infra inner loop" and `docs/guides/testing.md` name Python and the pinned packages. `make test` also needs Node.js and npm (`run_all_tests.sh` fails without `npm`; CI uses Node 22), and neither document says so. | Name Node.js 22 and npm in `docs/guides/testing.md`. |
| `external_dependencies` | MUST | Met | `services/*/requirements.txt`, `pyproject.toml`, `package.json` with `package-lock.json`, `sbom.json`. | - |
| `dependency_monitoring` | MUST | Met | `ci.yml` runs `pip-audit --strict` on the service requirements on each PR and push; `scorecard.yml` runs weekly and its Vulnerabilities check asks the OSV service about the repository's dependencies (10, none found, 2026-12-24); Dependabot alerts are on in the settings. That the OSV scan reads the npm lockfile was not proven. The npm side has its own job since 2026-12-25: `npm-audit.yml` runs `tools/check_npm_audit.py` over every tracked `package-lock.json` on each PR, on `main` and weekly; it is not a required check. Container images are not scanned. | Still open, not needed for this row: scan the container images; make `npm-audit` a required check. |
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
| `implement_secure_design` | MUST | Met, by justification | The principles are applied, each with a limit that is named: the [mapping](#answer-for-implement_secure_design) goes through them one by one. The demo profile has no login (`SECURITY.md`), which goes against fail-safe defaults. Owner decision of 2026-12-25: keep it and explain it. Whether the form's reviewers accept the reason is open until it is filled in. | Copy the text below into the form. The mapping can become part of the assurance case. |
| `crypto_weaknesses` | MUST | Met, by justification | One-time codes (TOTP) use HMAC-SHA-1 (`services/shared/mfa.py`), the default of RFC 6238. The criterion names SHA-1 as an example of a known weakness. Owner decision of 2026-12-25: keep it and explain it. The reasons are [below](#answer-for-crypto_weaknesses). Whether the form's reviewers accept them is open until it is filled in. | Copy the text below into the form. |
| `crypto_algorithm_agility` | SHOULD | Not met | One algorithm each was found for TOTP (HMAC-SHA1) and password hashing (scrypt); no switch is offered. | Answer "unmet" with a reason, or store an algorithm name with each secret and accept a second one. |
| `crypto_credential_agility` | MUST | Met | Secrets come from environment variables, key files and a separate user database, not from code; `tools/rotate_hardened.py` rotates the hardened ones. | - |
| `crypto_used_network` | SHOULD | Not met | The demo profile, which is the default, serves plain HTTP and syslog without TLS (`SECURITY.md`). TLS is opt-in. | Answer "unmet" with a reason, or make the hardened profile the default. |
| `crypto_tls12` | SHOULD | Met | `services/ws1-collectors/collectors/tls_identity.py` sets TLS 1.2 as minimum; outgoing calls use the Python defaults. | - |
| `crypto_certificate_verification` | MUST | Met | No switch that turns verification off was found in the service code; `storage/opensearch.py` uses `ssl.create_default_context`. Node-to-node hostname checking inside the OpenSearch cluster is off (`infra/opensearch/opensearch.hardened.yml`); that is not the product's client. | - |
| `crypto_verification_private` | MUST | Met | Same: the standard library verifies the certificate during the handshake, before headers are sent. | - |
| `signed_releases` | MUST | Met | `release.yml` signs keyless with cosign; `SECURITY.md` "Verifying release artifacts"; `verify-release.yml`. No private signing key exists. Releases before v0.11.3 cannot be verified this way. | - |
| `version_tags_signed` | SUGGESTED | Not met, planned for the next release | The tags v0.1.0 to v0.13.0 are annotated and carry no signature. The owner said on 2026-12-25 that they will sign the next release tag with their own key. | Owner: follow [signing-a-release.md](../guides/signing-a-release.md) at the next release. Then read this row again. |
| `input_validation` | MUST | Not met | Single inputs are checked (rule validation, OCSF schema, triage status values, size caps). `docs/security/external-interfaces.md` lists the interfaces and their authentication, not the allowlist each input is checked against. | Add that check and its test for every untrusted input to the interface index; close the gaps it shows. |
| `hardening` | SHOULD | Met | Console security headers (`services/ws7-dashboard/templates/default.conf.template`); hardened profile; ten of the eleven service images run as `USER app`. The console image (`services/ws7-dashboard/Dockerfile`, nginx) sets no `USER`. | - |
| `assurance_case` | MUST | Not met | `docs/security/threat-assessment.md` has assets, attackers and risks, `docs/security/actors-and-actions.md` the trust zones. The [table of design principles](#the-design-principles-one-by-one) below says which secure design principles are applied and where they end. Missing is the argument that common implementation weaknesses (such as the CWE or OWASP lists) are countered. | Write that argument, and join it with the documents named here in `docs/security/assurance-case.md`. |
| `static_analysis_common_vulnerabilities` | MUST | Met | CodeQL with `security-extended` for Python (`codeql.yml`). It does not analyse the console's TypeScript. | - |
| `dynamic_analysis_unsafe` | MUST | N/A | No memory-unsafe language in the project's code. | - |

## What only the owner can settle

None of these is counted as met.

| Criterion | Question for the owner |
|---|---|
| `build_preserve_debug` | The console that ships is minified; `make console-readable` builds it with readable code and source maps. How should the form question about keeping debug information be answered? |

## Answer for `crypto_weaknesses`

To copy into the form. No form was submitted.

> The one security mechanism of the software that uses SHA-1 is the second login factor, time-based one-time codes (RFC
> 6238; optional, required for administrators in the hardened profile). SHA-1 is used there inside HMAC with a random 160-bit secret per account, not as a plain hash and not
> for signatures. HMAC-SHA-1 is the default of RFC 6238, and we keep it so that common authenticator apps work.
>
> The known weakness of SHA-1 concerns collisions. RFC 6194 (2011) says in section 3.3: "As of today, there is no
> indication that attacks on SHA-1 can be extended to HMAC-SHA-1", and in section 4: "HMAC-SHA-1 remains secure". RFC
> 4226, appendix B.2, gives the reason: "HMAC was designed so that collisions in the hash function (here SHA-1) do not
> yield forgeries for HMAC."
>
> What limits the guessing of a six-digit code does not depend on the hash. A login needs the password as well. After 5
> failed logins within 5 minutes, wrong codes included, further attempts for that account are refused until the
> failures are older than 5 minutes. A code is valid for its own 30-second step and the ones directly before and after,
> and a code that was accepted once is refused the second time.

Where each statement comes from, checked on 2026-12-25:

- **Code:** `services/shared/mfa.py` (HMAC with SHA-1, 30-second step, 6 digits, 20 random bytes, one step to either
  side), `services/shared/users.py` `verify_totp` (last accepted step stored per account), `services/shared/rbac.py`
  `LoginRateLimiter` (5 in 300 s). `services/ws3-indexer/test_fix_mfa.py` tests all three:
  `test_totp_clock_skew_window`, `test_totp_replay_is_rejected`, `test_login_wrong_totp_codes_lock_out_like_wrong_passwords`.
- **Other uses:** a search of the repository's own code (Python, JavaScript, TypeScript, shell and configuration files)
  for SHA-1 and for Python's `uuid5`, which is built on SHA-1, found these. All of them make
  identifiers or checksums, except the last.
  - `services/ws4-detection/engine.py`: the first 16 hexadecimal digits of the SHA-1 of an event's content stand in for a
    missing `ingest_id`. For an alert raised by a single event they become part of the alert's identifier, so that a
    repeated delivery gives the same alert.
  - `services/ws6-inventory/bus_consumer.py`: `uuid5` makes the `ingest_id` of a new-device notification, so that the same
    observation always gets the same one.
  - `tools/import_sigma_rules.py`: `uuid5` makes the identifier of an imported Sigma rule from its title.
  - `tools/check_console_build.py`: `git hash-object` gives the identifiers by which it compares the files of the console
    build. Git makes them with SHA-1.
  - `services/ws1-collectors/tls_testcerts.py` and `services/ws3-indexer/test_opensearch_tls.py`: the key identifier in
    certificates made for tests, which is by custom the SHA-1 of the public key. The certificates in `tls_testcerts.py`
    are signed with SHA-256. Certificates that a ready-made program makes in an installation (Java's `keytool` for
    OpenSearch, Caddy) usually carry such an identifier too; that was not checked.
  - `eval/twin/sysmon_tree.py`: process identifiers in simulated test data.
  - `tools/console_e2e/mfa.mjs`: a browser test computes the same one-time code as above.

  Libraries and ready-made images were not searched.
- **RFC 6194, 6238 and 4226:** read in full text from Ubuntu's package `doc-rfc-informational` (20230121). RFC 6238
  recommends the 30-second step (section 5.2) and demands that a code is accepted once only (same section). RFC 4226
  recommends a limit on attempts (section 7.3: "We RECOMMEND setting a throttling parameter T").
- **Authenticator apps:** Google's description of the setup link says "Currently, the algorithm parameter is ignored by
  the Google Authenticator implementations"
  ([Key Uri Format](https://github.com/google/google-authenticator/wiki/Key-Uri-Format), last edited in 2018, since
  archived). With SHA-256 such an app would show wrong codes. Today's versions and other apps were not tried.

Limits:

- RFC 6194 is from 2011. Newer research on HMAC-SHA-1 was not searched.
- The attempt counter lives in the memory of one WS-3 process. A restart clears it, and several copies of WS-3 count
  separately.
- One fixed algorithm is a different criterion, `crypto_algorithm_agility`. It stays not met.

## Answer for `implement_secure_design`

To copy into the form. No form was submitted.

> The project applies the secure design principles, with one deliberate exception that we state openly: the demo profile
> (`make up`) has no login. It exists so that somebody can try the software with synthetic data in a few minutes, and it
> is documented as "not for real data". The hardened profile (`make up-hardened`) is the one for real use. It does not
> start without the secrets that the operator generates, requires a login, and a second factor for administrators.
>
> What limits the demo: the web console, the search store and its dashboards, the message bus, the inventory API and the
> TCP and HTTP log intakes are published on 127.0.0.1 only, and the HTTP intake does not start without a token. What it
> does not limit: any user or program on the same computer can read and change the demo's data. The UDP syslog port 5514
> is open to the network without authentication, because the devices whose logs are tried out are other machines. Anyone
> who reaches that port can add log records. In the hardened profile this port is on 127.0.0.1 too, until the operator
> chooses an address.
>
> `python tools/check_open_surfaces.py` lists, before a start, the open points it knows: without arguments for the demo,
> with `--profile hardened --env-file infra/hardened.env` for the hardened profile.

### The design principles, one by one

"Applied" is what the files show. The limits are part of the answer, not footnotes.

| Principle | Applied | Limit |
|---|---|---|
| Economy of mechanism (keep it simple) | Services are coupled only through the message bus (`contracts/bus-topics.md`); one parser module per log source; password hashing, one-time codes and certificate checks use the Python standard library. | Ten services and two profiles are not a small system. |
| Fail-safe defaults | An unclear rule condition does not match and does not crash the engine ([ADR-005](../design/adr/005-fail-closed-rule-evaluation.md)); the HTTP intake refuses to start without a token; webhooks, a language model and a report service are off until configured; the hardened profile refuses missing secrets. | **The demo profile has no login, no Redis password and no OpenSearch users.** This is the exception explained above. |
| Complete mediation (check every access) | With login on, each WS-3 route that returns tenant data checks the session and its tenant (`services/ws3-indexer/test_rbac_api.py`, `test_dashboard_scope.py`); writes need a CSRF token. | The inventory view asks only for a valid session, not for the user's tenant. The shared API key (`FENGARDE_API_KEY`), when it is set, needs no session: it reads the console feeds of every tenant and passes the admin check of the operations pages ([SECURITY.md](../../SECURITY.md#dashboard-session-gate-wp-61-replaces-gap-hunt-r4-52)). Redis has one password and no rights per topic. Plain syslog (UDP, TCP) has no sender check; syslog over TLS with a client certificate is opt-in ([hardened profile](../guides/hardened-profile.md#sender-identity-by-client-certificate-adr-012-s2-m)). |
| Open design | The code, the threat assessment and the known limits are public; protection rests on keys and passwords, not on a hidden method. | - |
| Separation of privilege (more than one condition) | Hardened: administrators need a password and a one-time code. The sealing key is only in WS-10, which has no OpenSearch account. | The code is optional for other roles. One person maintains, merges and releases. |
| Least privilege | Workflow tokens are read-only unless a job names more; ten of the eleven service images run as `USER app`; roles `read_only`, `analyst`, `admin`; hardened: WS-3 has its own OpenSearch user, limited to its indices. | The console image sets no `USER`. Every service on the bus holds the same Redis password. |
| Least common mechanism (share little) | The sealing key has a volume of its own, which only the sealer and one-time start steps mount; WS-3 can read the sealer's log but not write to it. | Tenants share one bus, one OpenSearch and one rule set. |
| Psychological acceptability (easy to use safely) | The hardened profile needs two commands: `python tools/hardened_env.py --write infra/hardened.env` writes the secrets once, then `make up-hardened` starts it; a check prints the open points of an install; `README.md` says which profile is for what. | The demo is the shorter way, and nothing stops somebody from using it for real data ([threat assessment](threat-assessment.md), risk 1). |
| Limited attack surface | Demo: 127.0.0.1, except UDP 5514. Hardened: nothing on all interfaces, Redis and OpenSearch not published ([external interfaces](external-interfaces.md)). | UDP 5514 in the demo. |
| Input validation with allowlists | Rule files, the event schema, triage states and record sizes are checked. | Not shown for every untrusted input: `input_validation` stays not met. |

Read in the files on 2026-12-25; only `tools/check_open_surfaces.py` was run (demo profile: 11 points OPEN, the UDP port
among them). The list of principles is written from the general literature (Saltzer and Schroeder, plus attack surface
and input validation, which the badge names in addition); the form's own wording was not read again, so compare it when
the form is filled in.
