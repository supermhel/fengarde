# Threat assessment

**Assessed: 2026-12-24, `main` at `d44b1581` (after v0.13.0). Renewed for each release** by the step in
[changelog.d/README.md](../../changelog.d/README.md) "Release"; the history of this file shows the earlier versions.
Rows 7 and 8 of the risks were corrected later, last on 2026-12-29, against `main` at `e744acbd`.

A self-assessment by the project, made by reading the code, the tests and the existing documents. It is **not** a
penetration test and not an outside audit; this repository records neither. "Likelihood" and "impact" are judgements, not
measurements. "§" below means a section of [SECURITY.md](../../SECURITY.md); who can do what is in
[actors-and-actions.md](actors-and-actions.md).

A finding that is not public yet goes through the private channel in [SECURITY.md](../../SECURITY.md) "Reporting a
vulnerability". This page lists published limits only.

## What is protected

1. **Detection:** an attack in the logs leads to an alert, and nobody can silence it from outside.
2. **Log content and alerts:** only the right users of the right tenant read them.
3. **Evidence:** a later change to a stored event or alert is noticed.
4. **Secrets:** passwords, tokens, session data, the sealing key.
5. **The monitored network:** FENGARDE is not a way into it.
6. **The released files:** what users install is what this repository built.

## From whom

| | Attacker | Has |
|---|---|---|
| A | Author of log content on a monitored system | control over text, names and times in the records |
| B | Someone on the network who reaches an intake port | the right to send records, forged ones included |
| C | A console user, or someone with a stolen session or password | one role in one tenant |
| D | Someone inside the Compose network, or a service taken over | network access to the bus, maybe its password |
| E | Someone with write access to OpenSearch | all stored documents |
| F | An attacker on the supply chain | a dependency, a CI action, a maintainer account |

**Not defended against:** the operator and anyone with Docker or root access on the host. They hold every secret,
the sealing key included.

## Risks, most serious first

| # | Risk | Who | Likelihood | Impact | What holds today (evidence) | What remains |
|---|---|---|---|---|---|---|
| 1 | **The demo profile is used with real data** or on an untrusted network | B, C, D | high for anyone who does it | high | All ports except syslog UDP are bound to loopback. `make up-hardened` has no open surface in the configuration check (`tools/test_check_open_surfaces.py`), and CI boots it on every pull request (job `hardened-boot`) | The demo has no login, no Redis password and no OpenSearch users (§1, §2, §7), and it takes syslog UDP from any network (§5). Nothing stops someone from using it for real data |
| 2 | **Forged or flooding input** hides or invents attacks | A, B | high | medium to high | Rate limits and bounded queues in WS-1; an event time far from the receipt time is not trusted (§ "Log-author trust"); senders can be identified by token or certificate (`test_http_json_sender_tokens.py`, `test_client_cert_identity.py`) | Syslog has no sender check, and its source address can be forged. Sender identity is opt-in. Above the rate limit records are dropped unless a spool is set. WS-1 has no second instance to take over |
| 3 | **An attack is not detected** | A | medium | high | A broken or hostile record cannot crash the rules or stop them for other records ([ADR-005](../design/adr/005-fail-closed-rule-evaluation.md)); measured results in [detection-quality.md](../guides/detection-quality.md) | Only what the rules describe is found. The measurements use public attack recordings and simulated data; that page says what they do not show |
| 4 | **The bus is misused** after one service or the Redis password is lost | D | low in the hardened profile, high in an exposed demo | high | Hardened: password needed, port not published. WS-1 signs sender ids. The sealing key is only in WS-10, which has no OpenSearch access | Redis has one password for all services and no rights per topic, and its traffic is not encrypted, in the hardened profile too. Whoever is on the bus can add alerts and events |
| 5 | **An account is taken over** | C | medium | high for `admin`, medium otherwise | scrypt hashes, lockout after 5 failures, CSRF token, cookie flags, TOTP mandatory for admins in the hardened profile (`test_rbac_api.py`, `test_fix_mfa.py`, `test_admin_mfa_required.py`) | TOTP is optional for other roles. The first TOTP enrolment trusts the password alone. The machine key has no second factor. With sessions in Redis, a writer on Redis can copy a session ([known limits](../guides/hardened-profile.md#known-limits-the-check-prints-them-as-limit)) |
| 6 | **A tenant reads another tenant's data** | C | low | high | Each WS-3 route that returns tenant data checks the tenant of the session (`test_rbac_api.py`, `test_dashboard_scope.py`, `tools/test_multi_tenant_isolation.py`) | Tenants share one bus, one OpenSearch and one rule set. The inventory view is not separated by the tenant of the user. `admin` sees all tenants by design |
| 7 | **Stored records are changed** afterwards | E, D | low to medium | high for evidence | WS-10 seals events and alerts on arrival with a signed log; `fengarde-verify` with the pinned key finds a changed or rolled-back sealed document offline (`tools/test_verify_evidence.py`, `services/ws3-indexer/test_seal.py`). Tested in the gate, and the sealing run on live stacks ([2026-12-24](../reports/sealer-upgrade-live-2026-12-24.md)). A second copy of the newest signed records (off by default) lets a start refuse an earlier state of the store; it ran on live stacks on 2026-12-25 with a second file system, **never with a real second drive** ([report](../reports/second-copy-live-2026-12-25.md)) | Whoever holds the host can rewrite history, the second copy too: proof outside the host is proposed ([ADR-013](../design/adr/013-evidence-sealing.md), Amendment 4, Part B), not built. Records lost before WS-1, or older than the retention time, cannot be shown |
| 8 | **The supply chain** delivers harmful code | F | low | high | Python packages pinned by hash, CI actions by commit, `pip-audit`, an npm audit and CodeQL in CI, releases signed with cosign and SLSA provenance and checked after publishing (§ "Verifying release artifacts") | One maintainer and no second human reviewer ([GOVERNANCE.md](../../GOVERNANCE.md)). Ready-made images in the Compose files are pinned by tag only. |
| 9 | **Loss or standstill** of the pipeline | B, or no attacker | medium | medium | At-least-once delivery, dead-letter topics, backup and restore tools ([ops-lifecycle.md](../guides/ops-lifecycle.md)), opt-in failover for Redis and OpenSearch | WS-1 has no failover. In the base Compose file Redis has no memory limit, so a stopped consumer can fill the host's memory |
| 10 | **The LLM is misled** by log text | A | medium when an LLM is used | low | Off by default; the verdict is advisory and limited to fixed values; it cannot stop or delete an alert (§6) | The prompt says that the event is log data, not instructions, and that commands in it must not be followed (`services/ws5-ai/llm_adapter.py`). That is a request to the model, not a barrier: long text is cut, but nothing filters it or checks whether it steered the answer. The verdict and summary can still be wrong |
| 11 | **Data leaves through an outgoing connection** | operator error | low | medium | Webhooks, LLM and report backend are off until configured; webhooks are signed; redirects are not followed; private webhook and report targets are refused (`test_webhooks.py`) | With an `http://` address the content travels in clear text. The receiver has to be trusted |
| 12 | **A rule or plugin runs harmful code** | F, operator error | low | high | Rules and plugins load only from disk or installed packages, never from log content | There is no sandbox: whoever adds one must review it (§3) |

## Changes that would lower the most risk

In this order, none built: copies of the seal outside the host (7); separate Redis users and TLS on the bus (4); a
second instance for WS-1 (2, 9); a second qualified reviewer (8).

## How to renew this page

1. Read the changes since the commit named at the top: `git log <commit>..HEAD -- services infra contracts SECURITY.md`.
2. Go through the twelve risks. Correct "holds" and "remains", and check that every named test still exists and runs in
   `run_all_tests.sh`. Add new risks, drop the ones that are gone.
3. Check [actors-and-actions.md](actors-and-actions.md) and [external-interfaces.md](external-interfaces.md) for new
   listeners, roles, routes and outgoing connections.
4. Set the date and the commit at the top. The owner approves the page with the pull request.
