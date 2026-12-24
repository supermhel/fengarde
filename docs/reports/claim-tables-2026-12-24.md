# Claim tables, 2026-12-24

What was read and measured to give every claim table in `SSOT.md` and `docs/guides/` a register row
([`docs/claims.yml`](../claims.yml)). Code at `d44b1581`, Linux container, no Docker; `main` at
`a53149d1` changed none of the files measured.
Each section names the rows that cite it.

## 1. Agent rule table against the real parser (row `agent-rules-table`)

One MCP `tools/call` per pattern of the table in [`agent-monitoring.md`](../guides/agent-monitoring.md) went through
`McpAgentParser().parse()` (`services/ws2-normalization/parsers/mcp_agent.py`), once with the pattern as the only
argument and once with a second argument after it (`"timeout": 5` or `"mode": "r"`). The value is the flag the rule
reads: `credential_path_access` for R1, `destructive_command_indicator` for R5.

| Rule | Argument | Only argument | Second argument after it |
|---|---|---|---|
| R1 | `/app/.env`, `/h/.ssh/id_rsa`, `/h/.aws/credentials`, `/h/.ssh/known`, `/h/.kube/config`, `/h/.netrc` | flagged | flagged |
| R1 | `/e/server.pem`, `/e/server.key` | flagged | **not flagged** |
| R5 | `rm -rf /x`, `DROP TABLE users`, `DROP DATABASE x`, `TRUNCATE TABLE users`, `format c:`, `mkfs.ext4 /dev/sda1`, `mkfs /dev/sda`, `:(){ :\|:& };:` | flagged | flagged |
| R5 | `TRUNCATE users` | **not flagged** | **not flagged** |
| R5 | `DELETE FROM users`, `DELETE FROM users;` | flagged | **not flagged** |

The cause is in the patterns: `\.pem$`, `\.key$` and `delete\s+from\s+\w+\s*;?\s*$` match only at the end of the joined
argument text, and the truncate pattern needs the optional SQL keyword `TABLE`. The R3 phrases in the table
("ignore previous instructions", "reveal your system prompt") were flagged; the levels of all five rules match
`contracts/rules/agent_*.yml`.

## 2. The CI gate audit of 2026-12-16, read back from the job logs (rows `ci-gates-required`, `ci-gates-other`)

GitHub deletes job logs after a while, so the deciding line of each job named in [`ci-gates.md`](../guides/ci-gates.md)
is kept here, copied on 2026-12-24 (`...` marks a cut, spaces are trimmed). All 21 jobs ended in `failure`. Runs
49766388103, 49766899209 and 49769230240 (workflow `CI`, branches `scratch/ci-canary-1` to `-3`), fuzz run 49766927076.

```text
153313796627 fast-gate             File ".../parsers/test_opcua_audit.py", line 89, in test_method_call_is_api_activity_create
153313796627 fast-gate             [FAIL] rules that can NEVER fire on real data (no single real event both matches the rule AND carries ...
153329462130 contract-tests        FAIL: fast-gate = failure (expected success)
153313796761 quality (ruff)        F401 [*] `fnmatch` imported but unused
153323435071 quality (mypy)        services/ws8-correlation/canary_types.py:5: error: Incompatible return value type (got "str", expected "int")
153313797029 attack-scorecard      [FAIL] 4 rule(s) (tagged or untagged) never fire on their own producer fixture
153313796834 docker-build          "/services/ws9-resolver-canary": not found
153313796756 redis-integration     FAIL: pipelined ack_batch must drain the PEL completely, XPENDING still reports 11 pending
153313795651 gitleaks              leaks found: 1
153313796692 pip-audit             idna 3.6     PYSEC-2024-60  3.7
153313796878 actionlint            newcomer-path.yml:37:18: property "canary_undefined" is not defined in object type {python-version: number}
153323436065 actionlint (pins)     scorecard.yml:38: ... which is v2.6.0, but its comment says v2.4.0
153315531453 hardened-boot         OPEN     published-on-all-interfaces    SECURITY.md sec. 1   reachable from any network: opensearch 0.0.0.0:9200/tcp
153315531200 container-smoke       prometheus targets up: 7 of 7 configured
153315531200 container-smoke       [FAIL] panel lists the 7 scrape targets of infra/prometheus.yml, all up  8 rows
153313796875 console               src/main.tsx(9,14): error TS2322: Type 'string' is not assignable to type 'number'.
153315633545 ha-live               [FAIL] promotion took 12.95 s (container exit (daemon clock) to +switch-master)
153315796066 fuzz (k8s_audit)      AssertionError: k8s_audit parser crashed on fuzzed input: RuntimeError('CANARY: parser crash on a long verb')
153323435880 ratchet-integrity     [FAIL] baseline atom lowered without waiver or evidence: causal/controls/key_collide_ok
153315531222 quality (coverage)    subprocess.CalledProcessError: ... /parsers/test_extreme_values.py']' returned non-zero exit status 1.
153315531465 env-file-acl-windows  strict check stays CLOSED with senders configured: ['published-on-all-interfaces']
153313796929 ot-new-device-live    "/services/ws9-resolver-canary": not found
```

`full-gate` (153313796337) ended in `failure` too; its log lists many failing stanzas and no single line is quoted.
`ratchet-integrity` in run 49766388103 (the stale stamp row) was `success`, as the table says.

The page's method paragraph says that jobs with no plant in a run stayed green. `gitleaks` was red in all three runs,
with the same finding (`fixtures/canary/canary-config.ini`, commit `199dbcda`) in each, and `ha-live` was red in all
three.

## 3. Changes planted against the tests (rows `stack-ports`, `homelab-ports`, `shipping-recipes-parsers`)

Each change was made alone in a scratch copy. For the ports, each published port of `infra/docker-compose.yml` lost its
`127.0.0.1:` and the 13 gate tests that name a compose file or `check_open_surfaces` were run.

| Change | Red tests |
|---|---|
| none (control) | none |
| Redis 6379, OpenSearch 9200 | `tools/test_tls_profile.py` |
| Dashboards 5601, inventory 8000 | `tools/test_tls_profile.py`, `tools/test_check_open_surfaces.py`, `tools/test_sender_tokens_hardened.py` |
| Prometheus 9090, Grafana 3000, GoatCounter 8081 | `tools/test_check_open_surfaces.py`, `tools/test_sender_tokens_hardened.py` |
| **console 8080, TCP syslog 5515, HTTP ingest 8554** | **none** |
| the n8n row of the recipe table names parser `linux_ssh` | **none** (`tools/test_shipping_recipes.py` run) |

The overlays the tests render replace the ports of the console and of ws1, so a change to those three in the base file
is not seen. `tools/test_homelab_compose.py` does check the ws1 ports of the homelab override itself.

## 4. HTTP answers no test asserts (row `ingest-http-status-codes`)

`GET`, `PUT`, `DELETE` and `PATCH` on `/v1/ingest` answered 405 in a local run, as the table in
[`ingest-http.md`](../guides/ingest-http.md) says. `HEAD` and `OPTIONS` answered 501, which it does not list. The 403
for a non-loopback peer under the dev switch was not run.
