# WS-4 Detection — Interface Declaration

## Consumes
- Topic `normalized.events` (group `cg-detect`).
- Contracts: A (events), D (Sigma rules + scoring), B (bus).
- Files: `contracts/rules/*.yml`, `contracts/scoring.yaml`.
- Consume ordering is per-tenant fair, not raw FIFO: `main.py` wraps the bus in
  `FairConsumeBus` (`services/shared/fairness.py`) by default — one tenant
  flooding `normalized.events` can no longer occupy every consecutive processing
  turn ahead of another tenant's events. Default on; opt out with
  `FENGARDE_TENANT_FAIR_CONSUME=0`. Bounded within one raw consume batch, see the
  module's own docstring for the honest scope.

## Produces
- Topic `scored.events` — event + `siem.score`, partition key = src ip.
- Topic `alerts` — one per rule match, partition key = alert_id.
- Topic `ai.requests` — buffered AI funnel input: `tier="llm"` when score ≥
  `llm_min` (full LLM triage), `tier="classifier"` when `classifier_min` ≤ score <
  `llm_min` (WS-5's cheap light-classifier only, no LLM call — P1-2, 2026-07-21).
  Below `classifier_min`: indexed only, nothing enqueued to WS-5.

## Engine
- Sigma-style rules over OCSF dotted paths; stateful rules use `window_seconds` +
  `threshold` + `group_by` (sliding window, plus `distinct_field` for distinct-count).
  Score = capped sum of weights, with a severity floor; funnel route =
  store / classifier / llm per `scoring.yaml`.
- Operators: equality, comparison (`gt/gte/lt/lte/ne`), allowlist suppression
  (`not_in`, fail-OPEN on a broken allowlist file — see `engine.py`'s
  `_ALLOWLIST_CACHE` docstring), time-of-day (`outside_hours`), list membership
  (`in`, v0.4 P2), bounded substring (`contains`, v0.4 P2), Sigma-style
  wildcard (`glob` — `*`/`?`/`[seq]`/`[!seq]` via `fnmatch`, M7 2026-08-05,
  explicitly not a regex layer per ADR-005), field presence (`exists: true|false`,
  boolean argument only) — non-eval, fail-closed. Grammar in
  `contracts/sigma-convention.md`.
- `class_uid` prefilter: rules bucketed by a *necessary* equality class_uid so an
  event only evaluates candidate rules; multi-class/negation rules fall back to a
  catch-all bucket (always evaluated).
- Deterministic `alert_id` → idempotent alerts under at-least-once redelivery.
- Alert `event_ids` are the window's contributing ingest ids, except for distinct-count rules, where they are the counted
  values (ports, hosts). `trigger_event_id` is the ingest id of the event that tripped the rule (absent if the event has none);
  it is what joins a WS-5 triage doc to a distinct-count alert (the dashboard uses it). Not mapped in `alerts-*` (kept in `_source`).
- Alert `causal_keys` (ADR-012 WP 5, `causal_alert.py`): optional list of at most 6 `{ns, role, h, scope_trust}` hashed keys (`shared.causal_keys.key_hash`) computed from the TRIGGER event only: `actor.process.uid` / `parent_process.uid` (`proc`, scope `siem.key_scope.host`), `actor.session.uid` (`logon`, host), `connection_info.uid` (`flow`, scope = `key_scope.sensor` qualified by `key_scope.host`, else `siem.sender.ip`, else `siem.sender.source`; none of them: no flow key), `unmapped.mcp.session_id` (`agent`, scope = canonical JSON `[siem.key_scope.runtime, qualifier]` with qualifier = `siem.sender.ip`, else `siem.sender.source`, and only when `siem.key_scope.sensor == "mcp_agent"`; never the host; no qualifier, no agent key. The runtime is the agent's SELF-REPORTED name (a product name such as "claude-code", not an instance), so ws4 qualifies it with the sender: two machines running the same agent with the same session string get different keys). A key without a scope value is not emitted. Absent when the event has no keys, so keyless alerts and every `alert_id` are unchanged. `scope_trust` is `observed` ONLY when the event carries `siem.sender.auth = {method, id}` with a method in `AUTHENTICATED_METHODS` (`token`: ws1 verified a per-sender ingest token; `mtls` / `syslog_tls`: ws1 verified a client certificate on its HTTPS or syslog-over-TLS listener, id = the certificate's CN; a proxy-verified `proxy_mtls` is not accepted); the sender in the hash is then the canonical JSON `[method, id]`. Otherwise `asserted` with sender "". A peer ip (`siem.sender.ip`) is never an identity and never hashed as the sender (ADR-012 amendment S2, proposed 2026-12-02); `FENGARDE_WS1_DIRECT` is retired (ws4 warns at start when it is set, it changes no key). `agent` keys are always `declared`.
- Alert `lineage` (ADR-012 amendment S13, `lineage.py`): optional `{family, self, ancestors: [{h, hops, grade}], trust}` on an alert whose trigger is a process START with `siem.lineage` (Windows Security 4688). `self` is the trigger process's `rproc` identity (`shared.causal_keys.rproc_hash`: tenant, sender, host, family, pid, start ms; NOT a `causal_keys` entry, the 6-key cap is untouched); `ancestors[k]` is the process k+1 hops up as the lineage tracker RECONSTRUCTED it from host + PID + start time (proposal 3.3 lookup, at most 8 hops, never past a failed hop, never a bare-PID guess), `grade` `lifetime_tracked` / `lifetime_untracked` (the weakest hop so far). `trust` follows the sender binding above. Never causal. The tracker is in-memory: it is OFF when `FENGARDE_WS4_REPLICAS` is not exactly 1 (more than one, below one, or not an integer) or `FENGARDE_LINEAGE` is falsy (logged at start). Scaling the compose service (`--scale ws4-detection=N`) without adding `FENGARDE_WS4_REPLICAS=N` to its environment leaves the tracker on in every replica and builds false links (the compose file says so next to the service). Metrics `lineage_*` and `lineage_reject_<reason>_total`. **Capacity** (memory backend, tracemalloc, indexes included). Images are held as 128-bit digests, so a lifetime costs the same with any path length: 469 B per held lifetime (30 hosts filled to `HOST_CAP`; identical with 260-character ASCII, CJK and 4-byte-character paths), 85 B per tombstone (one host, 200 000 tombstones), about 1.7 KB per host with short names, and 8.6 MiB for the 32 768-identity redelivery set with short names. Bounds: `HOST_CAP` 8 192 lifetimes and `TOMB_CAP` 32 768 tombstones per host, `MAX_HOSTS` 10 000 hosts, and `MAX_LIFETIMES` 250 000 lifetimes plus tombstones over all hosts (set with `FENGARDE_LINEAGE_MAX_LIFETIMES`). **Highest measured** at the defaults, with these inputs: **177.8 MiB** (plus a full dropped-host table, measured on its own: 6.25 MiB with one sender's drops, 17.9 MiB when every drop is a different sender's) for 10 000 hosts of 25 lifetimes each with 255-character host names of 4-byte characters (ws2's host cap), a 64-character tenant and 260-character paths; 146.1 MiB with 255-character ASCII host names; 135.6 MiB with short host names; 118 MiB for 30 hosts at `HOST_CAP`; a 118 MiB peak over 2 000 000 same-timestamp unique-PID starts on 40 hosts (review probe E). This is a measurement, not a proven bound: the strings in a host key (tenant, sender id, host name) are held per host and per redelivery identity. Before the S5 changes, 260-character 4-byte paths reached 639 MiB, and 40 hosts that filled to `HOST_CAP` and then emptied kept 134.8 MiB of peak-sized tables (12.6 MiB now), and 10 000 unauthenticated hosts with short names, each sent 200 unique-PID starts, every one followed by its exit, within 200 ms, then one start 15 minutes later, kept 796.9 MiB on `a08673fe` (redelivery set included; review N19 measured 283 MiB with its own inputs), and 34.8 MiB now (34 to 35 MiB at fills of 7, 30, 62 and 200): a host's tables are rebuilt once it holds less than a quarter of a peak of at least 8 entries (`COMPACT_MIN`, `lineage_compacted_hosts_total`). **Eviction is fair-share per sender** (reviews S6, S7, S9): at `MAX_HOSTS` the least recently arrived host of the sender most past its reservation goes, and past `MAX_LIFETIMES` the same in lifetimes plus tombstones (arrival order, never the sender's clock). The sender is the authenticated token or client certificate when bound (a VERIFIED sender); all others, called token-less here, count together as ONE sender and share that part among themselves by peer address, else source label; always per tenant inside that (token ids are chosen per ws1 instance, so the same id in two tenants is two senders: merging them took tenant t1's "collector" from 3 000/3 000 links to 0/3 000 under tenant t2's same-named token's burst, reserved or not); it decides eviction priority only. **Reserved shares:** `FENGARDE_LINEAGE_RESERVED_HOSTS=[<tenant>/]<sender id>=<hosts>[,...]` (ws1 per-sender token ids; `default` tenant when left out; 1 to 9 ASCII digits; the total must be below `MAX_HOSTS`; a reserved sender also gets that fraction of `MAX_LIFETIMES`; anything invalid reserves nothing and never stops ws4, which logs the reason at start next to the lineage status; a bare `collector=8000` is the `default` tenant's, so a collector in tenant t1 needs `t1/collector=8000`; `lineage_reserved_unseen` counts reservations no host has arrived for since start (never unmarked once seen), since a typo reserves for nobody and shrinks the unreserved slots). Default: nothing reserved. The sender whose record forces an eviction takes the slot from the sender most past its reservation only when that sender holds more, and gives up its own least recently arrived host on a tie. **Who is safe, in every order of arrival:** a reserved collector while it holds no more than its reservation, against any number of other identities, and any verified sender holding no more than its reservation (if any) plus an equal share of the unreserved slots, all token-less senders counting as one (the memory guard applies the same condition to lifetimes). A verified sender holding more is safe from token-less ones only for the hosts it holds before they fill the table (numbers under "Token-less senders"). Measured at the defaults, collector token A with 8 000 hosts against a 10 000-host burst from token B (links to parents started before the burst): reserved at 8 000, 8 000/8 000 whether quiet during the burst or shipping. **A sender holding more than its share can lose ALL its pre-burst ancestry:** A unreserved, quiet during the burst and returning after it, 0/8 000 (1 000/8 000 if it keeps shipping during the burst); A holding 8 000 hosts with 5 000 reserved, the same 0/8 000 and 1 000/8 000. A with 5 000 hosts, no reservation, 5 000/5 000 (3 814/5 000 on `05b8540a`); with 3 000, 3 000/3 000. One token's 10 000-host burst against other senders' hosts: 50/50 links (0/50 before S6), still 50/50 two hours later. **Token-less senders** (two levels, `lineage.py`; a peer address or source label can be made up: UDP addresses can be spoofed, an IPv6 /64 holds many): a token-less record never takes a host, lifetimes or a dropped-host entry from a verified sender; when no other token-less host can go, its own host is refused or dropped, which counts as a drop. Such a trigger is scored as usual and its alert has `lineage` with no ancestors. `lineage_tokenless_hosts` is the number of slots they hold together, `lineage_tokenless_refused_total` counts records of refused hosts, and `lineage_tokenless_lost_total` counts those plus every token-less host pushed out of its slot, both only while verified senders hold hosts; when it has gone up, ws4 logs one warning with the number since the last one, at most every 10 minutes (`LINEAGE_LOSS_LOG_S`; numbers only, no address or host name). A verified sender that needs a slot takes it from them while they hold at least as much as any other sender past its reservation and more than it does itself. Measured at the defaults, collector token A with 8 000 hosts, no reservation, against 10 000 addresses with one host each: 8 000/8 000 links when A was there first (0/8 000 before 2026-12-24); when the addresses come first, as they can after a restart, or mixed in, A gets 5 000 slots and 0/8 000 links (0/8 000 before too), because past an equal part its own hosts push each other out. The limit is exact: 5 000 hosts keep 5 000/5 000, 5 001 that send in turn keep 0/5 001; with 8 000 reserved A keeps 8 000/8 000 in every order. A deployment without any token works as before, with no setting and no detection: while no verified host is held, the token-less senders have the whole table and share it by address. Nothing here is hot-reloaded: a rule reload keeps the tracker and its shares, and the reservations are read when ws4 starts; after a restart the shares follow from the hosts that come back. **What remains:** k colluding tokens split the unreserved slots with the other verified senders. Token-less senders are not protected from each other (a forwarder without a token, 3 000 hosts, 10 000 other addresses with one host each: 0/3 000 links; its hosts share its address as one identity), get one part together however many they are, and keep only the slots they hold when verified senders fill the table first, down to none (that number does not grow back while those hosts are held, and held hosts do not expire; a restart clears them). This last limit is new since 2026-12-24 and needs no attacker: a token with 10 000 hosts, then an honest token-less forwarder with 3 000 hosts, 0/3 000 links, 3 000/3 000 before; with 100 token-less slots held nothing is refused there (`lineage_tokenless_refused_total` stays 0), only `lineage_tokenless_lost_total` and the warning show it. A reservation names a token: give such a forwarder a per-sender token and a reservation. **Dropped hosts** (reviews S8, N20, S10): a host that comes back rejects a link when the child, or the parent start it would link to, falls at or before the latest event time its dropped state covered (`lineage_reject_host_dropped_total`): the latest of its last clock epoch and of earlier epochs left by a step back of at most `HORIZON`, never the all-time high, so a host whose clock was corrected before the drop links again 60 s after it returns. A host whose last clock epoch is still dated in the future when it is dropped is not covered by that: its covered time is in the future, so nothing on it links until its clock passes that time (probe NF; recall only, and only for that sender's own host). Tested wrong-parent shapes, all rejected now: a clock step on the returning host (probe R), one record 110 s late before the drop (R2), and a child later than everything the drop covered with a late older start of its still-running parent (G). Not covered: a step back of more than `HORIZON` just before the drop (taken as a clock correction). The covered time never ages out (re-review S11: before, it was cleared once the host's clock was `HORIZON` past it, and a late older start of a parent that never exited linked again, probe GL). The cost (LG): a TRUE parent whose start record arrives after the return, dated inside the covered time, never links either; it cannot be told apart from G, and it is the same rule as a child of a process started before the drop never linking. The covered times are held for the last 32 768 dropped hosts, shared out like hosts, the two levels and the reservations included: a reservation covers the same fraction of this table (8 000 of 10 000 hosts: 26 214 entries), and past the cap the oldest entry of the sender most past its reserved entries is forgotten (`lineage_dropped_floors_forgotten_total`), never a verified sender's for a token-less one's. So a verified sender holding no more than an equal share of the table keeps its entries whatever another sender drops, and one holding more can lose its oldest down to that share (two tokens: 20 000 entries fell to 16 384 after the other's 200 000 drops; with 8 000 hosts reserved all 20 000 stay; the same 16 384 are left when token-less entries filled the table before A's 20 000, all 20 000 in the other order). Before the per-sender share, 42 768 records from one other token, or 32 768 once the table was full, brought probe R's wrong link back; before token-less senders counted as one, 42 769 records from distinct peer addresses did (22 769 forgot the oldest of 10 000 entries, 65 535 all of them). What remains: about 32 768 colluding tokens dropping one host each make it forget another token's single unreserved entry, and as many token-less addresses do that to a token-less sender's, which is also forgotten when verified senders' entries fill the table. Memory of a full table: 6.25 MiB when one sender's drops fill it, 17.9 MiB when every drop comes from a different sender. A dropped host is dropped whole and comes back cold (no links for 60 s, and a child of a process started before the drop never links: no start for it is held); a host past `TOMB_CAP` is dropped the same way (`lineage_evicted_hosts_tomb_cap_total`), since a tombstone is never dropped alone before `HORIZON`. A host without 4689 never prunes unique-PID lifetimes, so it sits at `HOST_CAP` after about 8 192 starts. Eviction at either cap is O(log n) per record (lazy heaps). The per-start cost at `HOST_CAP` was measured at 213 µs, against 136 µs while filling (`test_lineage.py`, on a loaded dev host; it was 15.7 ms before the heaps). **Replay:** a redelivered 4688 / 4689 record is dropped (`lineage_redelivered_total`) when it matches the held state or one of the last 32 768 record identities; one that was evicted and is older than that window can still open a clock epoch. An exit that only matches an applied one (no `siem.ingest_id`, or another one) is dropped from the clock and the counts, and every lifetime of the pid started by that second ends "unknown", also one whose start arrives later: the host keeps (pid, second) for it, as it does for a held exit pushed out at the cap, counted and capped like a tombstone (`lineage_exit_doubts`; ADR-012 limit 10, second exit). The set also holds a 16-byte digest of the `ingest_id` per exit identity, about 1.4 MiB more than the figure above when full of exits (computed, not measured). After a ws4 restart the tracker is cold, so a redelivered trigger keeps its deterministic `alert_id` but can carry a different (usually empty) `lineage`; ws8 keeps the first copy it stored.
- Rule gates (CI): `tools/validate_rules.py` (schema/condition/operator/reference)
  and `tools/check_rule_producers.py` (anti-dormancy).

## Multi-tenancy
- Tenant allow-list (`shared/tenant_gate.py`; variables, order, reload and limits as in
  `services/ws3-indexer/INTERFACE.md`): **enforced only when a list is configured** (`FENGARDE_TENANTS` or
  the list file). A `normalized.events` message whose `siem.tenant or "default"` is not on it (malformed and
  non-string values included), or whose top-level `tenant_id` names another tenant than `siem.tenant`, is not
  scored, adds no window or lineage state and produces nothing; it goes to `normalized.events.deadletter`,
  is acked, counted (`unknown_tenant_deadlettered`) and logged (at most 10 lines a minute); it is dropped
  instead when larger than 16 KiB or when the stream holds `FENGARDE_TENANT_DEADLETTER_MAX` entries
  (`services/ws3-indexer/INTERFACE.md`, "Dead-letter limits"). Without a list
  every tenant is scored
  (`tenant_allow_list_enforced` = 0, one warning at start).
- Per-tenant rule enablement: `contracts/tenants/<tenant_id>.yml` lists rule ids
  DISABLED for that tenant (`tenants.py`); a missing file/tenant means every
  global rule still applies — absence never silently reduces coverage. See
  `contracts/tenants/README.md`.
- Stateful window counters are tenant-namespaced, so two tenants sharing one
  Redis-backed deployment don't pool or leak into each other's threshold counts.

## HA / scaling
- `BUS_BACKEND=redis` or `redis-sentinel` gives every stateful rule a Redis-backed
  global window counter (`RedisWindowCounter`) instead of a per-process deque, so
  the threshold count is correct across multiple WS-4 replicas. Sentinel mode
  (`REDIS_SENTINEL_HOSTS`, `REDIS_SENTINEL_MASTER`, `REDIS_USERNAME`, `REDIS_PASSWORD`) resolves the
  current master via `Sentinel.master_for()` on every reconnect, so a real
  failover doesn't leave the counter pinned to a demoted read-only replica —
  live-kill-tested, see `SSOT.md`.

## Extensibility & ops
- **Plugin rule packs** (M4.5): an installed Python package can add rule YAML via
  the `fengarde.rule_packs` entry-point group (`discover_rule_pack_dirs()`,
  `docs/guides/plugin-development.md`); a plugin rule whose id collides with an
  already-loaded one is skipped, never silently overrides a built-in rule.
- **Opt-in rule hot-reload** (B4): `RULES_RELOAD_INTERVAL_S` (default `0` = off,
  byte-identical to no-hot-reload behavior) re-parses `contracts/rules/` +
  allowlists on an mtime-poll and atomically swaps in the new set; a malformed
  edit fails closed (previous rule set stays live, logged loudly). Window state
  keys by rule id, so an unchanged rule keeps its in-flight window across a reload.
- **Rule-health watchdog**: `Detector.record_fire()` stamps a real timestamp per
  rule on every match; `rule_health_metrics()` exposes one gauge per rule that has
  actually fired (never fabricated as 0 for a rule that hasn't) on `/metrics/prom`
  — closes the gap between "a rule can fire" (CI-proven) and "a rule IS firing in
  production" (previously zero live signal).

## Behavioral baselines (WP-2-D, additive module -- NOT wired into the engine)

- `behavioral_baseline.py` ships a self-contained `BehavioralBaseline`: per-entity
  NORMAL behavior (active hours, expected source-IP set, expected event-type set,
  expected destinations) learned over a sliding warm-up window. It **reuses
  `services/shared/window.py`'s `DequeWindowCounter`** (`RedisWindowCounter`
  injectable for multi-replica) as its only store -- no new store is added
  (ADR-009/WP-2-D rule). Keys by the entity plane's ADR-009 `entity_id`, with a
  length-prefixed `(tenant, entity_type, entity_value)` composite fallback.
- Bounded (attacker-controlled entity_ids): entity table hard-capped
  (`max_entities`, deterministic LRU) + the window counter's own trim/idle-sweep
  bounds the per-key windows. Replay-safe: member dedup by OCSF `ingest_id`.
  Deterministic: caller-supplied `now_ms`, no wall clock.
- **Deliberately NOT wired into `engine.py` / rules** (roadmap: baselines first,
  wiring later). `observe(entity_key, event, now_ms) -> verdict dict` (learned /
  deviation / reasons / observations / span_ms) is the additive signal a future
  integration turns into an event flag or a `baseline_deviation` bus signal; it
  never mutates the input event.
- Test: `python test_behavioral_baseline.py` (standalone, zero-infra, injected clock).

## Contract tests
- `python test_contract.py`  (memory bus; rule firing + stateful thresholds + funnel)

## Environment (read by `main.py` / `engine.py`)
- `PORT` (default `8004`, `main.py`) — health/metrics listener port.
- `BUS_BACKEND` / `REDIS_URL` / `REDIS_USERNAME` / `REDIS_PASSWORD` / `REDIS_SENTINEL_HOSTS` /
  `REDIS_SENTINEL_MASTER` — bus backend (memory / redis / redis-sentinel).
- `FENGARDE_TENANTS` / `FENGARDE_TENANTS_FILE` / `FENGARDE_TENANT_DEADLETTER_MAX` — the tenant allow-list (see Multi-tenancy).
- `FENGARDE_TENANT_FAIR_CONSUME` — per-tenant fair consume ordering (PR #55).
  **Default on** (`main.py` reads it with default `"1"`); opt out with
  `=0`/`=false`/`=no`.
- `FENGARDE_OPT_IN_RULES` — comma-separated rule ids of default-off rules
  (`siem.default_enabled: false`) to enable for EVERY tenant; per-tenant opt-in is
  `enabled_rules` in `contracts/tenants/<tenant>.yml`.
- `FENGARDE_WINDOW_TIME_SOURCE` (`clamp` default | `event` | `ingest`) — which timestamp drives a
  stateful window (`engine.py`, F4 clamp 2026-10-22, Q12). `clamp` uses the record's own `time`
  unless it differs from the receipt time WS-2 stamped as `siem.received_ms` by MORE than
  `min(FENGARDE_WINDOW_MAX_SKEW_SECONDS, window/2)` (either direction), then the receipt time
  is used and the event is flagged `siem.time_clamped` (metric `detection_time_clamped_total`);
  exactly at the limit is trusted, no `received_ms` means the record time. `event` is the old
  record-time-only behaviour: **the explicit opt-out for historical replay / backfill**.
  `ingest` always uses the receipt time. Periodicity rules always use the record time. An
  event with `siem.time_from_line` (dated by the text of its line: `linux_ssh`, `cef`, `dns_query`, `siemens_netsyslog`,
  `ruggedcom_ros`) is counted at its receipt time under `clamp`, however near the two are, in periodicity rules and for `outside_hours` too,
  without `siem.time_clamped`; `event` uses its line's date. An unknown
  value falls back to `clamp`. The alert-id bucket follows the same clock. The `time` of an alert about such an event is
  its receipt time as well (WS-5's alerts too), except under `event`: set the variable on WS-4 and WS-5 alike. See
  `contracts/identity-aliases.md`.
- `FENGARDE_WINDOW_MAX_SKEW_SECONDS` (default `600`) — global cap of the clamp limit above; an
  invalid or negative value falls back to 600 with a warning.
- `FENGARDE_IDENTITY_ALIASES` — path of the per-tenant realm alias map (default the shipped, empty
  `contracts/identity_aliases.yaml`). WS-4, WS-8 and WS-9 all load it at start and refuse to start on
  a malformed or (when set) missing file. Absent map = accounts grouped by `strip().casefold()` only.
  **Known residuals of the clamp (documented, behaviour unchanged):** (a) a legitimately delayed or backfilled
  batch (an agent reconnecting after being offline, a shipper flush) is clamped to its receipt time, so records
  that were minutes apart can land in one window and form a burst (false positive); set
  `FENGARDE_WINDOW_TIME_SOURCE=event` on the WS-4 that handles such data. `infra/docker-compose.yml` passes
  `FENGARDE_WINDOW_TIME_SOURCE` (also to ws5-ai) and `FENGARDE_WINDOW_MAX_SKEW_SECONDS` through to ws4-detection; it does NOT pass
  `FENGARDE_IDENTITY_ALIASES` (the alias file must be baked into `contracts/` or mounted AND the variable set on
  ws4, ws8 and ws9). (b) The alert id of a CLAMPED event is bucketed on the receipt time, so re-shipping old logs
  (new receipt time) can create a new alert id; byte-identical redelivery is stable. (c) The clamp is silently off
  for an event with no usable `meta.received_at` (WS-2 only stamps `siem.received_ms` when it parses and the parsed
  `time` is an integer); any producer that writes to `raw.events` must set `received_at`.
  (d) The alias file is read by WS-4 on rule (re)load and by WS-8/WS-9 at start only; editing it does not trigger a
  WS-4 reload by itself (restart all three, or touch a rule), so the services can disagree until then. A truncated or
  empty file fails the (re)load and the previous map and rules stay live (`detection_rule_reload_failed_total`).
- `RULES_RELOAD_INTERVAL_S` (default `0` = off) — opt-in rule hot-reload poll
  interval (mtime-poll + atomic swap, B4).
- `DETECTION_OUTPUT_DEPTH_WARN` — warn threshold for over-deep nested output.

## Run locally
- `python main.py`
