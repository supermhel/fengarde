# FENGARDE for MSSPs — quickstart

**Live (linked from README, F-10 decided 2026-08-28).** [Partner registration](https://github.com/supermhel/fengarde/issues/new?template=mssp_partner_registration.md)
is open — see the [Partner list](#partners) below.

## Who this is for

You run a managed security service and want to offer SIEM/detection to your customers
without a Splunk-scale contract or an SSPL-style license that blocks reselling. FENGARDE
is Apache-2.0 — you can deploy it, white-label it, and run it for as many customers as
you want, today, with no registration and no fee. This doc is about doing that well, not
about permission you don't already have.

## The MSP model: one shared deployment, honestly

**The real story, decided: one shared deployment serving many tenants —
not one deployment per tenant.** Data isolation is complete and proven
(separate indices, separate credentials, separate rules, separate users).
Compute isolation is real but bounded, not absolute — see "Gaps worth
knowing" below for exactly what that means and when to deploy a customer
separately instead. That's the whole positioning: no oversell, no
hidden asterisk found later.

## What's actually real for a multi-customer deployment

Everything below is code-verified, not aspirational (see `SSOT.md` in this repo for the
proof trail if you want to check any of it yourself):

- **Real multi-tenancy**, not a single shared pool with a filter bolted on: `tenant_id` is
  threaded from collector through normalization, detection, and indexing. Each tenant's
  alerts/events land in their own OpenSearch indices. Proven by
  `tools/test_multi_tenant_isolation.py`.
- **Per-tenant rule enablement** — `contracts/tenants/<tenant_id>.yml` lists rule ids
  disabled for one tenant; every tenant gets the full global rule set, except the rules that ship
  switched off (`default_enabled: false`, two OT rules today; opt in with `enabled_rules`), unless
  you opt them out of specific rules. See [contracts/tenants/README.md](../../contracts/tenants/README.md).
- **Per-tenant credentials on WS-6 (inventory)** — `services/ws6-inventory/manage_keys.py`
  provisions/revokes/lists scoped API keys per tenant, hashed at rest (HMAC-SHA256 keyed
  by a server-side pepper — scrypt was tried first and replaced; see `keystore.py`'s
  module docstring for why a memory-hard KDF is the wrong primitive for a high-entropy
  random token), never logged in plaintext after issuance. Rotation is provision-new →
  cutover → revoke-old, no forced downtime.
- **Per-tenant users and roles** — the opt-in RBAC layer (`FENGARDE_RBAC_DB`) has a real
  `tenant_id` column on every user; your customer's analysts can get their own logins
  scoped to their own tenant, not a shared account. That includes the device inventory
  ([secure-defaults.md](secure-defaults.md#the-inventory-api-and-the-consoles-users)).
- **Outbound webhooks per tenant** — `contracts/webhooks/<id>.yml` supports an optional
  `tenant_id` filter, so you can route one customer's alerts to their ticketing/SOAR
  system without touching another customer's config. HMAC-signed, see
  [docs/guides/webhooks.md](webhooks.md).
- **A real plugin mechanism** if you need a source parser or rule pack specific to one
  vertical — a separate installable Python package via entry points, no fork required.
  See [docs/guides/plugin-development.md](plugin-development.md).
- **Backup/restore** for the local datastores (RBAC DB, WS-6 inventory and keys, audit log, spools)
  plus your `contracts/` customizations, and **schema migration** for the databases among them — see
  [docs/guides/ops-lifecycle.md](ops-lifecycle.md).

## Onboarding one new customer, end to end

1. Decide their `tenant_id` (a short slug, e.g. `acme`). Whatever sets it upstream — a
   dedicated collector instance (`TENANT_ID`; the HTTP ingest takes no tenant from the sender), or
   `meta["tenant_id"]` in what your own producer puts on `raw.events` — needs to set it
   consistently; there's no correction step downstream. **If your deployment has a tenant
   allow-list** (`FENGARDE_TENANTS` or `contracts/tenants/allowed-tenants.txt`, see
   [contracts/tenants/README.md](../../contracts/tenants/README.md)), add the id to it
   before the customer sends anything: an unlisted tenant's messages are refused by
   detection, indexing and the device inventory's bus consumer (the inventory's HTTP API does not
   check the list). **Also list `default`** unless every source sets a tenant: an event or
   asset observation without one counts as `default`, and WS-1's asset observations carry none.
2. (Optional) If this customer needs fewer rules than the global set — e.g. no OT rules
   for a pure-office customer — add `contracts/tenants/acme.yml` with their
   `disabled_rules` list.
3. Provision their WS-6 inventory key: `python manage_keys.py provision acme`. Store the
   printed key now — it's shown once.
4. (Optional) If they have their own RBAC users: `create_user(..., tenant_id="acme")`
   against the RBAC DB (see `services/shared/users.py`), or, with RBAC on, as an admin via
   the `POST /users` API (`tenant_id` defaults to the admin's own tenant) or the console's
   Settings user panel. There is no dedicated CLI for it.
5. (Optional) If they want alerts routed to their own ticketing/SOAR: add
   `contracts/webhooks/acme-ticketing.yml` with `tenant_id: acme`, set the HMAC secret as
   an env var, restart `ws3-indexer`.
6. Put TLS in front of the dashboard if they'll reach it remotely —
   [docs/guides/deployment.md](deployment.md) has a ready-to-use Caddy config.

## White-labeling — honest scope

Apache-2.0 permits you to rebrand freely — rename it, restyle it, ship it under your own
product name. **There is no built-in multi-brand theming system today.** Rebranding means
forking the dashboard's static assets (`services/ws7-dashboard/`) and changing them
yourself, the same way you'd rebrand any open-source project's frontend. If you need to
run visually distinct instances per customer, that's per-deployment asset changes, not a
config flag.

## Gaps worth knowing before you commit to a customer SLA

Stated plainly, not smoothed over — same disclosure standard this project applies to its
own technical claims:

- **Per-tenant fairness is order-bounded, not compute-isolated.** Rate-limiting at the
  syslog listener is per-tenant (proven). Downstream, WS-4 detection and WS-5 AI triage now
  round-robin each consume batch by tenant (`services/shared/fairness.py`, default on) so a
  flooding tenant can no longer occupy every consecutive turn ahead of another tenant — but
  the underlying consumer is still one thread processing one message at a time, so total
  throughput is still shared. A large enough flood still adds latency for everyone, just no
  longer disproportionately to the quiet tenant specifically. If a customer's SLA needs true
  compute isolation (not just fair ordering), plan tenant-per-deployment for them rather
  than relying on this.
- **No tenant-provisioning admin UI.** Everything above is a CLI/YAML-file workflow. There
  is no dashboard "add a customer" wizard yet.
- **OpenSearch's 3-node high-availability profile is live-kill-tested for write failover,
  not beyond it.** Node-death failover was proven live on 2026-08-11
  (`services/ws3-indexer/storage/test_opensearch_ha_failover_live.py`), as was Redis/Sentinel
  failover and a full restart after one ([report](../reports/ha-recovery-2026-12-24.md), 2026-12-24), with all nodes on
  one machine. Not shown: behavior across separate hosts, under longer outages, network partitions or rolling upgrades.
  If uptime-under-failure is part of your customer promise, verify those yourself.
- **WS-5 AI triage concurrency is bounded, not unlimited.** It runs a worker pool
  (`AI_MAX_WORKERS`, default 4) with a bounded queue (`AI_QUEUE_CAP`, default 4). Under heavy
  multi-tenant incident load the LLM is still the throughput ceiling for AI triage
  specifically (rule-based detection is unaffected).
- **WS-5 AI triage is an optional helper whose quality is not proven.** All four models measured
  miss the project's bar ([RESULTS.md](../../eval/llm_triage/RESULTS.md)). Do not promise its
  verdicts to customers.

## Running this for customers today

Nothing above requires registering anywhere — Apache-2.0 gives you these rights already.
If you'd like a relationship channel (a name on a partner list, MSSP-specific doc
updates, optional co-marketing — no legal weight, no fee), open an [MSSP partner
registration issue](../../../issues/new?template=mssp_partner_registration.md).

## Partners

> **Provenance:** this Partners section (and the partner-registration template it
> links) landed via PR #80 along with the Phase 0/1 execution — WP-0.4-A, F-10
> decided 2026-08-28. The PR's description predates this MSSP work and does not
> list it; this note is the record of where it actually landed.

**FENGARDE partners** — MSSPs and managed-security providers running FENGARDE for their
customers. This list is the public face of the registration path.

> **How to get on this list:** file an [MSSP / white-label partner registration
> issue](../../../issues/new?template=mssp_partner_registration.md). It is *not* a legal step and
> creates no obligation on either side — FENGARDE stays Apache-2.0, free forever, no fee, no
> restriction on your rights under that license. It just puts a name on this list, gets you
> MSSP-specific docs/updates, and opens optional co-marketing. Skipping it changes nothing about
> what you're allowed to do.

**Listings are added after a manual review, not automatically** (F-10, decided 2026-08-28). This
is a trust-signal page, so it only ever shows confirmed partners — never aspirational names.

_No partners listed yet — partners are added here as they register._

## Status

Per-tenant fair consume ordering (the must-fix-before-outreach item) landed
2026-08-07 — see the gap list above for its real, bounded scope. F-10 (partner terms)
decided 2026-08-28: Option-B terms ratified as-is, partner list published with a
placeholder (manual-review inclusion rule), this doc linked from README.

**F-9 (MSP deployment model) decided 2026-09-10: one shared deployment, many
tenants — positioned honestly, not "one deployment per tenant."** This doc's
own "Gaps worth knowing" section already carried the real, bounded scope of
that decision since it was first written; this closes the open backlog
item (`fengarde-sec`'s `2026-08-27-forward-roadmap.md` Part 4-F) that had
never formally recorded it as resolved — the positioning itself needed no
new copy, only the sign-off.
