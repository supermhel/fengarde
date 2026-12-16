---
date: 2026-11-05
area: [pipeline-core]
prs: []
migrated: true
---
# Homelab deployment profile (WP-2.1, 2026-11-05, branch wp/2.1-homelab-profile)

Moved verbatim from `SSOT.md` section 1 (old line 59) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **Homelab deployment profile (WP-2.1, 2026-11-05, branch `wp/2.1-homelab-profile`)** | `infra/docker-compose.homelab.yml` + `docs/guides/homelab.md`: persistent single-site override (fixed-name volumes, loopback-only ports with explicit LAN opt-in, memory ceilings, restart policy, demo feeder off, ws1 spool on). Run against a throwaway stack (remapped ports, 2026-11-05): `compose config` valid, all services healthy, one HTTP ingest record and one syslog TCP line reached OpenSearch as OCSF in `events-common-*` (ISM `events-common-90d` attached), `down`/`up` kept data, cold tar backup of the OpenSearch volume made. NOT run: real shippers, LAN publish from another host, restore, ISM re-provision, spool drain, soak. Found: ws1 re-seeds 9 mock events + 2 assets on EVERY start with no off switch (one lands as a fake `cisco_asa` deny, duplicated per restart). Retention has no env knob (ISM JSON files). Labelling (WP-2.2) not built. Review fixes 2026-11-06 (throwaway projects): Redis `maxmemory` cap proven at the Redis level (writes refused with OOM, XACK/XTRIM still work, container survives); ws3-indexer starts after `provision` (ISM attached to its first index); volume migration, backup and restore proven on throwaway volumes; idle stack measured at about 2.0 GiB (limits sum 9.5 GiB); `!override` minimum Compose version unverified. Service-level reaction to a full Redis, real OpenSearch restore, and Docker-vs-ufw behaviour NOT run. |
