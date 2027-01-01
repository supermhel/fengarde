# Upgrade, migration notes and rollback

Operator runbook for taking a running FENGARDE install across releases and
backing out cleanly when a release misbehaves. Applies to any compose
deployment (`infra/docker-compose.yml`, plus overlays like the homelab
profile); the same file-level steps apply to the operator's local state
whatever the hosting style.

> **Verification status (read this first).** `tools/backup.py` / `tools/restore.py`
> are tested on plain files and SQLite in temp directories
> (`tools/test_backup_restore.py`). The Docker-volume extraction and
> re-injection commands (`docker run --rm -v ...`, with the per-volume `chown`)
> were **run live once, on 2026-11-19**, on **Windows Docker Desktop against a
> single (non-HA) stack**: extract -> `backup.py` -> `restore.py` -> delete the
> SQLite files from the volumes -> re-inject -> `up -d` -> log in as restored
> users and read restored data (evidence: `docs/reports/live-verification-2026-11-19.md`
> section 4, on branch `live-2026-11-19`; it lands with that integration). That
> run found the Windows Git Bash defect and the persistence defects documented
> below. On 2026-12-24 two runs used a **Linux** host (Docker Engine 29.10.2, Compose
> v5.8.1). One ran the upgrade itself and the copy out and back for one volume, the
> sealer's `seal-log`, from `1adf5bdf` to `d44b1581` and `a53149d1`, on the base file and
> the homelab profile (`docs/reports/sealer-upgrade-live-2026-12-24.md`). The other ran
> the commands below for the WS-3 and WS-6 volumes, `backup.py`, `restore.py` and both
> rollback layers, on the base file only, from v0.13.0 to `d44b1581` and back, with data
> written before and after
> (`docs/reports/live-checks-2026-12-24-correlation-cloud.md` section 4). **Still
> untested: those volumes' commands on the homelab profile, restoring a spool file, and
> the HA profile (`infra/docker-compose.ha.yml`).** Rehearse on a throwaway stack before
> relying on it.

## What the default compose actually persists (read before backing up)

On the shipped `infra/docker-compose.yml` alone, **only the WS-3 audit log, the WS-6
inventory with its API keys and the evidence sealer's log and key are persistent
stores you can back up**, and `backup.py` covers only the first two. The other examples
in this runbook (`rbac.sqlite`, a spool file) exist only after you opt in with
the settings below (an overlay or, for the two marked **off**, `infra/.env`).

| store | setting that makes it persistent | default on the shipped compose |
|---|---|---|
| WS-3 audit log | `FENGARDE_AUDIT_LOG=/app/ws3-indexer/data/audit.jsonl` | **set** (volume `ws3-indexer-data`) |
| WS-10 sealing log | always on disk (volume `seal-log`); `backup.py` does not cover it, copy the volume with `ws10-sealer` stopped (step 2 below) | **set** |
| WS-10 signing key | always on disk (volume `seal-key`); not covered by `backup.py` either. A secret: whoever has it can sign checkpoints. Keep a copy apart from the log's | **set** |
| RBAC users DB | `FENGARDE_RBAC_DB=/app/ws3-indexer/data/rbac.sqlite` on `ws3-indexer` (also needs `FENGARDE_ADMIN_PASSWORD` for the first-boot admin) | **off**: the compose passes both variables through, empty by default; RBAC is disabled and no DB exists |
| WS-6 inventory + API keys | `INVENTORY_DB=/data/inventory.db` on `ws6-inventory` (volume `inventory-data` is mounted at `/data`); `INVENTORY_KEYSTORE_DB` defaults to the same file | **set** by the image (`services/ws6-inventory/Dockerfile`), not by the compose, so the file is on the volume. Only `app.py` started without the image and without the variable runs on `:memory:` |
| WS-1 HTTP ingest spool | `INGEST_HTTP_SPOOL_PATH`, a file under `/var/lib/fengarde/spool/` on `ws1-collectors` (volume `ws1-spool`) | **off**: the compose passes the variable, empty by default |
| WS-1 syslog spool | `SYSLOG_SPOOL_PATH` (`SYSLOG_TCP_SPOOL_PATH` when TCP runs alone), another file in the same folder, `/var/lib/fengarde/spool/`, and volume, `ws1-spool` | **not passed**: only a commented example in the compose, so it needs an overlay |

Example overlay (`infra/docker-compose.override.yml` or any `-f` overlay):

```yaml
services:
  ws3-indexer:
    environment:
      - FENGARDE_RBAC_DB=/app/ws3-indexer/data/rbac.sqlite
      - FENGARDE_ADMIN_PASSWORD=${FENGARDE_ADMIN_PASSWORD}
  ws6-inventory:
    environment:
      - INVENTORY_DB=/data/inventory.db
```

Check which file names your stack really uses (`docker compose ... config`)
and pass those names to `backup.py` below; the names in the examples are the
ones from this table. A store you enable only AFTER an upgrade has nothing to
back up before it.

## Per-release upgrade note (convention)

Every release section in `CHANGELOG.md` documents its own upgrade contract
under an **Upgrade notes** heading (added by the release-prep commit):

```
## [0.12.0] - 2026-11-19

### Upgrade notes
- None (no schema/migration/backward-incompatible changes).
  Steps: stop the stack, check out the tag, start it with `up -d --build`, verify.
- If a release DOES change something:
  - "Breaks: ..." or "Migrates: ..." with the exact command/step an operator
    must run (e.g. a SQLite schema migration the service applies on first
    start -- read which one here, not by diffing).
  - Anything the service migrates automatically on startup is said so
    explicitly (e.g. the WS-6 keystore's pre-HMAC legacy-key migration:
    automatic, but re-provision keys from `FENGARDE_API_KEYS` only if those
    env vars are still set).
- Rollback of a release that only ever touches Docker images never needs the
  file restore below; a release that ships a migration DOES.
```

If a release's section lacks an **Upgrade notes** heading, the honest answer
for "what do I need to do to upgrade?" is "nothing extra -- the keep-a-changelog
release layout didn't add any" only for releases that truly have none; the
heading is mandatory once any release adds a migration or a breaking change.

## Standard upgrade procedure (no migration)

> **Warning: never use `make down` or `docker compose down -v` here.** Both
> delete the named volumes, which are exactly the stores this runbook backs up.
> Plain `docker compose ... down` (no `-v`) keeps them.

> **HA profile:** every `docker compose` command below also needs `--profile ha`, for example
> `docker compose -f infra/docker-compose.yml -f infra/docker-compose.ha.yml --profile ha down`. Without
> it Compose refuses the files (`depends on undefined service ...`). The procedure itself was not
> run on that profile.

```sh
# 1. note which volume the evidence sealer uses, for step 2 (same shell), then
#    stop the stack (services only; keep names/volumes -- NO `-v`, NOT `make down`)
VOL=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/var/lib/fengarde/seal"}}{{.Name}}{{end}}{{end}}' \
  "$(docker compose -f infra/docker-compose.yml -f <overlays...> ps -aq ws10-sealer)"); echo "sealer's volume: $VOL"
docker compose -f infra/docker-compose.yml -f <overlays...> down

# 2. back up the local stores. backup.py runs on the HOST and cannot see
#    Docker named volumes, so first copy the stores out of the (stopped)
#    stack's volumes. `docker volume ls` shows the real names
#    (<compose-project>_ws3-indexer-data, <project>_inventory-data,
#    <project>_ws1-spool). Run live on Windows Docker Desktop and, base file only, on
#    Linux -- see the note above.
#    HOMELAB PROFILE: the volumes have other names there, without the project:
#    <prefix>-ws3-data, <prefix>-inventory, <prefix>-ws1-spool, <prefix>-seal-log
#    (<prefix> is FENGARDE_HOMELAB_VOL_PREFIX, by default fengarde-homelab).
#    A `<project>_...` volume may exist beside them and be empty or old.
#    Print the names your stack uses, with the same options (`-f`, `-p`, `--env-file`)
#    as in step 1, and put them in place of every `<project>_...` in this guide:
docker compose -f infra/docker-compose.yml -f <overlays...> config | sed -n '/^volumes:/,$p'
#    Do not guess: under a name that does not exist Docker makes a new empty volume,
#    the copy ends with exit 0 and the backup is empty. This must print all three
#    names and no error:
docker volume inspect -f '{{.Name}}' <project>_ws3-indexer-data <project>_inventory-data <project>_ws1-spool
mkdir -p stage/ws3 stage/inventory stage/spool
docker run --rm -v <project>_ws3-indexer-data:/src:ro -v "$PWD/stage/ws3":/dst alpine cp -a /src/. /dst/
docker run --rm -v <project>_inventory-data:/src:ro   -v "$PWD/stage/inventory":/dst alpine cp -a /src/. /dst/
docker run --rm -v <project>_ws1-spool:/src:ro        -v "$PWD/stage/spool":/dst alpine cp -a /src/. /dst/
#    The evidence sealer's log is not in backup.py's archive: this copy IS the
#    backup. $VOL comes from step 1 (stack already down: set it to the name from
#    `docker volume ls`). Go on only after `copied`. A directory that already holds
#    files is refused: they may be an older copy that you still need, so keep them
#    and use another directory. (v0.13.0 and older have no ws10-sealer, and $VOL is
#    empty: leave this block out.)
mkdir -p stage/seal-log
docker volume inspect -f 'volume: {{.Name}}' "$VOL" &&
{ [ -z "$(docker ps -q --filter volume="$VOL")" ] ||
  { echo "refusing: a running container uses this volume (is the stack down?)"; false; }; } &&
docker run --rm -v "$VOL":/src:ro -v "$PWD/stage/seal-log":/dst alpine sh -ec '
  no() { echo "refusing, nothing was copied: $1"; exit 1; }
  ls /src/*/leaves.bin >/dev/null 2>&1 || no "this volume holds no sealing log"
  [ -z "$(ls -A /dst)" ] || no "stage/seal-log already holds files"
  cp -a /src/. /dst/
  echo "copied"'

#    `cp -a` keeps the container owner (uid 10001), so the host user cannot
#    read the copies and backup.py would fail with PermissionError. Hand the
#    staging copies to yourself first (not stage/seal-log):
sudo chown -R "$(id -u):$(id -g)" stage/ws3 stage/inventory stage/spool

#    WINDOWS (Git Bash) VARIANT -- the four copy commands above do NOT work there.
#    MSYS rewrites the in-container `/src/.` into
#    `C:/Program Files/Git/src/.`, `cp` fails with "can't stat", and the
#    staging dirs stay EMPTY (a later backup.py then backs up nothing). Turn
#    path conversion off and give Docker a Windows host path (`pwd -W`):
#      export MSYS_NO_PATHCONV=1
#      docker run --rm -v <project>_ws3-indexer-data:/src:ro -v "$(pwd -W)/stage/ws3":/dst alpine cp -a /src/. /dst/
#      (same for inventory-data -> stage/inventory and ws1-spool -> stage/spool;
#      for the sealer's log the whole block above, from its mkdir on, with
#      -v "$(pwd -W)/stage/seal-log":/dst -- that one was not run on Windows)
#    Check the dirs are non-empty before continuing. `sudo chown` does NOT
#    apply on Windows (no sudo; Docker Desktop bind mounts come out owned by
#    the host user and backup.py read them fine). Use the same
#    MSYS_NO_PATHCONV=1 + `$(pwd -W)` form for the re-injection commands in
#    the rollback section; the `chown 10001:10001` there runs INSIDE the
#    container and still applies. PowerShell or WSL also avoid the rewrite.

#    Then point backup.py at the EXTRACTED copies (container paths such as
#    /app/ws3-indexer/data/audit.jsonl do not exist on the host). File names
#    are the ones your overlay configured; examples:
python tools/backup.py --out ./backups \
    --audit-log stage/ws3/audit.jsonl \
    --rbac-db stage/ws3/rbac.sqlite \
    --inventory-db stage/inventory/inventory.db \
    --spool stage/spool/spool.jsonl
#    Omit a flag when you do not run that store -- on the default compose
#    that means `--audit-log` and `--inventory-db` (see "What the default
#    compose actually persists" above; RBAC and the spools are off
#    until you set the env vars in that table).
#    "[FAIL] backup aborted: --audit-log ... does not exist" means that NO archive was
#    made. ws3-indexer creates the audit log at the first audited action (a log-in, an
#    alarm's status changed, a report made). If nobody has done one yet, stage/ws3/ holds
#    no audit.jsonl: run the command again without `--audit-log`. That makes an archive, and it
#    lists the audit log under "NOT backed up". With log-ins in use (RBAC), the audit
#    log exists once anyone has tried to log in (creating the first admin writes nothing to it). If
#    somebody has, a missing file means a wrong volume or a failed copy, so look for that.
#    An archive exists only if the last line is {"backup": "<path>", ...}.
#    --keystore-db / INVENTORY_KEYSTORE_DB defaults to the inventory DB
#    (same as ws6-inventory/app.py): ONE file holds assets AND API keys and is
#    archived as keystore/<name>.
#    backup.py prints "NOT backed up" on stderr (and in manifest.json) for
#    every store you did not configure -- read it.
#    (OpenSearch events/alerts, Redis state and the GeoIP map are NEVER in
#     this archive -- see "Honest scope".)

# 3. pull the new release (image hashes pinned per tag) and start
#    `--build` is needed: the images are built from the checkout, and without it
#    Compose starts the ones it built from the old version, with no message.
git fetch --tags origin && git checkout v0.x.y
#    One time only, before `up`: an installation that sets REDIS_PASSWORD and comes
#    from v0.13.0 or older, or from main before 2026-12-30, needs one Redis password
#    per service now. Without them Compose refuses to start and names the missing
#    variables (the stack is already down, so it stays down). The command adds them to
#    the env file you use (infra/.env; hardened profile: infra/hardened.env) and gives
#    REDIS_PASSWORD a new value, because every service knew the old one. Run again, it
#    changes nothing. HA, a log shipper on the host and the way back: "Update an
#    existing installation" in docs/guides/redis-users.md.
#    No REDIS_PASSWORD so far: leave it out, the command would switch the login on.
unset REDIS_PASSWORD          # a value in the shell would win over the file
python tools/hardened_env.py --redis-users infra/.env
docker compose -f infra/docker-compose.yml -f <overlays...> up -d --build

#    If `up` ends with `service "provision" didn't complete successfully` (provision-ha
#    on the HA profile), the new ws3-indexer was not started: see "The setup job fails
#    during an upgrade" below.

#    One time only: an evidence sealer (ws10-sealer) store from before the signed
#    tail (ADR-013 Amendment 3) needs a command now. Until then ws10-sealer
#    restarts in a loop ("refusing to start") and nothing is sealed. Go on at
#    step 2 of "Upgrading a store from before the signed tail" in
#    services/ws10-sealer/INTERFACE.md, without its step 3 (the copy is made above).
#    Give every `docker compose` there the same `-f ...` (and `--env-file`) as
#    here: with other files Compose works on another volume.

# 4. verify: console loads, /api/ops/ws1 to ws5 and ws8 answer 200, a test ingest
#    round-trips, and the images are new:
docker compose -f infra/docker-compose.yml -f <overlays...> images
```

**Correction (2026-12-24, step 3).** Until then step 3 read `git pull --ff-only &&
git checkout v0.x.y` and `up -d` without `--build`. Followed literally on Linux, both
halves failed:

- `git pull --ff-only` stops with "You are not currently on a branch" (exit 1) when the
  install sits on a release tag, which is where this runbook leaves it, so the `&&`
  never reaches the checkout.
- `up -d` without `--build` exited 0 with every service healthy, but ran the **old**
  release's code: the images of the previous build have the same names, so Compose
  reused them. Only services that are new in the release were built.

If you upgraded with the old text, run the `up -d --build` line above once.

### The setup job fails during an upgrade

Every `up -d` runs `provision` again, and a new `ws3-indexer` starts only after it has succeeded.
OpenSearch may refuse a template or a policy, for example because its disk is full.

- **What you see:** `up -d` ends with exit 1 and `service "provision" didn't complete successfully`.
  `ws3-indexer` is `Created`, not running (the old container is already gone); the other services run.
  The console shows no data, because its API runs in `ws3-indexer`: opened or reloaded, the page shows the
  sign-in form with "Sign-in service not reachable"; a page that was already open shows an empty alert list
  and errors in the other views. **An empty list does not mean that the alerts are lost.**
- **What still works:** collecting and detecting. New events and alerts are not stored, they wait in
  Redis, so act soon: at a memory limit (homelab: 768 MB) Redis refuses writes.
- **What to do:** read the reason, remove it, and run the same `up -d` again. Free disk space if
  OpenSearch reports a block or a full disk.

  ```sh
  docker compose -f infra/docker-compose.yml -f <overlays...> logs provision    # "provision: FAILED: <reason>"
  ```

  If `logs provision` is empty and `up -d` names `siem-store`, OpenSearch itself did not start: see "If
  OpenSearch itself does not start" in [ops-lifecycle.md](ops-lifecycle.md).

  If you cannot remove the cause, go back to the old release ("Documented rollback").

Run on 2026-12-25 on Linux, base file, twice, with a template that OpenSearch refuses and every service
replaced: as described, and the second `up -d` started the indexer and the console showed the alerts
again. A full disk was not tried.

## Migration releases

Read the release's **Upgrade notes** section in `CHANGELOG.md` BEFORE pulling
the new images. Migrations in this repo are applied by the service itself on
first start against existing files (e.g. the WS-6 keystore schema/legacy-key
migration); the notes say which stores re-init and what the operator must set
after (e.g. re-issue inventory API keys, re-create RBAC users) when the
automatic path cannot carry data forward. Nothing here auto-rewrites existing
files backwards -- that is what makes rollback below safe.

### Incident member records (first release after 2026-12-24)

ws8 now records every alert that leaves an incident (topic `incident.members`, index `incident-members-*`). The new
version ran on a live stack with three ws8 replicas (`docs/reports/incident-members-live-2026-12-25.md`). The upgrade
itself was not rehearsed there; its cases are tested in memory (`services/ws8-correlation/test_member_records.py`,
`services/ws3-indexer/test_incident_members.py`).

1. **Stop every old ws8 replica before the first new one starts.** The standard procedure does that. In a rolling
   upgrade an old replica drops alerts without a record, and the incident may still read `members_recorded: true`.
2. **Hardened profile, existing OpenSearch volume:** add the index pattern `incident-members-*` to the role first
   (`docs/guides/hardened-profile.md`, "Upgrading the `fengarde_indexer` role"; what you see without it is there, too).
3. **Let `provision` finish before ws3 writes.** It installs the index template and the 365-day policy, and a policy
   only attaches to an index created after it. `docker compose -f ... up provision` runs it alone and returns; look for
   `policy incident-members-365d installed`. The homelab profile waits for it by itself.

What to expect:

- Incidents that were open during the upgrade keep `members_recorded: false`. Alerts that leave them from now on are
  recorded; those that left before cannot be restored. Incidents that begin after it read `true`.
- A new ws8 with an old ws3 loses nothing: the records wait on the bus, and the new ws3 reads them from the first one
  on. Until then the stream `incident.members` grows.
- **Records that cannot be stored.** The incident does not show it: `members_recorded` stays `true`, because ws8 sent
  the record. Watch `/ready` and the log of ws3, and look at `incident.members.deadletter`
  (`python tools/dlq_peek.py`) from time to time.
  - OpenSearch refuses every record (a missing right, a read-only index): they wait on the bus, for as long as it
    lasts, and are stored when the cause is gone. Meanwhile the stream grows in Redis.
  - It refuses some while others get through: those go to the dead letters after half to all of
    `BUS_REFUSED_MAX_WAIT_HOURS` (default 1 hour).
  - A message of another shape goes there after five redeliveries, about five minutes.
  - Remove the cause, then put them back: `python tools/dlq_peek.py --requeue incident.members.deadletter`. A record
    that is stored already is not stored twice.
- **Rollback:** the old ws8 ignores the new fields, but drops alerts without a record. A later upgrade cannot see that
  on a track that began under the new version and is still open: it reads `members_recorded: true`.
  Treat incidents that were open during the rollback as not recorded. The old ws3 leaves the new index and the topic
  alone.

### Incident ids: an attack that returns gets an incident of its own (first release after 2026-12-25)

An incident id used to end with the day of its first event (`default:actor:mallory:20254`). When the same attack came
back after a day of silence with event times of that day, the new incident replaced the old one. Now such an incident
gets an id that ends with the time ws8 began to watch it (`default:actor:mallory:1750113000000`,
`contracts/bus-topics.md`, "Incident ids").

- Nothing is converted. Stored incidents and links to them stay as they are, and an incident that is open during the
  upgrade keeps its id. Incidents that were replaced before the upgrade cannot be brought back.
- **Stop every old ws8 replica before the first new one starts** (the standard procedure does). An old one next to a
  new one still gives ids that can replace an incident.
- If you send old alerts through the pipeline again after more than `CORRELATION_HORIZON_SECONDS` (default one day),
  you now get a second incident with the same alerts, where the first one used to be updated.
- A script that reads the day from the end of an id must read `first_seen` instead.
- **Rollback:** the old ws8 keeps the ids of open incidents, the new form included. New incidents can replace old ones
  again.

### One document per incident (first release after 2026-12-25)

When an alert arrived a day late, ws3 stored its incident a second time, in the index of that earlier day, and evidence
packages, graphs and reports went on reading the older document. ws3 now updates an incident where it is.

- Nothing is converted, and incidents stored twice before the upgrade stay twice: the console lists them twice, until
  the 365-day policy deletes them. An incident that is still open gets its newest state in the later index with its next
  alert, and that is the one that is read.
- To find them (hardened profile: with user, password and `https`):

  ```bash
  curl -s 'http://localhost:9200/incidents-*/_search' -H 'Content-Type: application/json' -d '{"size": 0, "aggs": {"twice": {"terms": {"field": "incident_id", "min_doc_count": 2, "size": 1000}}}}'
  ```

- **Update ws8 and ws3 together** (the standard procedure does). The new ws8 names a day in every incident and graph
  (`incident_day`), and that is what keeps several ws3 replicas from storing one incident twice. While either of them is
  the old version, two replicas can still do so, if two messages of a new incident are written within about a second;
  a look-up by id can then return the older state.
- New incidents and their graphs are filed under the day in their id, about the day the alerts arrived. An incident made
  from old logs is no longer in the index of the day the events happened. Search `incidents-*` and use `first_seen`.
- An incident that still gets alerts more than 330 days after its day goes on in today's index. The old document stays
  until the 365-day policy deletes its index, so for up to about 35 days the console lists the incident twice and the
  search above finds it. Nothing needs to be done: reads by id take the newer one.
- For an incident that gets no more alerts, look at both documents. The index does not tell you which one is newer: with
  several ws3 replicas either can be. Compare these fields in this order; the first one that differs decides:
  1. `first_seen`: the earlier one is newer.
  2. `tactics`: the longer list is newer.
  3. `members_left`, then `truncated`: `true` is newer.
  4. `last_seen`, then `member_count`: the higher one is newer. If `members_left` is `true` in both, this is only likely:
     when alerts leave the incident, both can go down.

  Reads take the document in the later index. If that is the older one and the incident matters, delete it:
  `DELETE /<index>/_doc/<incident_id>`, with every `:` of the id written as `%3A` and every `/` as `%2F`. Take a
  snapshot first.
- **Rollback:** the old ws3 stores such incidents twice again. Nothing else changes.

## Documented rollback

Two independent layers; use the one that matches why you are backing out.

1. **Image rollback (no data step) -- only for a release with no migration.**
   Use this only when the failed release's **Upgrade notes** say "None" (no
   schema/migration change) and the failure is functional, not data corruption:
   ```sh
   # still on the failed release's files; no `-v`, not `make down`
   docker compose -f infra/docker-compose.yml -f <overlays...> down
   git checkout <previous-tag>      # images rebuild from the pinned tag
   docker compose -f infra/docker-compose.yml -f <overlays...> up -d --build
   ```
   Run `down` **before** the checkout: only the failed release's files know the services
   that are new in it. If you checked out first, those keep running from the new release's
   image (on the 2026-12-24 run `ws10-sealer` did) and Compose lists them under "Found
   orphan containers". Remove the ones you know as FENGARDE's by name, for example
   `docker rm -f infra-ws10-sealer-1`. **Do not use `--remove-orphans` for this:** the
   Compose project is called `infra` after the folder, and the option also deletes the
   containers of any other Compose project on the machine whose folder is called `infra`.
   If the failed release's notes list **any** "Migrates:" entry, the new
   release has already rewritten that store on first start and the previous
   images may not read it: skip this layer and use the data restore (2).
   This holds for the evidence sealer too: once `--accept-unsigned --yes` has
   run, an older `ws10-sealer` refuses the store. The way back is the copy of
   `seal-log` from before, and what was sealed since is lost to the log: see
   "Going back to the copy" in `services/ws10-sealer/INTERFACE.md`.

2. **Data restore (backup-then-restore).** If state must go back to before the
   upgrade -- the archive from `tools/backup.py`:
   ```sh
   # a. stop (no -v, not `make down`: that deletes the volumes you restore into)
   docker compose -f infra/docker-compose.yml -f <overlays...> down
   # b. unpack + verify into a staging dir (nothing touches the volumes yet)
   python tools/restore.py ./backups/fengarde-backup-<timestamp>.tar.gz --dest ./restored
   #    restore.py prints the release the backup was taken on
   #    ("fengarde_release" in its JSON output). Roll back to THAT release:
   git checkout <fengarde_release from the output>
   # c. copy each restored file into its volume (table below), deleting any
   #    -wal/-shm/-journal next to an SQLite target in the volume first
   # d. start the previous release and verify (console, /api/ops/ws*, test ingest)
   docker compose -f infra/docker-compose.yml -f <overlays...> up -d --build
   ```
   **Verify after restore (the live run's check).** Starting healthy is not
   proof; read restored data back through the console API. With RBAC restored,
   log in as a user that exists only in the restored DB, then read a restored
   record (console port 8080):
   ```sh
   # login with a restored RBAC user -> session cookie (+ csrf_token in the body)
   curl -s -c jar.txt -H "X-Api-Key: $FENGARDE_API_KEY" -H 'Content-Type: application/json' \
        -d '{"username":"<restored-user>","password":"<its password>"}' \
        http://localhost:8080/api/auth/login          # expect HTTP 200
   # read one restored record with that session, e.g. inventory assets
   curl -s -b jar.txt -H "X-Api-Key: $FENGARDE_API_KEY" http://localhost:8080/api/inventory/assets
   ```
   Expect the login to succeed (200) and the assets you had before the upgrade
   to be listed. On the live run the restored users returned 200 and WS-6
   `/assets` with its key returned the restored assets. Omit `X-Api-Key` if
   you run without `FENGARDE_API_KEY`. Delete `jar.txt` afterwards.

   `--dest` is a staging ROOT, not your configured paths. Files land under
   it by archive folder and the tool prints the absolute `landed` paths:

   | archive path | put it back at |
   |---|---|
   | `rbac/<file>` | `$FENGARDE_RBAC_DB` (inside the `ws3-indexer-data` volume) |
   | `keystore/<file>` | `$INVENTORY_KEYSTORE_DB`, or `$INVENTORY_DB` when that is unset (inside `inventory-data`) |
   | `inventory/<file>` | `$INVENTORY_DB` when it differs from the keystore file |
   | `ws3/<file>` | `$FENGARDE_AUDIT_LOG` |
   | `ws1-spool/<n>/<file>` | the matching `*_SPOOL_PATH` |
   | `plugin-rules/<n>-<dir>/...` | the matching `FENGARDE_PLUGIN_RULE_DIRS` entry |
   | `contracts/...` | `./contracts/` in the checkout |

   Copy them into the volumes with the reverse of the extraction commands,
   **and fix ownership in the same container**. `restore.py` writes owner-only
   (`0600`) files; copied in as root they stay root-owned `0600` and the
   services (which run as `USER app`, uid 10001) cannot read them. Per volume
   (uid:gid as in `infra/docker-compose.yml`'s init containers):

   | volume | owner after copy |
   |---|---|
   | `ws3-indexer-data` (rbac, audit log) | `10001:10001` |
   | `inventory-data` (inventory/keystore DB) | `10001:10001` |
   | `ws1-spool` (spool + `.dead`) | `10001:999` |

   ```sh
   # example: RBAC DB + audit log into ws3-indexer-data; repeat per volume
   # (real volume names: step 2 of the upgrade procedure)
   docker run --rm -v <project>_ws3-indexer-data:/dst -v "$PWD/restored/rbac":/src:ro alpine        sh -c 'cp /src/rbac.sqlite /dst/ && chown 10001:10001 /dst/rbac.sqlite && chmod 600 /dst/rbac.sqlite'
   ```
   Verify a service-uid read works before starting the stack:
   `docker run --rm --user 10001:10001 -v <project>_ws3-indexer-data:/d alpine cat /d/rbac.sqlite >/dev/null`.
   (Tested with a throwaway volume: a plain root `cp` of a `0600` file fails
   that read with "Permission denied"; the command above succeeds. Both live runs,
   Windows and Linux, re-injected with this same chown and the service uid read it.)

   A stale `-wal`/`-shm`/`-journal` beside an SQLite file
   replays post-backup rows into the restored DB (reproduced). `restore.py
   --force` only removes such sidecars **under `--dest`** (the staging dir,
   which normally has none); the real risk is in the **volume**, and
   `restore.py` cannot reach it. Delete those sidecars in the volume yourself
   before copying the DB in, e.g.
   `docker run --rm -v <volume>:/dst alpine sh -c 'rm -f /dst/<db>-wal /dst/<db>-shm /dst/<db>-journal'`.

   `restore.py` verifies every file's sha256 against the archive manifest
   BEFORE writing anything (the manifest is inside the same archive, so this
   detects corruption/truncation, **not** deliberate tampering: keep the archive
   somewhere trusted or sign it separately), refuses overwrites (including leftover SQLite
   sidecars) without `--force`, and rejects path-traversal/symlink-escape
   members (regression-tested in `tools/test_backup_restore.py`). Each file is
   written to a temp name and renamed into place with owner-only permissions.

## Honest scope

The archive covers, when you configure them: RBAC DB, WS-6 inventory/keystore
SQLite, WS-3 audit log, WS-1 spool files (plus each spool's `.dead`
dead-letter sidecar), plugin rule-pack directories and `contracts/`. Every
manifest records the release it was taken on (`fengarde_release`, from
`git describe`). It does **not** cover:

- **OpenSearch** events/alerts/reports: use OpenSearch's own snapshot
  repository (https://opensearch.org/docs/latest/tuning-your-cluster/availability-and-recovery/snapshots/).
- **Redis** bus streams, detection-window and entity state: use Redis RDB/AOF.
- **The evidence sealer's log and key** (volumes `seal-log`, `seal-key`): copy the
  volumes yourself, with `ws10-sealer` stopped.
- **`FENGARDE_GEOIP_PATH`** operator GeoIP map: copy it yourself.
- Docker volumes themselves: extraction/re-injection is manual (above; run once on Windows Docker Desktop, single stack; on Linux for the WS-3 and WS-6 volumes on the base file and for `seal-log`; not on HA).
- Spool files that do not exist yet (they are created on first shed).

Consistency: SQLite stores are snapshotted with SQLite's backup API; the
audit log is copied while holding its own `.lock`; spool files and plugin
rule dirs are plain copies, so stop the collectors first.

What is proven: `tools/test_backup_restore.py` (real SQLite + JSONL files,
mutate-then-restore, WAL-sidecar, lock, `%`-in-path and env-default
regressions, malformed-archive and Windows-path guards), and two recorded hand
runs against a live single stack (Windows Docker Desktop 2026-11-19, Linux
2026-12-24). What is not: the HA profile, a spool file, and any automated run of
the volume steps. The `0600`
permission check runs on POSIX only (CI's Linux runner; skipped on Windows,
where `chmod` only toggles read-only).
