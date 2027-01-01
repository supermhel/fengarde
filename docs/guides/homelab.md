# Homelab deployment (WP-2.1)

A persistent, single-site FENGARDE install: collect everything from your own machines now, look at it later. This is the
compose override `infra/docker-compose.homelab.yml` layered on `infra/docker-compose.yml`. It changes only what a long-lived
home install needs (named volumes, loopback ports, memory ceilings, restart policy, no demo data). It is not HA and not
multi-tenant, and it does not add TLS (see [deployment.md](deployment.md)).

**Collect now, label later.** That is the owner's decision for this install: ingest first, tag/label the data afterwards.
The labelling tool (WP-2.2, `tools/alert_labeller.py`) works on exported **alerts**, see [labelling.md](labelling.md);
nothing here lets you mark events as benign or malicious.

## Start, stop

Prerequisites: Docker Engine / Docker Desktop with a Compose recent enough for the `!override` tag (tested with Compose v5.1.4 only.
From the source history, checked 2026-11-07: the `!override` tag first appears in compose-go v2.0.0-rc.3 (`loader/reset.go`; rc.2 has no mention) and Docker Compose v2.24.4 is the first release that pins rc.3 (v2.24.3 pins rc.2), so use **v2.24.4 or newer**. That is inferred from two files in the source, not tested on an older Compose, and the release notes do not state it). Memory: the container limits in the override add up to **9.8 GiB**
(`test_homelab_compose.py` keeps this number honest). That is a ceiling, not a reservation. Measured idle total of the whole
stack on a throwaway run (2026-11-06, `docker stats --no-stream`, no data ingested): about **2.0 GiB**, of which OpenSearch
1.6 GiB, OpenSearch Dashboards 0.17 GiB, each Python service 10-30 MiB, Redis 6 MiB. The evidence sealer (`ws10-sealer`,
256 MiB) is on here, as in the base file: WS-3 feeds it one leaf per stored event or alert version (ADR-013 WP-3; an
event's normalized and scored copies are two). It keeps its tree and checkpoints on disk, and keeps about 20 MiB
per tenant in memory for its dedupe window. **Until pull request 432 (2026-12-29) its memory grew under load**, because data of finished
checkpoints stayed until Python's full garbage collection. In a test under this 256 MiB limit it survived the leaves of about 14 hours at about 10 events/s, but at
about 100 events/s the kernel killed it after the leaves of 15 to 23 minutes (`benchmark/loadtest.md` section 11h). The live service was not killed in 25 minutes at 300 events/s, but had filled 242 MB of the limit.
That data is freed at once now: without Docker, after 1 million leaves the process held 78 MB of its own instead of 412 (section 11l). Neither test was repeated since, so watch the sealer if this profile is to take such a rate. **One checkpoint covers at most
10,000 leaves**, so a large backlog is signed in steps and no longer fills the limit: 2 million waiting leaves went through in 256 MiB with at most 121 MB of the process's own memory
(one run, 2026-12-30, `benchmark/raw/sealer-checkpoint-limit-2026-12-30`). **If an older version signed a large backlog in one checkpoint, every full check still needs far more:** up to 3.2 GiB were
seen (Redis memory cap, below). What also grows is the `seal-log` volume, roughly 550 to 900 bytes per leaf as measured
at 100,000 leaves (about 1 GB a day or more at 10 events/s **[estimate]**), and the time it needs to vouch after a start:
it takes leaves at once, but signs no checkpoint until a background verify has re-read every leaf and recomputed the
per-document map, about 240 s of CPU per million leaves at 100,000 leaves on a development laptop, more for a larger log
(at 10 events/s about 3.5 hours after a month and at least 1.75 days after a year **[estimate]**; `docs/guides/sizing.md`,
"Sealing"); `/metrics` shows the progress. Only tenants on the
allow-list get a log (`default` plus `TENANT_ID` unless you list others, INTERFACE.md); about 10 active tenants
fill its 256 MiB limit (the dedupe window); raise the limit for more. `/metrics` on port 8010 reports `leaves_total`. `WS3_SEAL_LEAVES=0` turns sealing off. Give Docker at least 4 GiB for an idle
box, 8 GiB or more if you will ingest real traffic (not measured under load). OpenSearch's heap
(`FENGARDE_HOMELAB_OS_HEAP`, default 1g) must stay at or below half of its container limit
(`FENGARDE_HOMELAB_OS_MEM_LIMIT`, default 3g): raise the limit when you raise the heap. Compose cannot check that; the
test only checks the defaults. On Linux/WSL2 the kernel
setting `vm.max_map_count` must be >= 262144 or OpenSearch will not boot (`infra/preflight.sh` checks this and the free ports;
it is a POSIX script and fails on native Windows shells).

```sh
# once: create infra/.env (git-ignored). The ingest token is REQUIRED, the others are strongly recommended.
# The guard matters: `>` truncates, and a second run would rotate the token and API key (every shipper then
# gets 401) and wipe LAN-bind settings you added later.
if [ -e infra/.env ]; then echo "infra/.env exists: leaving it alone"; else
  ( umask 077; printf 'FENGARDE_INGEST_TOKEN=%s\nFENGARDE_API_KEY=%s\n' \
    "$(openssl rand -hex 24)" "$(openssl rand -hex 24)" > infra/.env )
fi
# one Redis password per service (adds what is missing; run again, it changes nothing)
python tools/hardened_env.py --redis-users infra/.env

# start (builds the images the first time)
docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml up -d --build

# stop, keep all data
docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml stop
# remove containers, keep all data (volumes survive `down`)
docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml down
```

**Once, after the first start: give WS-3 the sealing key.** Until then the evidence API says `unverified` where it could
say `sealed`, because it cannot check who signed the checkpoints. Sealing itself runs without this step. Print the public
key, put it into `infra/.env`, and recreate the one container:

```sh
docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml logs ws10-seal-keygen   # copy the value after public_key=
echo 'WS3_SEAL_TRUSTED_KEYS=<the 64 hex characters>' >> infra/.env
docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml up -d ws3-indexer
```

It is a public key, not a secret. Keep a copy away from this host: `fengarde-verify --trusted-key` needs it to check an
exported package, and a copy someone can change on the same host proves less. Before you ever change the signing key, add
the new public key to this line first ([hardened-profile.md](hardened-profile.md)). These commands were not run on a live
stack for this guide.

Avoid `make down` on this install. It runs `down -v` against the **base file only**. Tested on a minimal two-file project
with the same layout (not on the full stack): that command removes the project's containers and network, but does **not**
delete volumes the override renamed, so the `<prefix>-*` data survives it. What it would delete are the base file's own
volumes (`infra_*`), which is your pre-migration copy if you came from the base stack (next section). Use the `down` above,
and `down -v` with both files only to wipe. Containers have fixed names (`siem-bus`, `siem-store`, ...), so only one FENGARDE
stack can exist per Docker host. Dashboard: `http://127.0.0.1:8080`.

A very first start on a slow or busy host can fail with `container ... is unhealthy` because OpenSearch needs longer than the
base healthcheck allows (seen on a loaded 8-core Docker Desktop VM while another OpenSearch ran). The containers keep running;
run the same `up -d` again once OpenSearch reports healthy.
Containers restart on boot and on crash (`unless-stopped`) once Docker itself starts.

## Coming from the base stack (volume migration)

If you already ran `docker compose -f infra/docker-compose.yml up` (or `make up`), your data is in the base file's volumes,
named `<project>_<volume>` where the project defaults to the compose directory name, i.e. `infra_os-data` and so on (check
with `docker volume ls`). The override uses different volumes, so starting it as-is starts **empty** and leaves the old data
where it was. The prefix variable cannot point at the old names (the volumes are also renamed, `os-data` -> `opensearch`).
Copy them across once, with the old stack stopped (not `down -v`) and before the first homelab start:

```sh
docker compose -f infra/docker-compose.yml stop        # NOT down -v; keeps the old volumes
export MSYS_NO_PATHCONV=1                              # Git Bash on Windows only (see Backup)
OLD=infra                                              # base project name
PREFIX=fengarde-homelab                                # your FENGARDE_HOMELAB_VOL_PREFIX
for pair in os-data:opensearch redis-data:redis ws3-indexer-data:ws3-data \
            tenants-config:tenants inventory-data:inventory ws1-spool:ws1-spool \
            seal-log:seal-log seal-key:seal-key; do
  old="${OLD}_${pair%%:*}"; new="${PREFIX}-${pair##*:}"
  docker volume inspect "$old" >/dev/null 2>&1 || { echo "skip $old: not found"; continue; }
  [ -z "$(docker ps -q --filter volume="$old")" ] || { echo "NOT copied, a running container uses it: $old"; continue; }
  docker run --rm -v "$old":/from:ro -v "$new":/to busybox:1.36 \
    sh -c '[ -z "$(ls -A /to)" ] || { echo "refusing: target not empty"; exit 1; }; cp -a /from/. /to/' \
    && echo "copied $old -> $new" || echo "NOT copied: $old"
done
```

Start the homelab stack only when all eight lines say `copied` (`skip` is right only for a volume that your old install never
had; the two `seal-*` volumes come with the evidence sealer). A volume that is missing at the first start is created empty,
and this loop then refuses it.

**`seal-log` and `seal-key` belong together, and with the OpenSearch data.** They are the evidence sealer's log and its signing
key. Without them the homelab stack makes a new key and an empty log, without an error: everything from before the move then
reads `unsealed`, and `fengarde-verify` with a trusted key fails its evidence packages. **If you moved with an earlier version
of this guide, that is what happened:** it left these two volumes out. Then keep the old `infra_seal-log` and `infra_seal-key`:
they are the only log and key of that time, and nothing here merges them into the new log. Packages that you exported before
the move still verify, with the old public key.

If the old install is from before the signed tail, WS-10 asks for its one-time command after the move
(`services/ws10-sealer/INTERFACE.md`, "Upgrading a store from before the signed tail", with the homelab compose files).

`cp -a` keeps ownership, modes and timestamps (OpenSearch needs uid 1000); the guard refuses to copy into a volume that
already holds data, so a rerun cannot mix two datasets. Tested on throwaway volumes with a nested tree, a dotfile, a symlink,
uid 1000 files and a 640 mode: the copy matched the source by owner, mode and md5, and a second run was refused. On 2026-12-24
the loop moved a real, small stack (Linux, 738 sealed leaves): OpenSearch started on the copy, the sealer went on with the same
key and verified all 738 leaves, and the evidence of the old incidents read as before
([report](../reports/sealer-upgrade-live-2026-12-24.md), section 7). Compose accepts a pre-created volume under the new name
(tested). Keep the old `infra_*` volumes until the homelab stack has shown your history and `fengarde-verify` says the same
about an old incident's evidence package as before the move; delete them yourself afterwards. The old `infra_seal-key` is a
second copy of the private key.

## Where data lives

Volumes have fixed names, independent of the checkout directory or compose project name. Change the prefix with
`FENGARDE_HOMELAB_VOL_PREFIX` (default `fengarde-homelab`) *before* the first start; changing it later points the stack at new,
empty volumes.

| Volume (`<prefix>-...`) | Holds | Loss means |
|---|---|---|
| `opensearch` | events, alerts, incidents, reports (the actual dataset) | all collected history |
| `redis` | the bus (AOF): events in flight between services | unprocessed backlog only |
| `ws3-data` | audit log, optional RBAC sqlite | audit trail / users |
| `tenants` | per-tenant rule on/off files written by the console | rule toggles |
| `inventory` | WS-6 device inventory | discovered assets |
| `ws1-spool` | syslog and HTTP ingest spools (enabled by this override), 64 MiB each: a line that no longer fits is lost and counted | events buffered while the bus was down |
| `seal-log` | the evidence sealer's log: hashes and signed checkpoints | the proof for everything sealed so far; evidence packages exported later no longer verify |
| `seal-key` | the sealer's private signing key | the sealer cannot go on with its log; whoever **has** the key can sign checkpoints |

## Ports and LAN exposure

Everything is published to **loopback only** by default, including syslog UDP 5514 (the base file publishes that one on all
interfaces; this override narrows it).

| Port | What | Default | Opt in to the LAN |
|---|---|---|---|
| 5514/udp, 5515/tcp | syslog (plaintext, **unauthenticated**) | `127.0.0.1` | `FENGARDE_SYSLOG_BIND=<host LAN ip>` |
| 8554/tcp | HTTP `POST /v1/ingest` (bearer token, plaintext) | `127.0.0.1` | `FENGARDE_HTTP_INGEST_BIND=<host LAN ip>` |
| 8080 | dashboard | `127.0.0.1` | not in this override; see [deployment.md](deployment.md) |
| 6379, 9200, 5601, 8000 | Redis, OpenSearch, Dashboards, inventory API | `127.0.0.1` | leave closed |

To let other machines send, put the variable in `infra/.env` (use the host's LAN address; `0.0.0.0` means every interface) and
re-run `up -d`:

```sh
echo 'FENGARDE_SYSLOG_BIND=192.168.1.10' >> infra/.env
echo 'FENGARDE_HTTP_INGEST_BIND=192.168.1.10' >> infra/.env
```

Anyone who can reach 5514/5515 can inject log lines (no authentication, no TLS), and the HTTP token travels in cleartext.
`FENGARDE_SYSLOG_BIND` moves **both** 5514/udp and 5515/tcp together; there is no per-protocol switch, so exposing only TCP
needs a compose edit or a firewall rule on 5514/udp. Binding to the host's LAN address (not `0.0.0.0`) is the first control.

Firewall caveat, **documented Docker behaviour, not tested here**: ports published by Docker are forwarded by Docker's own
iptables rules and skip the host's `ufw`/`firewalld` INPUT rules, so a `ufw deny 5514` can silently do nothing. Docker's
documented place for your own filtering is the `DOCKER-USER` chain. On Windows hosts the equivalent is Windows Defender
Firewall inbound rules for Docker Desktop (also untested here). Either way, verify from another machine that the port is
closed to addresses you did not allow. The listeners are on 5514/5515, not 514; point devices at those ports. RFC 6587 framing is `newline` by default; senders
that use octet-counting (rsyslog `omfwd` with `TCP_Framing="octet-counted"`) need `SYSLOG_TCP_FRAMING=octet-counting` set on
`ws1-collectors`, which then applies to every TCP sender.

## A second copy of the sealer's records (optional)

If you back up the `seal-log` volume, or the drive under it could be put back to an earlier state, the evidence sealer can
keep its newest signed records a second time on another drive and refuse a store that went back (ADR-013 Amendment 4; off by
default; it does not stop somebody with root on the host). Mount a second drive, make a directory on it for uid 10001 with
mode 0700, set `SEAL_COPY_HOST_DIR` to it, and add `-f infra/docker-compose.seal-copy.yml` as the last file to **every** compose
command. Then follow "Turn it on" in `services/ws10-sealer/INTERFACE.md`: the sealer does not start until
`--copy set-up --yes` has run once. **Never put that directory into the backup job that saves `seal-log`.** Run on a live
stack with this override on 2026-12-25, with the copy on a file system of its own but not on a second drive
([report](../reports/second-copy-live-2026-12-25.md)).

**Stop the sealer before you unplug the drive** (`docker compose stop ws10-sealer`, then `umount`): while it runs, `umount`
succeeds, but the container goes on using the drive, and `/health` goes on saying `ok`.

If the second drive fails while the sealer runs, sealing goes on, and `/health` on port 8010 says `copy: behind`
(when it writes the next record; an idle sealer does not notice). Once the drive is mounted again, run
`docker compose restart ws10-sealer`: a drive that was lost comes back as a new mount, which a running container does not see.
If the sealer is started while the drive is missing, it refuses to start, and Redis fills up (below): mount the drive first. If
the directory itself is gone with the drive, `docker compose up` fails with `bind source path does not exist`, and from a
stopped stack no other service starts either. **After a reboot without the drive** the other services run, the sealer is
`Exited (127)`, and Docker does not start it when the drive is back: mount it, then `docker compose up -d`. If Redis is full by then,
see the end of the next section.

## Redis memory cap

Redis (the bus) runs with `--maxmemory 768mb --maxmemory-policy noeviction` inside its 1 GiB container limit (the override
repeats the base command's flags: AOF and optional password). Without a cap, a stalled consumer would keep streams growing
until the container is OOM-killed. With it, Redis stays up and **refuses writes that would exceed the cap**.

Tested on a throwaway Redis started from this override, filled with 100 KB stream entries: at the cap `XADD` returned
`OOM command not allowed when used memory > 'maxmemory'` (1993 of 9000 attempts refused, memory stopped at 767.9 MiB),
`XREADGROUP`, `XACK` and `XTRIM` still worked, trimming freed the memory (12 MiB), and writes succeeded again. The container
was not killed. What the services do on that error was run for syslog (below); for HTTP it is from reading the code, **not
run**: ws1's syslog and HTTP paths treat any bus write error like an outage (spool the line if a spool is on, else count it dropped / answer HTTP 503 so the shipper
retries); downstream services leave the message unacked, retry every 30 s at most, and count no redelivery for it. The cap is a
safety net, not capacity planning: if you hit it, find the stalled consumer (`docker compose ... logs`) and put that right
first; raising the limit alone only buys time (when a full Redis needs it for the catch-up: end of this section). One such
consumer is an evidence sealer that refuses to start (`docker compose ... logs ws10-sealer`, `refusing to start:`): its small
leaf messages for every stored event wait on the bus (about 2.4 of them and 0.7 KB for each short event; the events themselves
are still trimmed), so act on it at once. Caveat found while testing: one large Lua script can overshoot `maxmemory` (Redis
checks before a script starts); FENGARDE's scripts are small.

**When OpenSearch is down**, events and alerts wait in Redis until it is back, so the cap decides how long that can last. Each
event waits twice (normalized and scored). The columns are the JSON of both copies together: 1.7 KB is a syslog line with about
245 characters of text, 4 KB one with about 1,400. Redis needs 1.9 KB and 4.5 KB for them, and 8 % of the cap stay free for the way
out. The 50 per second row was measured on a running homelab stack, the other two are calculated from the same runs
([report](../reports/redis-full-recovery-2026-12-25-cloud.md)); events that raise alerts need more:

| Events per second | 1.7 KB per event | 4 KB per event |
|---|---|---|
| 1 | 4.5 days | 1.9 days |
| 5 | 21 hours | 9.1 hours |
| 50 | 2.1 hours | 54 minutes |

After that Redis takes no new lines, the services before the indexer wait as well, and ws1 writes new lines to its spools (on in
this profile, 64 MiB each: about 128,000 of the short lines, 40,000 of the long ones). Lines that no longer fit there are lost
and counted for syslog (`events_dropped` on ws1's `/metrics`; in twelve runs exactly the lines counted there were missing
afterwards, no others); HTTP senders get a 503 (not run). You see
the outage on `ws3-indexer`: `/ready` answers 503, `/metrics` shows `<topic>.waiting_s`, and the log has an error line every
minute.

**When OpenSearch refuses only some messages** (an index that is read-only, for example), the others are stored, but Redis
keeps everything that came after the oldest refused one. A single log line with an old date can cause that. So such a message
goes to the dead letters after 30 to 60 minutes in which others got through, if those were more than are waiting.

**Plan for about three hours of room, not one.** While OpenSearch catches up after an outage or a busy hour, older messages
still get through first and a refused one waits longer: 1 to 2.3 hours around a busy hour in our simulations, and up to 3.2
hours after a two-hour outage (outage included). These are examples, not limits. At 50 events per second the table gives about 1 to
2.1 hours, so Redis can be full before such a message is given up; at 5 per second or less there is room. If your row is
shorter than three hours, unblock the index soon after `/metrics` shows `<topic>.waiting_s` rising, or send fewer events. A
lower `BUS_REFUSED_MAX_WAIT_HOURS` (default 1) gives up sooner, but does not shorten an outage or the catch-up; a higher one
leaves you more time to unblock the index and needs more memory. Two cases have no end at all: if more arrives than OpenSearch
takes for good, the pile itself grows and refused messages may stay in it, and when nothing else gets through, refused
messages stay. From the dead letters, `tools/dlq_peek.py --requeue` brings the messages back once the index takes writes.

The same variable sets the wait for the evidence sealer (`ws10-sealer`), when it cannot use the log of one tenant. Dead letters
stay in Redis until you put them back, without a limit of their own, so they take room too.

**If Redis is full when OpenSearch comes back, leave it alone: it gets going again by itself.** New lines are taken only until
Redis is 92 % full. The rest is kept for the services nearer to OpenSearch, because the indexer has to write a small sealing
record to Redis before it may release a message; and while Redis is nearly full, what is done with is cleaned up every 5
seconds. In five runs with nobody helping, three of them with a full spool, everything was stored after 4 to 12 minutes, and after
a long stop of `ws4-detection` or `ws10-sealer` instead of OpenSearch it took 13 and 15 ([report](../reports/redis-full-recovery-2026-12-25-cloud.md)).

**Help is needed only if nothing moves**: the lag of `cg-index` (command below) has not become smaller for ten minutes. That can
happen when you updated from a version without this while Redis was already full, or when a service logs that its Redis
user may not run `INFO`. A higher limit alone was not enough in the older version, because the
services before the indexer used up the new room within a minute. So stop those two services, give
Redis more room inside the 1 GiB of the container, and let `ws3-indexer` clean up every 5 seconds instead of every 5 minutes.
Leave ws1 running, it keeps taking lines; what does not fit into Redis goes to its spools (64 MiB each), and lines that no longer
fit there are lost and counted. Save this as `catch-up.yml`:

```yaml
services:
  ws3-indexer:
    environment: ["STREAM_REAP_INTERVAL_S=5"]
```

```sh
docker compose <your -f files> stop ws2-normalization ws4-detection
docker compose <your -f files> exec redis sh -c 'redis-cli --user admin -a "$REDIS_PASSWORD" CONFIG SET maxmemory 900mb'
docker compose <your -f files> -f catch-up.yml up -d --no-deps ws3-indexer
```

Type the `sh -c '...'` with its single quotes: the password is in `infra/.env` and in the container, not in your own shell. Without
a password the same line works; `redis-cli` then only prints a warning about `AUTH`.

Now look at these two again and again until both are done:

```sh
docker compose <your -f files> exec redis sh -c 'redis-cli --user admin -a "$REDIS_PASSWORD" XINFO GROUPS normalized.events'
docker compose <your -f files> exec redis sh -c 'redis-cli --user admin -a "$REDIS_PASSWORD" XINFO GROUPS scored.events'
```

**Only when both show lag 0 and pending 0** for `cg-index`, start the two services again, put the clean-up back to normal and look at
the memory:

```sh
docker compose <your -f files> start ws2-normalization ws4-detection
docker compose <your -f files> up -d --no-deps ws3-indexer
docker compose <your -f files> exec redis sh -c 'redis-cli --user admin -a "$REDIS_PASSWORD" INFO memory' | grep used_memory_human
```

**Only when `used_memory_human` is well below 768M** (otherwise Redis refuses writes again at once), put the limit back:

```sh
docker compose <your -f files> exec redis sh -c 'redis-cli --user admin -a "$REDIS_PASSWORD" CONFIG SET maxmemory 768mb'
```

Run twice on 2026-12-25 with Redis full and the version of that day ([report](../reports/live-claims-2026-12-25-cloud.md), "Getting out of a full Redis"): with an almost empty
spool, all steps, done after 5.5 minutes; with a full syslog
spool, without the last step, done after 9. Every line ws1 had taken was in OpenSearch afterwards. A restart of the Redis
container also brings the 768 MB back.

**If Redis is full because the evidence sealer stood still** (its second copy was missing, for example), it also
gets going again by itself since the intake stops at 92 %: after a stop of 29 minutes with Redis and the spool full, 2.8 million waiting
messages for the sealer were worked off in 15 minutes with the memory limits of this profile (one run on 2027-01-01, on a new log). Only if
nothing moves, for example after an update from an older version, mounting the copy is not enough: the sealer starts, but cannot
write its receipts. Then use the same steps, with these differences:

- **Give the sealer 4 GiB of memory before it starts again**, unless its log is new since a checkpoint covers at most 10,000
  leaves. A log from before can hold one very large checkpoint, and then the 256 MiB of this
  profile are too little. With the limit, 2 million messages were worked off and signed in 256 MiB, with a restart in
  between (one run on 2026-12-30, sealer only, not this whole recipe). Add this to `catch-up.yml` and name both services in the `up` command
  (`up -d --no-deps ws10-sealer ws3-indexer`). The host, or Docker Desktop's virtual machine, needs 4 GiB free for it:

  ```yaml
    ws10-sealer:
      mem_limit: 4g
  ```

- **Watch another line:** the catch-up is done when this shows lag 0 and pending 0. With the 5 seconds it falls steadily; with the usual 5 minutes
  it falls in steps and stands still in between, because the messages the sealer has finished only make room when they are cleaned up.

  ```sh
  docker compose <your -f files> exec redis sh -c 'redis-cli --user admin -a "$REDIS_PASSWORD" XINFO GROUPS seal.leaves'
  ```

- **Then look at the sealer's log.** After a start it signs again only when it says `every log verified in full`; "sealer started" again and
  again means that it is being restarted:

  ```sh
  docker compose <your -f files> logs ws10-sealer | grep -E "sealer started|every log verified in full" | tail -5
  ```

- **Leave the sealer its 4 GiB afterwards:** move those lines from `catch-up.yml` into an override file of your own that you always
  use. At every start and once a day the sealer checks its whole log again, and after a large backlog that check needs the memory
  too. Since pull request 432 it needs the memory of its largest checkpoint, no longer of all of them; how much that is after such a backlog
  was not measured (1 million leaves in one checkpoint took up to 1.3 GB), so keep the 4 GiB. Start the other services with the normal settings as above.
- **Do not count on stopping the senders instead.** It only helps while there is something left to clean up; if there is not, nothing
  moves (not run; this follows from how the clean-up works).

Seen on 2026-12-25 on a cloud machine ([report](../reports/second-copy-live-2026-12-25.md), section 14). Redis was filled with 3.0 million made-up
messages for the sealer, with no stored document behind them, while about 60 events per second came in. Only one run had all the steps,
with 1 GiB for the sealer: all messages were through after 11 minutes, but 1 GiB was just too little. Started again with 4 GiB on the same log, the
sealer had checked it after 4 minutes, used up to 3.2 GiB for that, and signed again. The whole recipe with 4 GiB from the start was not run.
All of this was before pull request 432, which frees a finished checkpoint's memory at once; it was not repeated since.

## Retention

There is **no environment variable for retention**. Retention is the OpenSearch ISM policies in
`contracts/opensearch-mappings/ism-*.json`, installed by the `provision` service at start (`infra/provision.sh`) and attached
automatically by index-name pattern:

| Index pattern | Policy | Deleted after |
|---|---|---|
| `events-common-*` (everything this install sends lands here) | `events-common-90d` | 90 days |
| `events-dc-*` | `events-90d` | 90 days |
| `events-bank-*` | `events-400d-pci` | 400 days |
| `alerts-*`, `incidents-*`, `incident-members-*`, `reports-*` | `*-365d` | 365 days |
| `entities-*.*.*`, `incident-graphs-*.*.*` | `*-365d` | 365 days (records still updated are moved first, see [sizing.md](sizing.md)) |
| `seal-checkpoints-*`, `seal-receipts-*` (evidence sealing) | `seal-400d` | 400 days |

ISM attaches a policy when an index is **created**, so an index created before `provision` finished would never expire. The
base file therefore makes `ws3-indexer` (the only service that creates indexes) wait for `provision` to exit successfully
(`depends_on: provision: condition: service_completed_successfully`; `provision` is one-shot and exits 0 when done). Until
v0.13.0 only this override did so. Observed on
a throwaway stack: provision finished 09:37:21.48, ws3-indexer started 09:37:22.71, and the `reports-*` index it created was
managed by `reports-365d`. If `provision` fails, `ws3-indexer` does not start: read `docker compose ... logs provision`.
Indexes created by a base-stack start with v0.13.0 or older can predate the policies; check with
`curl localhost:9200/_plugins/_ism/explain/<index>`.

Seen in the walkthrough below: a new `events-common-YYYY.MM.DD` index was managed by `events-common-90d` right away. To
change it, edit `min_index_age` in the matching JSON file and run
`docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml run --rm provision`. This applies to indices
created **afterwards**. Existing ones keep the old age until you move them with one call per family, for example:

```sh
curl -X POST 'localhost:9200/_plugins/_ism/change_policy/events-common-*' \
     -H 'Content-Type: application/json' -d '{"policy_id":"events-common-90d"}'
```

**Shortening an age this way deletes every index older than the new age**, at one of the next checks (OpenSearch checks every
5 minutes by default, and a deletion takes several checks). Verified on 2026-12-24 on the base stack with all ages cut to
5 minutes **and the check interval cut to 1 minute for the test** (`plugins.index_state_management.job_interval`): new
indices of all ten families were deleted, the older ones only after this call
(`docs/reports/live-checks-2026-12-24-correlation-cloud.md` section 3). The real ages of 90, 365 and 400 days were not waited
for. Redis is not trimmed by age; it
only drops entries every consumer has acknowledged. OpenSearch protects its own disk with the standard allocation watermarks;
this repo adds no disk guard for it (`docs/guides/ops-lifecycle.md`).

## Sending your sources

Recipes (config, parser, what each does and does not cover) live in `docs/guides/shipping/`. Transport details: [ingest-http.md](ingest-http.md), [syslog-tcp.md](syslog-tcp.md),
[input-adapters.md](input-adapters.md).

| Source | Recipe | Path |
|---|---|---|
| Windows Sysmon, Windows Security | [shipping/windows.md](shipping/windows.md) | HTTP 8554 |
| Linux sshd / auth | [shipping/linux-auth.md](shipping/linux-auth.md) | HTTP 8554 or syslog TCP 5515 |
| Docker containers | [shipping/docker.md](shipping/docker.md) | HTTP 8554 or syslog TCP 5515 |
| dnsmasq / Pi-hole | [shipping/dnsmasq-pihole.md](shipping/dnsmasq-pihole.md) | syslog TCP 5515 |
| n8n | [shipping/n8n.md](shipping/n8n.md) | HTTP 8554, `source_type=n8n_audit` |
| OPNsense / pfSense / Proxmox | [shipping/network-gear.md](shipping/network-gear.md) | syslog TCP 5515 |

Notes learned while testing this profile:

- HTTP `200 {"accepted":1}` means ws1 put the record on the bus, **not** that it was parsed. ws2 dead-letters records the
  parser rejects (a bare `EventID 4625` record was accepted and then dead-lettered; check
  `docker compose ... logs ws2-normalization | grep deadlettered`).
- Windows Security **4625** is owned by a different parser than `windows_eventlog`; see the recipe for which events are covered.
- OPNsense/pfSense `filterlog` has no firewall parser: it arrives as `generic_syslog`.

## Backup and wipe

Cold backup of the dataset (stop the stack first so OpenSearch is not mid-write). Volume names are
`<prefix>-<name>`; use your `FENGARDE_HOMELAB_VOL_PREFIX`.

```sh
export MSYS_NO_PATHCONV=1   # Git Bash on Windows only; see below
PREFIX=fengarde-homelab
STAMP=$(date +%Y%m%d-%H%M%S)
KEYDIR="$HOME/fengarde-key-backup"   # the private signing key: not beside the log, not in the checkout
docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml stop
mkdir -p backups "$KEYDIR"
for v in opensearch redis ws3-data tenants inventory ws1-spool seal-log seal-key; do
  docker volume inspect "$PREFIX-$v" >/dev/null 2>&1 || { echo "skip $PREFIX-$v: not found"; continue; }
  [ -z "$(docker ps -q --filter volume="$PREFIX-$v")" ] || { echo "NOT saved, a running container uses it: $v"; continue; }
  dir="$PWD/backups"; mask=022
  if [ "$v" = seal-key ]; then dir="$KEYDIR"; mask=077; fi
  docker run --rm -v "$PREFIX-$v":/src:ro -v "$dir":/dst busybox:1.36 \
    sh -c "umask $mask; tar czf /dst/$v-$STAMP.tgz -C /src ." && echo "saved $dir/$v-$STAMP.tgz" || echo "NOT saved: $v"
done
docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml start
```

`opensearch` holds the dataset. `seal-log` and `seal-key` are what proves it: without them the restored data is there, but its
evidence no longer verifies. The others are optional. The archives with the same stamp are one set; restore them together (a
sealing log that is older than the data does not know what was sealed after it). **The key archive is a secret:** store it
apart from the others, because whoever has both the log and the key can write a changed log that verifies. On Linux it belongs
to root, mode 0600. **Git Bash on Windows rewrites `/dst/...` into `C:/Program Files/Git/dst/...`**; tested here with the
earlier version of this loop, which had no `seal-*` volumes: without `MSYS_NO_PATHCONV=1` the backup fails with `tar: can't open
'C:/Program Files/Git/dst/...'`, with it the archive is written. (PowerShell and WSL not tested.)

Restore a set into new, empty volumes with the stack down (the guard refuses a non-empty target):

```sh
export MSYS_NO_PATHCONV=1   # Git Bash on Windows only
PREFIX=fengarde-homelab
STAMP=YYYYMMDD-HHMMSS       # the set to restore
KEYDIR="$HOME/fengarde-key-backup"
docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml down
for v in opensearch redis ws3-data tenants inventory ws1-spool seal-log seal-key; do
  dir="$PWD/backups"; if [ "$v" = seal-key ]; then dir="$KEYDIR"; fi
  docker run --rm -v "$PREFIX-$v":/dst -v "$dir":/src:ro busybox:1.36 sh -c "
    [ -s /src/$v-$STAMP.tgz ] || { echo 'refusing: no archive $v-$STAMP.tgz (wrong directory or stamp?)'; exit 1; }
    [ -z \"\$(ls -A /dst)\" ] || { echo 'refusing: target not empty'; exit 1; }
    tar xzf /src/$v-$STAMP.tgz -C /dst" && echo "restored $v" || echo "NOT restored: $v"
done
```

Start the stack only when every line says `restored`.

Restore was first run on a throwaway volume (a nested tree, dotfile, symlink, uid 1000 files, mode 640): owner, mode, md5,
symlink and file timestamps came back identical; only directory mtimes differ. On 2026-12-24 both loops were run on a real,
small stack (Linux, 884 sealed leaves, all eight volumes, everything wiped in between): OpenSearch and the sealer started, all
884 leaves verified, the old evidence read as before and new alerts were sealed. **With `seal-log` but no `seal-key`** (a lost
key archive) the sealer refuses to start (`the signature of the tail record does not verify, or its key ... is missing`) and
restarts in a loop; the other services run. **Not run:** a large dataset, Windows, a restore on another machine. Users/contracts
can also be bundled with `tools/backup.py` ([ops-lifecycle.md](ops-lifecycle.md)); OpenSearch online snapshots are not configured
by this profile.

Wipe everything (irreversible; `down` alone never does this):

```sh
docker compose -f infra/docker-compose.yml -f infra/docker-compose.homelab.yml down -v
docker volume ls -q | grep '^fengarde-homelab-'     # your prefix; what this still lists was NOT deleted
```

`down -v` removes only volumes that Compose created itself. The ones that the move or the restore above created stay, with all
data and the signing key (`Skipped Volume was not created by Docker Compose`; seen with Compose v5.8.1). Delete those by name
with `docker volume rm`.

## Known issues

- **Mock data on ws1 start.** By default `ws1-collectors` seeds 9 bundled mock raw events and 2 mock assets on every start
  (log line `seeded`); in a test run one became a fake `cisco_asa` deny (`203.0.113.5` -> `10.0.0.10:22`, country `RU`) and each
  restart added another copy. This override sets `WS1_SEED_MOCK=0` (log line `mock seed disabled`), so a homelab install gets
  none. `WS1_SEED_MOCK` is documented in [services/ws1-collectors/INTERFACE.md](../../services/ws1-collectors/INTERFACE.md); only
  `0`/`false`/`no`/`off` disable the seed, and any other unrecognised value (`n`, `f`, `disable`) keeps it on and logs a warning.
  If you ran an earlier version of this override, filter the old ones out with `src_endpoint.ip: 203.0.113.5`.
  The demo feeder (`devkit-feeder`, fake SSH brute-force burst) is disabled by this override; `--profile demo` brings it back.
- The `observability` profile (Prometheus, Grafana, GoatCounter) is untouched and not tuned for this install.

## What is NOT proven

Evidence level, honestly:

- **Ran (on 2026-11-05, Docker Desktop, 8 GiB, throwaway test stack with remapped host ports and a throwaway token):** config
  validates; all services healthy; one HTTP ingest record (`windows_eventlog` 4688) and one syslog TCP line (sshd failure) reached
  OpenSearch as OCSF events in `events-common-*`; wrong/missing token gives 401; `down` then `up` kept the data; a cold `tar`
  backup of the OpenSearch volume produced an archive. On 2026-11-06, throwaway projects: Redis cap behaviour, volume
migration, backup and restore on throwaway volumes, `ws3-indexer` starting after `provision`, `make down` volume semantics
(minimal project), idle memory of the full stack.
- **Not run:** any real shipper (Vector, Fluent Bit, Winlogbeat, rsyslog, syslog-ng) against this stack; LAN publication
  (`FENGARDE_*_BIND` was only config-validated, not tested from another machine); octet-counting framing through compose;
  restore or migration of a large OpenSearch dataset (a small one was, on 2026-12-24); Docker-published ports versus `ufw`/`firewalld`; an ISM policy edit on this profile (it was run on the base stack, see Retention) and the real retention ages; the HTTP spool draining after a bus outage (the syslog
  spool did, on 2026-12-25); `vm.max_map_count` preflight (not runnable on the Windows test host); a
  long-running soak, disk growth, and memory ceilings under real load (limits are idle-measured plus margin).
- **Unit/synthetic only:** the HTTP and TCP listeners (WP-1.1, WP-1.2) have unit tests and the synthetic runs quoted in their
  docs; nothing here is evidence against real devices. This profile enables the HTTP listener's own spool
  (`INGEST_HTTP_SPOOL_PATH`): with the bus down, HTTP records are answered 202 and sent on later; once the spool is full they are
  answered 503 and the shipper must retry (send `X-Fengarde-Idempotency-Key`).
