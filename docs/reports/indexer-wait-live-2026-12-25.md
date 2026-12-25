# The indexer waits for the setup: live run, 2026-12-25, cloud machine

Commit `ee1ef94327eb58ecbdaabe74b8c0bd11611ad8e1` makes `ws3-indexer` wait until the setup job (`provision`, on the HA
profile `provision-ha`) has succeeded, and lets that job give up with a reason. This is a try on real Compose stacks
before the merge, against `main` at `311db01e530e5d9273ec660f594cb8086b07a878`. Every start was on empty volumes unless it
says otherwise. No product file was changed. Raw output and scripts: `benchmark/raw/indexer-wait-live-2026-12-25-cloud/`.
All times UTC.

## Verdict

**The change does what it says.** In 7 of 7 fresh starts (5 base, 2 HA) the indexer started only after the setup had ended with 0,
the receipts index had the right field types, no index lacked its deletion policy, and the evidence export answered 200. On
`main` the indexer won the race in 5 of 5 plain starts (3 base, 2 HA). Every event sent while the setup had failed was stored
afterwards, once.

**The guide's way back works, but two of its sentences do not fit what a person sees** (section 4).

| | Point | Result |
|---|---|---|
| 1 | Base stack, 5 fresh starts | held, 5 of 5 |
| 2 | The same on `main`, 2 fresh starts | the old fault shows, 2 of 2, and in the start for point 5 |
| 3 | HA stack, 2 fresh starts | held, 2 of 2, and 2 of 2 in a first attempt |
| 4 | The setup fails: indexer stays stopped, reason named, way back, nothing lost | held; the guide's text on the console and on the log does not hold in every case |
| 5 | Upgrade of a running `main` stack with data | held; an index that is already wrong stays wrong for its day, as the guide says |
| 6 | Restarts | held |

## Machine

A virtual machine in a shared cloud: 4 vCPU (Intel Xeon 2.10 GHz, KVM), 15.7 GiB RAM, no swap, kernel 6.18.44, Docker 29.10.2,
Compose 5.8.1. `vm.max_map_count` was 65530 and was set to 262144 as `docs/guides/running-the-stack.md` says; then
`make preflight` passed.

**Differences from the shipped files**, all in overlays outside the product:

- **OpenSearch without its memory lock** (`scripts/cloud.yml`: `bootstrap.memory_lock=false`, limit 8 MiB). This machine's root may
  not raise that limit.
- **HA only** (`scripts/cloud-ha.yml`): the open-files limit cannot be raised either, and OpenSearch insists on it as soon as
  its nodes talk over a network. The three nodes therefore share one network namespace and form their cluster over
  127.0.0.1. It is a real three-node cluster, but not one over a network.
- Image builds used the same base images plus the certificate of this session's network. Images were built before each
  series, so a cold build was not timed.
- `make up` names its compose file itself, so its recipe (`docker compose ... up -d`) was run with the overlay added.

The two commits have the same `services/` and `contracts/`, so only the compose files and `infra/provision.sh` differ.

**How it was measured.** After each start: 48 or 36 failed SSH log-ins over TCP syslog, each with a user name of its own, so that
each stored event can be counted; plus `tools/console_tour_traffic.py`, which makes one incident. The evidence package of that
incident was fetched through the console's API before and after the first checkpoint (about 60 s).

## 1 to 3. Fresh starts

| Stack | Run | `up -d` | Setup took | Indexer started | First index | Receipts index | No policy | Evidence export, early / after the checkpoint |
|---|---|---|---|---|---|---|---|---|
| base, fix | 1 | 19 s | 1.6 s | 0.12 s after | 0.72 s after | right | none | 200 / 200 |
| | 2 | 19 s | 1.6 s | 0.13 s after | 0.74 s after | right | none | 200 / 200 |
| | 3 | 19 s | 1.5 s | 0.13 s after | 0.79 s after | right | none | 200 / 200 |
| | 4 | 19 s | 1.5 s | 0.18 s after | 0.75 s after | right | none | 200 / 200 |
| | 5 | 18 s | 1.5 s | 0.13 s after | 0.67 s after | right | none | 200 / 200 |
| base, `main` | 1 | 17 s | 2.3 s | **2.4 s before** | 1.9 s before | **wrong** | entities, reports | 200 / **409** |
| | 2 | 17 s | 2.3 s | **2.5 s before** | 1.9 s before | **wrong** | alerts, entities, reports | 200 / **409** |
| HA, fix | 1 | 34 s | 2.4 s | 0.25 s after | 0.85 s after | right | none | 200 / 200 |
| | 2 | 35 s | 2.6 s | 0.15 s after | 0.77 s after | right | none | 200 / 200 |
| HA, `main` (extra) | 1 | 33 s | 4.1 s | **3.0 s before** | 2.3 s before | **wrong** | none | 200 / **409** |
| | 2 | 32 s | 5.0 s | **4.7 s before** | 4.0 s before | **wrong** | reports | 200 / 200 |

"After" and "before" count from the end of the setup job. "Wrong" means that `tenant_id`, `leaf_kind`, `doc_type`, `doc_id` and
`sha256` were `text` instead of `keyword`. In all eleven runs all 36 events were stored once. The console's API answered
20 s after the start on the base stack, against 18 s on `main`.

**Two attempts on HA.** The first two starts of the fix were good too, but the measuring tool could not read OpenSearch, which this
profile does not publish on the host. For run 1 the field types are therefore unknown; run 2 was read again before it was
removed, and was right. They are not counted in the verdict; the table shows the repeat. Not counted either is a trial start of
the fix on the base stack, made to build the tool; it was right as well.

**What the 409 depends on.** Before the first checkpoint the export answered 200 on `main` too. After it, the receipts are read only
for a document that was written more than once ("superseded"). HA run 2 on `main` happened to have none among its 62 blocks and
answered 200 in spite of the wrong field types. So a 200 is a proof only when such a document is there: each run of the fix had
between 1 and 20.

## 4. The setup fails

| Case | How | `up -d` | Reason in the log |
|---|---|---|---|
| a | OpenSearch healthy in its container but not reachable from others, `PROVISION_WAIT_S=20` | exit 1 after 33 s | `no answer from OpenSearch at http://opensearch:9200 within 20 s: curl: (7) Failed to connect ...` |
| b | The cluster refuses every write (`cluster.blocks.read_only`) | exit 1 after 14 s | `policy events-common-90d: ... 403`, with OpenSearch's own text `blocked by: [FORBIDDEN/6/cluster read-only (api)]` |
| c | The same, but the refusal ends a few seconds after the job has started | exit 0 after 13 s | none; the job tried again by itself and went on |
| d | OpenSearch never gets healthy at all | exit 1 after 273 s | **nothing: the job was never started** |

- **The indexer stayed stopped** in a, b and d: `Created` right after the failure and 65 s later. The other services ran.
- **Way back, word for word:** cause removed, the same `up -d` again. Exit 0 (24 s in a, 3 s in b, 29 s in d), indexer started after the setup,
  right field types, all policies, export 200.
- **Nothing was lost.** In each case 48 events came in right after the failure, 48 a good minute later and 48 after the repair:
  4 x 144 sent, 576 stored, none missing, none twice, an alert for each of the 48 source addresses. While the indexer was
  stopped they were on the bus; the waiting time was minutes, not hours.

**Two places where the text of `docs/guides/ops-lifecycle.md` does not fit:**

1. *"The console page then opens, but shows no data (an empty alert list, errors for the rest)."* That is right for a page that was
   open before the indexer went away ("The backend did not answer"). Whoever **opens or reloads** the page sees the sign-in form
   with the banner "Sign-in service not reachable. The console cannot reach its indexer (WS-3). Start it, then reload this
   page.", also on an installation without log-ins. The same sentence is in `docs/guides/upgrade.md`. The API behind it answers as
   the guide implies: `/api/alerts` 200 with an empty list, incidents and rules 502.
2. *"The job waits up to 300 s for OpenSearch ... the reason is in its log."* When OpenSearch does not even get healthy (case d), Compose
   does not start the job. `logs provision` prints nothing, `up -d` ends with `dependency failed to start: container siem-store is
   unhealthy`, and the reason has to be looked for in the log of `opensearch`. `PROVISION_WAIT_S` has no effect on that time. It is the same on `main`,
   where the compose file has the same condition; it was not run there.

**Added when the guides were corrected** (same day, one run each, `7-guide-checks/opensearch-does-not-start.txt`): an OpenSearch that
runs but stays unhealthy ended `up -d` with exit 1 after 272 s, as in case d. One that **exits** (Java refused its memory settings)
ended it after 3 s with `container siem-store exited (1)`. In both, `logs provision` was empty and `provision` and
`ws3-indexer` were `Created`. The log of `opensearch` named the reason for the exit, and showed no error for the unhealthy one.

## 5. Upgrade

A `main` stack with data, then `docs/guides/upgrade.md` steps 1 to 4 with this commit in place of the tag.

| Case | Before | Upgrade | After |
|---|---|---|---|
| `racy`: `main` as it starts | receipts index wrong, export 409, three indices without a policy | `up -d --build` exit 0 after 21 s | old and new events all there; the wrong index stays wrong, export still 409, still no policy |
| `clean`: `main` with its setup run first | right, export 200 | exit 0 after 21 s | old and new events all there, export 200 |
| `blocked`: like `clean`, OpenSearch refuses writes as with a full disk | right, export 200 | exit 1 after 36 s | after the repair and a second `up -d --build` (exit 0, 6 s): all there, export 200 |

- **Case `racy` is what the guide says:** an index created before its template keeps the wrong types, and only later ones are right. Whoever
  first installed `main` and upgrades on the same day still gets 409 for that day. That the next day's index is right was not
  waited for.
- **Case `blocked`:** the disk limits of OpenSearch were set to 1 %, so it set the block that a full disk brings. The log named it:
  `disk usage exceeded flood-stage watermark, index has read-only-allow-delete block`. `ws3-indexer` was `Created`, the old container was gone,
  as the guide says. 4 x 48 events (before, just before the shutdown, while the indexer was stopped, after): all stored once. The
  disk was never really full.
- After each upgrade `/api/ops/ws1` to `ws5` and `ws8` answered 200.
- **Seen on the way, not part of this change:** step 2 copied the volumes, but `backup.py --audit-log stage/ws3/audit.jsonl` stopped with
  "does not exist". A stack on which nobody has done an audited action has no audit log yet, and the guide does not say so.
  The upgrades went on with the copies, without that archive. Added when the guide was corrected (`7-guide-checks/backup-audit-log.txt`):
  without `--audit-log` an archive is made that lists the audit log as not backed up; after one audited action (an alarm's status
  changed) the same command with `--audit-log` works and the archive holds `ws3/audit.jsonl`.

## 6. Restarts

One stack of the fix with data. Before and after each command all policies, templates, index ids, mappings and documents were
compared.

| Command | Setup runs again? | What it changed | Indexer away |
|---|---|---|---|
| `up -d`, 4 times | yes, about 1 s | no template, index or mapping; the 9 policies were written again with the same content; no document removed | not at all, the same container ran on (longest gap between two answers 0.13 and 0.15 s, measured in the last 2) |
| `restart ws3-indexer`, 4 times | no | nothing | 0.75, 1.23 and 1.25 s (measured in the last 3) |
| `up -d` with a changed setting, so that the indexer is replaced, 3 times | yes | as for `up -d` | 3.3 to 3.5 s, with the setup in it |
| `up -d` while OpenSearch refuses the policies | yes, fails after five tries | nothing | not at all; `up -d` ended with exit 1 after 14 s, the running indexer went on, as the guide says |

"Away" is the time between two good answers of the console's API, asked every 0.1 s. 48 events were sent right after each command
but two: 480, all stored once. A plain `up -d` also runs the demo feeder again, as it did before: 12 demo events, 2 alerts and an
update of 2 entity records come with each. Without other traffic, `restart` changed no document at all.

## What this does not prove

- **Other machines.** One fast cloud machine. The new order does not depend on speed, but it was not tried on a slow one, on Windows
  or on macOS.
- **The homelab and the hardened profile** were not started.
- **HA:** a failed setup, an upgrade and restarts were not run there; the three OpenSearch nodes did not talk over a network.
- **A restart of the host or of the Docker engine**, after which containers come back without waiting (the guide says so), was not run.
- **The next day:** that daily indices created later are right after a wrong first day, and that a policy deletes anything.
- **A really full disk**, and a store that accepts requests and never answers.
- **Long outages:** the indexer was stopped for a few minutes with little traffic. The memory limit of Redis was not reached.
- **`sealed` blocks:** no trusted key was set, as is the default, so covered blocks read `unverified`.
- The old fault on `main` was seen in every plain start here, but five starts give no rate.
