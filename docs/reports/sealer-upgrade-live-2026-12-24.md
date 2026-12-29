# The sealer upgrade on a live stack, 2026-12-24

The one-time step for a sealing log from before the signed tail (ADR-013 Amendment 3, PR #363), run on a real Compose
stack for the first time: "Upgrading a store from before the signed tail" in `services/ws10-sealer/INTERFACE.md`. Two
full runs, the second from an empty engine, and a third one after the corrected guide was checked by a separate AI
session that did not write it, for the copy, the way back and the homelab profile (section 6). A fourth one was for the
volume loops of `docs/guides/homelab.md` (section 7). All times UTC. Outputs are copied from the transcripts and
shortened to the decisive lines. Product code was not changed.

## Verdict

**The upgrade works.** In every run the new version refused the old store without changing it, `--accept-unsigned`
listed it, `--yes` accepted it, and WS-10 then verified the log in full and went on signing. No leaf was lost, and no
restart needed the command again.

**The guide did not work as it was written.** Its command was right, but steps around it were missing or wrong; they are
corrected (section 8). Run 2 followed the corrected text word for word. The review then found that the new commands for
the copy and the way back could themselves destroy a store or a copy; the text of today is the one of run 3.

| Check | Run 1 | Run 2 |
|---|---|---|
| Old store before the upgrade | 996 leaves, 140 of them waiting for a checkpoint | 563 leaves, 132 waiting |
| First start of the new version without the command | refused, exit 2, store unchanged | refused, exit 2 |
| `--accept-unsigned` | listed 1 log, store unchanged | listed 1 log, store unchanged |
| `--accept-unsigned --yes` | accepted 1 log | accepted 1 log |
| Start | verified 996 leaves in full | verified 563 leaves in full |
| Next checkpoint (with what waited on the bus) | 1197 leaves | 753 leaves |
| Alert blocks sealed before the upgrade | all 26 still `sealed` | all 6 still `sealed` |
| New alerts | sealed | sealed |
| Restart with leaves waiting | no command needed (226 waiting) | no command needed (225 waiting) |
| Old version on the upgraded store | refused, store unchanged | not repeated |
| Old version on the copy | verified 996 leaves, went on signing | verified 563 leaves, went on signing |

## 1. Machine

Cloud virtual machine, Linux 6.18.44 x86_64, Ubuntu 24.04.5, 4 CPUs, 15.7 GiB RAM, no swap, Docker Engine 29.10.2, Compose
v5.8.1. `vm.max_map_count` was 65530; `make preflight` refused that, and passed after it was set to 262144. Run 3 was on the
same machine after a restart, with empty volumes.

Two things of this machine needed an overlay file that is **not in the repository**:

- **Image builds:** the network re-signs TLS, so the builds used the same base images (same digests) with the network's
  certificate authority added. TLS checks stayed on, and no Dockerfile was changed.
- **OpenSearch without locked memory** (`bootstrap.memory_lock=false`, 8 MiB limit): the machine's root may not raise that
  limit.

`make up` names its compose file itself, so its recipe, `docker compose up -d`, was run with the overlay. Everything else
is the shipped `infra/docker-compose.yml` with project name `infra`, sealing on, which is its default.

## 2. Versions

| | Commit | |
|---|---|---|
| Last release, `v0.13.0` | `6bfee469` | **Cannot seal:** it has the hash library, but no WS-10 service in its compose file. Not started |
| "Before", all runs | `1adf5bdf` | The last commit on `main` before #363 |
| "After", run 1 | `d44b1581` | `main` when the work started |
| "After", runs 2 and 3 | `a53149d1` | `main` had moved (#377, #378, #379). In WS-10 only the Dockerfile differs, by the licence file |

So a store that needs this step comes from a checkout of `main`, not from a release.

## 3. Every attempt

| | What | Result |
|---|---|---|
| Run 1, attempt 1 | `make up` on the old version | Failed: OpenSearch did not start (`error setting rlimit type 8: operation not permitted`). Overlay added (section 1) |
| Run 1, attempt 2 | Plain `docker compose up -d`, old version, empty volumes | Stack up, 574 leaves sealed, but all 4 evidence exports refused with 409. Cause: section 9. Volumes removed |
| Run 1, attempt 3 | Provisioning first, then the stack | Complete, 07:51 to 08:01 |
| Run 2, attempt 1 | All images, volumes and the build cache removed, new clone; plain `up -d` | The cause of section 9 again. Volumes removed |
| Run 2, attempt 2 | Provisioning first, then the stack | Complete, 08:03 to 08:10 |
| After run 2 | Plain `up -d` of `a53149d1` on empty volumes, only to see whether `main` has that fault too | It has. Volumes removed |
| Run 3, base file | Provisioning first, then the stack | Complete, 11:28 to 11:37 |
| Run 3, homelab profile | Plain `up -d` (this profile waits for the provisioning itself), with the base stack's volumes still there | Complete, 11:38 to 11:44 |
| Run 4, `homelab.md` | Base stack, moved to homelab with the old loop, then with the new one; backup, wipe, restore; code of `a03383a2` | Complete, 11:52 to 12:05 |

"Provisioning first" is `docker compose up -d provision`, `docker compose wait provision`, `docker compose up -d`.

Events came from `tools/console_tour_traffic.py` (sshd failures, DNS queries, firewall lines over UDP syslog), one source
address for each incident, partly with longer pauses between the lines.

## 4. The upgrade

**Before (run 1).** 856 leaves, all under 2 checkpoints (newest 07:54:31, tree size 856); 37 alerts, 400 events, 6
incidents. The evidence package of each incident was exported. Then more events, so that leaves waited: 996 leaves, 140
waiting. Run 2: 431 leaves, 1 checkpoint (08:05:01), 14 alerts, 3 incidents, then 563 leaves, 132 waiting.

**The copy** (step 3), with `ws10-sealer` stopped, as it was run in runs 1 and 2 (the guide has a guarded block now,
section 6):

```sh
mkdir -p stage/seal-log
docker run --rm -v infra_seal-log:/src:ro -v "$PWD/stage/seal-log":/dst alpine cp -a /src/. /dst/
```

**First start without the command.** Not a step of the guide; done on purpose:

```
ws10-sealer: refusing to start: a stored log does not verify; not starting (the store holds logs without a signed tail
record. Either WS-10 was upgraded and this store needs `main.py --accept-unsigned` once, or the records were removed:
only you know which (INTERFACE.md, The signed tail))
```

Exit code 2. As a service, Compose restarted it 8 times in 15 seconds. The files in the store were identical before and
after (MD5). 201 new leaves waited on the bus and were sealed later.

**The list** (`docker compose run --rm ws10-sealer python main.py --accept-unsigned`), exit 0, store unchanged:

```
Logs without a signed tail record in /var/lib/fengarde/seal: 1
  tenant 'default': 996 leaves, 140 wait for a checkpoint, last checkpoint 2026-12-24 07:54:31 UTC
What waits for a checkpoint is accepted as it stands, once. [...]
Nothing was changed. To accept them, run the same command with --yes.
```

**With `--yes`**, exit 0: the same list, then `Accepted 1 log(s). Start WS-10.` There was nothing to cut, so no `done:`
line. The store then held the tail record `tail.sig` and the marker file.

**Start** (`docker compose up -d ws10-sealer`): `log verified in full; signing checkpoints`, 996 leaves, 2 checkpoints.
The next checkpoint covered 1197 leaves. The metric `tail_cut_leaves` stayed 0.

**The other services.** `docker compose up -d` alone left ws2, ws3 and ws4 on the images of the old version.
`docker compose up -d --build` replaced them.

**The whole stack first** (`docs/guides/upgrade.md`, tried in run 2): `down`, new checkout, `up -d --build`. The sealer
refused and restarted in a loop, the other services came up. Going on at step 2 of the sealer's guide worked: 740 leaves,
142 waiting, accepted, verified, next checkpoint at 981.

**The command on an old image** (step 1 left out, run 2): the old version ignores the option, logs `sealer started` and
keeps running, as the guide says.

## 5. After the upgrade

**Evidence.** Packages were checked with `fengarde-verify --trusted-key`:

| | Packages | Alert blocks | Exit code |
|---|---|---|---|
| Run 1, exported before the upgrade, checked before and after it | 6 | 26 of 26 `sealed` | 3 |
| Run 1, exported after it | 9 | 42 of 42 `sealed` | 3 |
| Run 2, exported before, checked before and after | 3 | 6 of 6 `sealed` | 3 |
| Run 2, exported after | 6 | 14 of 14 `sealed` | 3 |

Exit code 3 is `superseded`, "neither a pass nor tamper" (ADR-013): some event blocks of each package have that status.
**No package of runs 1 and 2 ended with exit code 0, before the upgrade or after it;** in run 3 it was 3 of the 11
incidents. The upgrade did not change it: all 494 alert and event blocks of run 1's first packages, all 186 of run 2's
and all 310 of run 3's had the same status when their incidents were exported again after the upgrade.

**Restart.** `docker compose restart ws10-sealer` with 226 (run 2: 225) leaves waiting, and in run 1 also `down` and
`up -d`: WS-10 verified the log and went on signing, with no command. Run 1's next checkpoint covered 1,459 leaves, the
largest log of all runs.

**The way back.** The old version refuses the upgraded store and does not change it:

```
refusing to start: a stored log does not verify; not starting
(/var/lib/fengarde/seal/00000000000000000000000000000000 has a tenant directory's name but is not a directory)
```

With the copy put back into the emptied volume it starts, verifies and signs. The price, which the guide did not state:

- Incidents from before the copy verify as before.
- Documents sealed after the copy are `unsealed`, and their packages fail (exit code 1). Run 1: 71 of 100 blocks in one
  package. The packages exported before going back still verify.
- A new incident is sealed again. In run 2 one new incident failed all the same: its alerts also cite 8 events from the
  lost time.
- The checkpoints of the upgraded store stay in OpenSearch, beside the new ones.

The restored store can be upgraded again with the same steps (both runs).

## 6. Run 3: the copy and the way back, made safe

The first corrected guide (commit `800efc0c`) emptied the volume and then copied from `stage/seal-log`, without looking.
Its command in a wrong directory, on a throwaway volume with a real store:

```
$ docker run --rm -v demo_seal-log:/dst -v "$PWD/stage/seal-log":/src:ro alpine sh -c 'find /dst -mindepth 1 -delete && cp -a /src/. /dst/'
### exit=0
$ docker run --rm -v demo_seal-log:/s:ro alpine sh -c "find /s | wc -l; ls -A /s"
1
```

Docker makes the missing directory, empty; the store is gone, with exit code 0 and no message. The blocks that are now in
the guides were taken out of the files by a script and run as they stand (`-f <overlays...>` filled in), on the live stacks
or, for some of the refusals, with only the sealer's container and the stores saved from them. "Unchanged" is an MD5 over
all files of the volume, before and after:

| Case | Block | Output | Store |
|---|---|---|---|
| Wrong directory, sealer running | way back | `refusing, nothing was changed: stage/seal-log holds no sealing log (wrong directory?)` | unchanged |
| Homelab file forgotten; `infra_seal-log` exists with an older log | copy, way back | `refusing: ws10-sealer does not use the volume 'infra_seal-log' (wrong compose files or project?)` | both volumes unchanged |
| Wrong project name (`-p`) on homelab | copy, way back (sealer running) | `refusing: ws10-sealer does not use the volume 'fengarde-homelab-seal-log' (wrong compose files or project?)` | unchanged, sealer still running |
| Copy a second time | copy, also the block in `upgrade.md` | `refusing, nothing was copied: stage/seal-log already holds files` | first copy unchanged |
| Save the upgraded store a second time | way back | `refusing, nothing was changed: stage/seal-log-upgraded already holds files` | unchanged |
| `stage/seal-log` is a copy from after the upgrade | way back | `refusing, nothing was changed: stage/seal-log is a copy from after the upgrade` | unchanged |
| Homelab file forgotten in every command | the block in `upgrade.md` | `volume: fengarde-homelab-seal-log`, `copied` | the right volume copied |
| Wrong project name | the block in `upgrade.md` | `invalid volume name or ID: value is empty` | nothing copied |
| Stack not down | the block in `upgrade.md` | `refusing: a running container uses this volume (is the stack down?)` | unchanged |
| Everything right | copy | `copied` | copy identical to the volume |
| Everything right | way back | `upgraded store saved`, `copy restored` | both directories complete, old version verifies the log |

**A trap that the review did not name:** on homelab the volume's name does not depend on the project. With a wrong `-p`,
an earlier draft of the way back stopped nothing and went on to restore. The sealer happened to be stopped, so nothing
was lost. That is why the blocks now ask the sealer's container which volume it uses. `upgrade.md` copies after a `down`,
when there is no container left, so it asks before the `down`.

**Interrupted way back.** The block was made to stop right after the volume was emptied. Both directories were complete.
Neither version started on the volume: the older one refuses the marker file as before, the newer one says `is not the
marker WS-10 writes there`. (With the marker's own content the newer one did start, with an empty log; so the block now
writes `going back, not finished` into it first.) The block, run again with another directory, finished.

**Homelab profile.** The whole guide, with `COMPOSE_FILE` naming the base file and `infra/docker-compose.homelab.yml`:
432 leaves, 146 waiting; accepted; verified in full; next checkpoint at 626; back to the copy, verified 432. The base
file in the same run: 664 leaves, 210 waiting; next checkpoint at 842; back, verified 664, next checkpoint at 840.
Incidents from before the copy verified as before, those sealed after it failed, as in section 5.

The copy of the homelab run was given to root before it went back, as a copy from a Windows disk would be. The block sets
the owner again, and WS-10 started. That is not a run on Windows.

## 7. Run 4: moving to homelab, backup and restore

`docs/guides/homelab.md` has a loop that moves a base stack's volumes to the homelab names, and one for the backup. Both
had left out `seal-log` and `seal-key`. The same base stack (3 incidents, 236 alert and event blocks in their packages) was moved
with the old loop and, after the new volumes were deleted, with the corrected one:

| | Old loop | Corrected loop |
|---|---|---|
| Volumes copied | 6, no message about the other two | 8 |
| Sealer on homelab | starts with a **new key and an empty log**, no error | same key, `log verified in full`, 738 leaves (171 of them were waiting at the move) |
| The 236 blocks from before the move | all `unsealed`; the packages fail with a trusted key (exit code 1), old or new | all as before the move |
| New alerts | sealed, with the new key | sealed, next checkpoint at 884 |

**Backup and restore.** Backup loop with the stack stopped (8 archives, the key apart from the others, mode 0600), `start`, one
more incident, everything wiped, restore loop, `up -d`: same key, 884 leaves verified, all 360 blocks of the 5 incidents from
before the backup as before, a new incident sealed at 1,028 leaves. The incident from after the backup is gone, as expected.

| Case | Result |
|---|---|
| Move with the base stack still running | `NOT copied, a running container uses it: ...`, 8 times, nothing created |
| Move a second time | refused for every volume that holds files; the two empty ones were copied again |
| Backup in a wrong directory, so `stop` fails and the stack runs on | `NOT saved, a running container uses it: ...`, 8 times |
| Restore onto volumes that hold data | `refusing: target not empty` |
| Restore in a wrong directory | `refusing: no archive ... (wrong directory or stamp?)` |
| Restore without the key archive | the sealer refuses to start: `the signature of the tail record does not verify, or its key 649e9eb6306b70c8 is missing from the configuration` |

**The guide's "wipe everything" did not wipe.** `down -v` leaves every volume that the move or the restore loop created, with
the data and the signing key: `Skipped Volume was not created by Docker Compose` (Compose v5.8.1). The guide now says so and
lists what is left.

## 8. What was corrected

`services/ws10-sealer/INTERFACE.md`:

- **"Start WS-10" had no command.** `docker compose start` is wrong here: it starts the old container with the old image,
  which refuses in a loop. Now `docker compose up -d ws10-sealer`, with that warning.
- **The copy had no command**, and nothing said that the signing key is not in it. The command takes the volume's name
  from the compose files, checks it against the sealer's container, and refuses a volume without a log and a directory
  that already holds files.
- **Going back had no steps** and did not say what is lost. Both added. The block checks both sides first, saves the
  upgraded store, and leaves a volume that no WS-10 starts on if it is interrupted.
- All commands need the compose files that the stack runs with; this now stands before the steps.
- The other services need `up -d --build`; what to do if the whole stack was upgraded first.
- What the command really prints: Compose's own lines first, `done:` only if there was something to do.

`docs/guides/upgrade.md`:

- `git pull --ff-only` fails on a checkout that sits on a tag ("You are not currently on a branch"). Now
  `git fetch --tags origin`.
- `up -d` without `--build` starts the old images. `--build` added.
- The sealing log and its key were missing from the backup table and steps, and the sealer's one-time step was not
  mentioned. The copy has guards too: the volume's name is read from the sealer's container before the `down`, and a
  volume in use, one without a log, and a directory that already holds files are refused. The Git Bash variant names it.
- The homelab profile's volumes have other names than `<project>_...`; now stated for all four.

`docs/guides/homelab.md`:

- The move and backup loops and the volume table name `seal-log` and `seal-key`; `tools/test_homelab_compose.py` (in the
  gate) fails if a volume of the profile is missing there. The key's archive goes to a directory of its own.
- Both loops skip a volume that a running container uses. The backup's names carry the time, so a second one on the same day
  does not replace the first, and a missing volume is named instead of skipped in silence.
- The restore covers the whole set, not only `opensearch`.
- What an operator who moved with the old loop has now, and what "wipe everything" leaves.

## 9. Found on the way, not changed

**A fresh start can break the evidence export for that day.** In the base compose file `ws3-indexer` does not wait for
`provision`, which installs the index templates (`infra/docker-compose.homelab.yml` does wait). On this fast machine the
receipts index was created first in 3 of 3 plain starts on empty volumes, twice on the old version and once on
`a53149d1`. Its ids were then mapped as `text`, the exact lookups found nothing, and in the attempt where packages were
exported all 4 were refused with 409 as changed after sealing, although nothing had been changed. An upgrade is not
affected: the templates are already in the volume.

One finding for the owner, not described here.

## 10. What this does not prove

- **Another machine.** One cloud VM, with the overlay of section 1. Memory locking for OpenSearch was off.
- **A large store.** At most 1,459 leaves and one tenant. How long the command and the full verify take on millions of
  leaves was not measured.
- **The hardened profile and the HA profile.** Only the base file and the homelab profile were run, the upgrade on homelab once.
- **A store that needs repair.** `--yes` had nothing to cut, move or write again and was not interrupted; `--tenant` was
  not used; no log was refused. Those cases are tested without Docker only.
- **Images from a registry.** All images were built from the checkout.
- **Windows and macOS.** None of the commands was run there; the homelab loops ran there before without the `seal-*` volumes.
- **A repair after the old homelab loop.** Two logs with two keys are not merged; only keeping the old volumes is described.
- **A real crash during the way back.** The interruption was an exit at one place, not a power cut or a full disk.
- **Losing the signing key.** Restored from its archive the sealer goes on, without it it refuses (run 4). Going on with a new
  key after a loss was not tried.

At the end of every run the stack was stopped and all its volumes were removed.
