# The sealer's second copy on a live stack, 2026-12-25

The second copy of the evidence sealer's newest signed records (ADR-013 Amendment 4, Part A), run on real Compose stacks
for the first time, before pull request #407 merges. Code: `2061f90d` of `feat/seal-second-copy`. Followed word for word:
"The second copy" in `services/ws10-sealer/INTERFACE.md`, `docs/guides/homelab.md` and `docs/guides/hardened-profile.md`. All
times UTC. Outputs are copied from the transcripts and shortened to the decisive lines; `COMPOSE` stands for
`docker compose` with all `-f` files. **No code and no guide was changed in this run;** what was wrong in them is in sections 10 and 11.

**Later the same day, on the branch `fix/second-copy-live-findings`, the guide points of section 10 and the three code points of section 11
were fixed.** What was seen is kept below as it was, with "fixed on this branch" beside it. Section 13 is the repeat with the fixes, and
the homelab override, which the first run did not cover.

## Verdict

**The second copy does what it promises, on the base file and in the hardened profile.** A store that was put back together
with its own records was refused, with the tenant and the missing number. A copy that was gone, hanging or full never stopped
the sealing. After ten `kill -9` under load every accepted event was stored and proven against the signed root.

**The guides were right about the commands, and wrong or silent in several places around them** (section 10; fixed on this branch). The most
important ones: at the Redis limit, mounting the drive is not enough; and after a Docker restart without the drive the sealer
stays down, also when the drive is back.

| Point | Base file | Hardened profile |
|---|---|---|
| 1. Switch it on by the guide | Passed | Passed |
| 2. A second file system for the copy | ext4 on a loop device: **a second file system, not a second drive** | The same |
| 3. Store put back with its own records | Refused: 4,780 of 17,882 leaves missing. Recovery by the guide passed | Refused: 7,712 of 23,301. Accepting it not repeated |
| 4. Copy gone, hanging or full while it runs | Passed; reminder after 3,601 s and 3,603 s. A lost drive needs a container restart, a plain `umount` does not | Lost drive: the same |
| 5. Start without a readable copy | Refused; other services run on; recovers by itself once the drive is mounted. With Redis at its limit it needed more memory | Refused; other services run on |
| 6. Host folder missing | `up` fails, **no service starts** | `make up-hardened` names the folder; no container is even created |
| 7. `--copy stop`; upgrade from `main` | Passed | `--copy stop` passed; the upgrade was not run |
| 8. Links, FIFOs, wrong owners | Refused at a start or `behind` while it runs; none was followed, by the sealer's messages | Not repeated |
| 9. `kill -9` under load | 10 kills, 46,836 accepted events, all stored and proven | 3 kills, 20,208 events, the same |

## 1. Machine

Cloud virtual machine, Linux 6.18.44 x86_64, 4 CPUs, 16 GB RAM, Docker Engine 29.10.2, Compose 5.8.1. Local overlay files that
are **not in the repository**: the network's certificate authority for the image builds, OpenSearch without locked memory (both as
in `sealer-upgrade-live-2026-12-24.md`), and one for the open-file limit. The overlay of the second copy asks for 32,768 open
files, and this machine's hard limit is 20,000, which its root may not raise:

```
$ COMPOSE run --rm ws10-sealer python main.py --copy set-up
error during container init: error setting rlimits for ready process: error setting rlimit type 7: operation not permitted
```

With 16,384 in the local overlay everything ran. Fixed on this branch: the overlay asks for no more than the base file (section 13).

**The second file system** was ext4 in an image file of 64 MB on a loop device, mounted at `/mnt/sealcopy`. The image file lay on
the machine's only disk, so this shows what a separate file system does (mounts, errors, a full disk), **not** what a second drive does
(its speed, its own failures). `copy_same_device` was 0, as the guide says it would be: different file systems prove nothing.

**Events** came over the collector's HTTP ingest: failed ssh logins, 12 for each source address, 24 to 144 events per second. A user
name that is used once marks each event. "Accepted" means that ws1 answered with status 200 and the full number. For the check,
the product's own evidence code packed all accepted events into packages, and `tools/verify_evidence.py --trusted-key` checked them with the public
key from the first start. "Proven" means that the event's stored content is in the tree under a root that this key signed. The
tool's exit code was 3 and not 0 in these runs, also with the copy off, so this is not about the second copy. One finding for the owner, not described here.

On the base file the setup job (`provision`) was run before the other services, because this commit does not make them wait for it yet
(known, being fixed in another branch). One upgrade run was started without that and was thrown away: 959 of its 19,656 events did not verify,
because the receipt index had been created with text fields.

## 2. Point 1: switch it on

```
$ install -d -o 10001 -g 10001 -m 0700 /mnt/sealcopy/seal-copy
$ COMPOSE build ws10-sealer; COMPOSE stop ws10-sealer
$ COMPOSE run --rm ws10-sealer python main.py --copy set-up          # hardened profile
Second copy of the tail records of /var/lib/fengarde/seal in /var/lib/fengarde/seal-copy: 1 log(s)
  tenant 'default': 6308 leaves, 1 checkpoints; the copy held no record of this log; it gets the store's
    with --yes: its record is written to 37a8eec1ce19687d132fe29051dca629/tail.sig in the copy
  with --yes: copy.mark is written into the copy, then into the store
Before --yes, only you can answer:
  - Is /var/lib/fengarde/seal-copy on another drive, or on another machine? ...
Nothing was changed. To do it, run the same command with --yes.
$ COMPOSE run --rm ws10-sealer python main.py --copy set-up --yes
  tenant 'default': done: its record is in the copy
  done: copy.mark in the copy
  done: copy.mark in the store
$ COMPOSE up -d ws10-sealer; curl .../health
{"status": "ok", "service": "ws10-sealer", "copy": "ok", "ingesting": true, "vouching": true, "copy_behind_tenants": 0}
```

The hardened profile did the same with `SEAL_COPY_HOST_DIR` in its env file, then `make down-hardened SEAL_COPY=1` and
`make up-hardened SEAL_COPY=1`: `copy: ok`, and the volume guard let the volumes and the copy pass. `make rotate-hardened` was
run with `--dry-run` only: it went on with `SEAL_COPY=1` and refused without it.

## 3. Point 3: an earlier store, with its own records

`seal-log` was copied with the sealer stopped, the sealer ran on for about 80 s, then the older copy was put back.

```
ws10-sealer: refusing to start: the log does not hold what its copy says: tenant 'default': the store's record is missing,
damaged or earlier, and the files do not hold exactly what the copy's record says: leaves.bin ends 152960 bytes before the record
says; the store lacks 4780 of the 17882 leaves that the copy names; the copy's record says SIZE 17882 ROOT a9d82a83936a...
```

Exit 2, then Docker's restart loop. The number is right (152,960 / 32 = 4,780), and the files in both places had the same checksums before and
after. Then the guide's steps:

```
$ COMPOSE exec -T ws3-indexer python seal_lost.py --tenant default --upto 17882 a9d82a83936a...      # exit 3
PROVEN: the list below leaf 17882 is complete and unchanged.
Missing below leaf 17882: 4780 document(s).
$ COMPOSE run --rm ws10-sealer python main.py --accept-unsigned --tenant default --yes --copy-size 5
ws10-sealer: --accept-unsigned stopped: --copy-size must be the size that the list shows for the copy's record, got 5. ...
$ COMPOSE run --rm ws10-sealer python main.py --accept-unsigned --tenant default --yes --copy-size 17882
  tenant 'default': done: tail.sig: kept as tail.sig.refused-1798174849530605761
  tenant 'default': done: tail.sig in the copy: kept as tail.sig.refused-1798174849532328936
Accepted.
```

The sealer then started with `copy: ok` and signed new checkpoints. **What stays behind:** of 9,936 events accepted by then, 1,907 read `unsealed`
in a package and one read "changed after sealing". For that one the evidence export would answer 409. The guide does not say so.

In the hardened profile the same refusal came (7,712 of 23,301 leaves), and with the newest store put back the sealer started again without
a command.

## 4. Point 4: the copy fails while the sealer runs

| What was done | `/health` | Sealing | Afterwards |
|---|---|---|---|
| File system filled to 0 bytes free | `ok`: the records of known tenants are written in place. A **new** tenant: `behind`, `No space left on device` | Goes on | `ok` by itself after space was freed |
| `umount` on the host | **`ok`**: the container keeps its own mount and goes on writing | Goes on | Mounted again: still `ok`, **no restart needed** |
| Drive gone (ext4 shut down, every call fails with EIO) | `behind`, `copy_errors` counts every 5 s | Goes on: 35,398 to 40,207 leaves | Back as a new device and mounted: **stays `behind`** until `COMPOSE restart ws10-sealer`, then `ok` ("behind by 4839 leaves") |
| Every call hangs (`fsfreeze`, 45 s) | `behind` after 2 s | Goes on: 40,854 to 43,568 leaves | `ok` by itself within 7 s |

So a restart is needed if the mounted file system itself is lost, not after every unmount and mount. A read-only remount could not be tested: the
kernel refused it (`mount point is busy`).

**The reminder,** with one sealer whose drive was gone and one whose calls hung:

```
05:34:58 error  the second copy of the tail records is behind: ... "reason": "OSError(5, 'Input/output error')"
06:35:00 error  the second copy of the tail records is still behind   tenants_behind 1, longest_s 3603
05:35:00 error  the second copy of the tail records is behind: ... "reason": "not written in the 2 s that a batch waits"
06:35:01 error  the second copy of the tail records is still behind   tenants_behind 1, longest_s 3601
```

## 5. Point 5: a start without the copy

The drive was missing and its mount point was an empty directory:

```
ws10-sealer: refusing to start: copy not available: /var/lib/fengarde/seal-copy (SEAL_COPY_DIR) has no valid copy.mark: the copy
is not mounted there, or was never set up (INTERFACE.md, The second copy). Nothing was compared or changed; ...
```

Exit 2 and a restart loop. All other services stayed healthy, events were stored and the console worked.

**Redis.** At 24 events per second `seal.leaves` grew by about 60 messages per second (3,260 to 23,013 in 5.5 minutes). The other streams were still
trimmed, about every 5 minutes. Measured on its own, with nothing else changed (hardened profile, 2,400 events):
**2.4 messages and 713 bytes of Redis memory for each event.** Calculated from that and not run: homelab's 768 MB would last about 13 hours at
24 events per second if nothing else used it.

**At the limit** (set to 90 MB with `CONFIG SET maxmemory`, `noeviction`): the containers all still said `healthy`, and ws1 answered

```
503 {"source_type":"linux_ssh","format":"ndjson","accepted":0,...,"error":"bus unavailable and no spool; records dropped"}
```

**Recovery.** The drive was mounted and nothing else was done: the restart loop found it, and the sealer ran 54 s later with `copy: ok`. But with Redis
at the limit it could not write its receipts:

```
05:19:15 error  a dependency takes nothing: the messages wait on the bus ... "waiting_for": "Redis: OutOfMemoryError"
05:20:31 error  publishing a checkpoint failed; ... "server:OutOfMemoryError"
```

While events kept coming, the stack stayed at the limit for more than 8 minutes: each trim freed some memory, the sealer worked off
25,000 messages after one of them, and the backlog of the other services filled it again. In all, 550 batches were refused with 503. With the limit at
200 MB nothing waited any more after 70 s. All **31,380** events accepted from point 3 until then were stored and proven.

## 6. Point 6: the host folder is missing

```
$ docker compose ... up -d            # base file, everything down before; exit 1
Error response from daemon: invalid mount config for type "bind": bind source path does not exist: /mnt/sealcopy/seal-copy
```

On the base file **every other container was `Created` and none was started,** also with `up` in the foreground. In the hardened profile not one container was
created, also without the overlay, as long as the variable was set. `make up-hardened SEAL_COPY=1` stopped before that:

```
check_open_surfaces: not there on this host: /mnt/sealcopy/hardened-copy (mounted into hardened-volume-guard). Is its drive
mounted? Docker is told not to create it, and no service of this profile that waits for that container starts without it
```

`make rotate-hardened SEAL_COPY=1` refused too ("Nothing done"). In every case nothing was created on the host, and with the drive mounted the same command started everything.

**Docker restarted without the drive** (as after a reboot, base file): the sealer was `Exited (127)`, `failed to fulfil mount request: open
/mnt/sealcopy/seal-copy: no such file or directory`. **75 s after the drive was mounted it was still down:** Docker does not try such a container again.
`docker compose up -d` started it. (Redis and OpenSearch were down as well: the base file gives them no restart policy.)

## 7. Point 7: off again, and the upgrade

- **The overlay forgotten:** refused, `copy.mark says that this store has a second copy, but SEAL_COPY_DIR is not set`.
- **Off by the guide:** `--copy stop` listed, `--yes` removed the store's `copy.mark` and left the copy; without the overlay `/health` said
  `copy: off`. The same in the hardened profile, also after a full `down-hardened` and `up-hardened`.
- **On again with the old directory:** `up` with the overlay and `--copy set-up --yes` both worked.
- **Upgrade from the image of `main` (`311db01e`) with existing seals:** `main`'s image answers `--copy` with a usage error, as the guide says.
  `up -d --build` of this branch: `copy: off`, the log verified in full. Then the set-up by the guide: `copy: ok`. 2,400 events accepted before
  the upgrade were proven after the upgrade and again after the set-up, and so were all 16,512 of the whole run.
- **Back to `main`'s image without `--copy stop`:** it starts, ignores `copy.mark` and seals without a copy; its `/health` has no `copy` field. The next start of this branch said
  `the copy was behind by 2791 leaves` and went on.

## 8. Point 8: links, FIFOs, owners

The container runs as uid 10001, gid 999, without capabilities. The guide's `install -d` line fits: the sealer writes there, makes the tenant's
directory with mode 0755 and the files with 0644 below the 0700 directory. Every case below started from a good copy.

| In the copy | At a start |
|---|---|
| Tenant's directory is a link into the store | Refused, `copy not available: ... is a link` |
| Tenant's directory is a FIFO or a file | Refused, `copy not available ... NotADirectoryError` |
| `tail.sig` is a link, a FIFO or a directory | Refused, `the log does not hold what its copy says: ... it is not a regular file of 8192 bytes` |
| `copy.mark` is a FIFO, or a link to a good one | Refused, `has no valid copy.mark` |
| `tail.sig` has a second name (hard link) in the copy | Starts, `ok` |
| Other names beside it (FIFO, link, `lost+found`, a file) | Starts, `ok` |
| Tenant's directory in upper case | Refused, `its name is not lower-case hex` |
| Copy directory `root`, 0700; or `tail.sig` `root`, 0600 | Refused, `PermissionError(13, 'Permission denied')` |
| Everything `root`, readable | **Starts, `copy: behind`,** `PermissionError` in the log |
| Copy directory open to all (0777) | Starts, `ok`, no warning |

No FIFO made it hang. While it ran, a link or a FIFO in place of `tail.sig`, a linked tenant directory, and everything changed to `root` 0700 each gave
`behind`, and the log said that the file was left alone (that nothing was written through a link was not checked byte by byte); with the files put back it said `ok` within 9 s. A deleted `tail.sig` was written anew.

## 9. Point 9: `kill -9` under load

About 144 events per second, the copy on, the sealer's process killed on the host with 4 to 13 s between a restart and the next kill:

```
kill 1: before 149300 leaves, answering again after 1.4 s, "copy": "ok"
...
kill 9: before 184423 leaves, answering again after 2.0 s, "the copy was behind by 5 leaves", "copy": "ok"
kill 10: before 189067 leaves, answering again after 1.4 s, "copy": "ok"
```

No start was refused. Once nothing waited for a checkpoint: **46,836 events accepted, 46,836 stored, none twice, all proven.** A clean restart then verified all
217,405 leaves in full. Hardened profile, three kills at 40 events per second, with points 3 to 5 before them in the same run: 20,208 accepted, stored and proven.

## 10. Wrong or missing in the guides

Line numbers of `2061f90d`. **All of these are fixed on this branch.**

| Where | It says | What was seen |
|---|---|---|
| `services/ws10-sealer/INTERFACE.md:541`, `docs/guides/homelab.md:176` | After an unmount and mount, restart the container; a running one stays `behind` ("not tested") | Only if the file system itself was lost. After a plain `umount` the container goes on writing to it. **So stop the sealer before you unplug a drive: `umount` succeeds while it is still in use** |
| `INTERFACE.md:573`, `homelab.md:179` | "other services may not start either" ("not tried on a live stack") | Base file, from a stopped stack: none starts |
| `INTERFACE.md:503` and `:513`, `homelab.md:177` and `:194` | Mount the drive and start again | Not enough once Redis is at its limit: the sealer needs memory for its receipts. Raise the limit for a while, or stop the senders, and set it back afterwards. `homelab.md` advises against raising it and names no way out for this case |
| Missing in `INTERFACE.md` and `homelab.md` | | After a reboot or a Docker restart without the drive the sealer is `Exited (127)`, and Docker does not start it when the drive is back: `docker compose up -d` |
| `INTERFACE.md:508` | "How long that takes was not measured" | 2.4 messages and 713 bytes for each event (section 5) |
| `homelab.md:196` | "every stored event waits for it on the bus" | Only its small leaf messages wait; the events' own streams are trimmed |
| `INTERFACE.md:595` | "The log goes on from there" | Missing: documents whose leaves were lost read `unsealed` from then on, and a few can read "changed after sealing", so their export answers 409 |
| `INTERFACE.md:513`-`514` | A verdict means that the store was changed | It also comes if only `tail.sig` in the copy is a link, a FIFO or a directory. There the copy is what to look at |
| `INTERFACE.md:513` | "cannot be read" | Missing: check the owner (uid 10001). A copy that can be read but not written starts and stays `behind` |
| `INTERFACE.md:571` | "raises `nofile`" | Missing: where the hard limit is below 32,768 the container does not start (`error setting rlimit type 7`) |
| Missing in "Turn it off" | | Going back to an older image: run `--copy stop --yes` first. The older image ignores `copy.mark` and says nothing |
| `docs/guides/hardened-profile.md:255` | Run `make up-hardened` with `SEAL_COPY=1` from then on | On a running stack its preflight fails, because the stack holds the ports. Use the full compose command there, or `make down-hardened SEAL_COPY=1` first |
| `homelab.md:172`, `hardened-profile.md:261` | Has not run on a live stack yet | It has, with the base file and the hardened profile. **Not with the homelab override** |

## 11. In the code

Not changed in the first run. Fixed on this branch, each with a test that fails on `2061f90d`:

- `Makefile:106` (`up-hardened`): with `SEAL_COPY_HOST_DIR` set and `SEAL_COPY=1` forgotten it starts the stack, exits 0, and the sealer goes into its
  restart loop while Redis grows. `rotate-hardened` refuses in the same case; `up-hardened` could too.
  **Fixed on this branch:** `make up-hardened` and `make check-surfaces` refuse with exit 2 and name `SEAL_COPY=1`; `tools/check_open_surfaces.py` has `--seal-copy` for it.
- `infra/docker-compose.seal-copy.yml:32`: the fixed limit of 32,768 open files (section 1). Two files for each tenant need it only for very many tenants.
  **Fixed on this branch:** the overlay sets no limit. The base file's 16,384 is enough for 8,160 tenants with a copy, and `SEAL_NOFILE` raises or lowers it.
- `services/ws10-sealer/main.py:204`: the hint "Mount the copy and start again" also ends the message for a wrong owner or a file in the wrong place, where mounting does not help.
  **Fixed on this branch:** the message ends with what helps in that case (section 13).

## 12. What this run does not prove

- A real second drive, a USB drive that is pulled out, or a network share: their speed, their errors and their timeouts.
- The HA profile, Windows and macOS (Docker Desktop mounts host folders in another way).
- A host that loses power: `kill -9` stops the process, not the disk cache.
- A large store (at most 217,406 leaves here) or many tenants (two), and a real rotation of the hardened secrets with the copy on.
- The upgrade from `main` in the hardened profile, and point 8 there.

- On the base file and in the hardened profile only what section 13 names was run again with the fixes.

## 13. The repeat with the fixes, and the homelab override

Code: `a1e9182e` of `fix/second-copy-live-findings`, the same machine, its hard limit still 20,000 open files. **The local overlay for the
open-file limit was left out.** With the homelab files the setup job runs first by itself, so nothing was started by hand.

**Open files.** With the repository's own files the sealer started in both profiles below, with `nofile` 16384.
`SEAL_NOFILE=8192` gave a container with 8,192. `SEAL_NOFILE=32768` failed here with the same `error setting rlimit type 7`, as the guide now says.

**`SEAL_COPY=1` forgotten,** hardened profile, `SEAL_COPY_HOST_DIR` set, nothing running:

```
$ make up-hardened
check_open_surfaces: SEAL_COPY_HOST_DIR is set (/mnt/sealcopy/hardened-copy), so ws10-sealer has a second copy of its records, but --seal-copy
is missing. The stack would start without docker-compose.seal-copy.yml, the sealer would refuse to start, and Redis would fill up. Use
`make up-hardened SEAL_COPY=1` ...
make: *** [Makefile:107: up-hardened] Error 2
```

No container was created. Then, on the empty volumes, `--copy set-up --yes` and `make up-hardened SEAL_COPY=1`: everything ran, `"copy": "ok"`.
`make check-surfaces` behaved the same way without and with `SEAL_COPY=1`. `make rotate-hardened SEAL_COPY=1` was run with `--dry-run` only.

**What the message says helps,** each at a start on the homelab stack; the copy was put back in between, and the last start gave `ok`:

| In the copy | After `copy not available:` | The message ends with |
|---|---|---|
| Directory owned by root, 0700 | `WS-10 (uid 10001) may not read .../copy.mark` | `Give uid 10001 the copy (owner and mode of the directory and of everything in it) and start again` |
| `tail.sig` or `copy.mark` owned by root, 0600 | the same, with that file's name | the same |
| A FIFO in place of the tenant's directory | `... has the name of a tenant's directory, but is not a directory` | `WS-10 did not put that there: find out what changed the copy, put back what WS-10 wrote (do not only remove this: ...), and start again` |
| A link in place of the tenant's directory | `... is a link` | the same |
| `copy.mark` is a link | `... is not a regular file` | the same |
| Empty directory | `... has no valid copy.mark` | `Mount the copy and start again` |

**Homelab override with the copy,** about 60 events per second:

| Step | Seen |
|---|---|
| Switch on by the guide, while events come in | `copy: ok` |
| Drive unmounted, sealer started: it refuses; 0.6 GB of filler keys bring Redis to its real limit of 768 MB | All other services stay healthy. ws1 answers 202 and spools (`accepted for later delivery (bus down)`) |
| The drive is mounted again, nothing else | The sealer starts, `copy: ok`, but in the next minute no message moves: `server:OutOfMemoryError` |
| `CONFIG SET maxmemory 900mb` | 28,145 waiting messages down to 106 in 36 s (a small backlog, as filler keys took the room; a full one is in section 14); Redis' container used 795 MiB of its 1 GiB. The 900 MB were nearly full a minute later, with the filler still there; without it, 768 MB again |
| The copy's file system lost while the sealer runs, then mounted again | `behind`, `ok` after a restart of the container |
| Three `kill -9` | `copy: ok` each time |
| Host folder missing, from a stopped stack | `bind source path does not exist`, 17 containers `Created`, none started; `up -d` again once it was mounted |
| Docker restarted without the drive | `Exited (127)`, also 60 s after the drive was back; `docker compose up -d` started it |

At the end 32,448 accepted events and 13,488 spooled ones were all stored, none twice, and all proven (as defined in section 1). The filler keys filled Redis, not events;
a store put back with its own records and `--copy stop` were not repeated here.

**Beside this subject:** if the bus fails in the middle of a batch and a spool is on, ws1's HTTP ingest answers 200 with fewer `accepted` than were
sent, and does not say that the rest is spooled (4 batches, read in `http_json_collector.py`; not changed, and whether those lines were stored was not checked).

The stacks, their volumes, the loop devices, keys and tokens of this run were removed.

## 14. Redis full of the sealer's own messages (homelab, later the same day)

Section 13 filled Redis with filler keys, so only 28,145 messages waited. Here 2,985,000 messages shaped like the real ones (random ids and hashes, with no stored
document behind them) were added to `seal.leaves` until Redis was at its 768 MB, while about 60 events per second kept coming in. `REDIS_PASSWORD` stood
only in `infra/.env`.

**The guide's command was wrong.** `redis-cli -a "$REDIS_PASSWORD"` takes the variable from the user's own shell, where it is empty: `WRONGPASS`, then `NOAUTH`.
`exec redis sh -c 'redis-cli -a "$REDIS_PASSWORD" ...'` works, also without a password (then with a warning).

| Run | Step | Seen |
|---|---|---|
| 1 | Copy mounted, only `CONFIG SET maxmemory 900mb` | Waiting messages from 3,003,250 to 2,497,650 in 4 minutes, then almost none for 2 minutes, until the next trim |
| 1 | `ws2` and `ws4` stopped, trim every 5 s, more memory for the sealer while it ran (1,500 MiB) | Lag 0 after another 11 minutes |
| 2 | From an empty state: all steps of the guide, the sealer with 1 GiB before it started | 3,003,382 waiting messages to 0 in 11 minutes; 1 GiB was just too little: one restart near the end |
| 2 | The same log, sealer started with 4 GiB | Checked after 4 minutes, up to 3.2 GiB used; signs again |

`docker update` cannot take the memory limit back while more is in use; recreating the container can.

One finding for the owner, not described here.

**Not proven:** the whole recipe with 4 GiB from the start; that every event of these two runs was stored and sealed (not compared); other machines,
larger logs. The two runs of the indexer that the guide quotes are another session's.
