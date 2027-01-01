# Two claims measured live, 2026-12-25

For the rows `homelab-outage-buffer` and `visit-counter-cookies` of `docs/claims.yml`. Commit `0db3b3a0`, all times UTC.
Scripts and raw files: `benchmark/raw/cloud-2026-12-25-outage-buffer/` and `benchmark/raw/cloud-2026-12-25-visit-counter/`.

| Row | Result |
|---|---|
| `homelab-outage-buffer` | **The old table was 10 to 14 % too high in its rows for 5 and 50 events per second** and is corrected. At 50 events per second Redis refused writes after 57.9 minutes with 4 KB events (table: 1.1 hours) and after 2.35 hours with 1.7 KB events (table: 2.6 hours) |
| the guide's way out of a full Redis | **Did not work** with full spools; replaced by one that did, twice |
| `visit-counter-cookies` | **Holds**: visitors get no cookie, the container opened no connection and looked up no name |

Machine: shared cloud virtual machine, 4 vCPU Intel Xeon @ 2.30 GHz, 15.7 GiB, no swap; CPU steal 0.1 % mean, 0.5 % at most, at
least 6.7 GB free (`host.csv`). Not as shipped: OpenSearch cannot lock its memory here (`overlay-cloud.yml`), the images
were built with this network's certificate, and up to three homelab stacks ran side by side, with their own ports
(`overlay-side-by-side.yml`). That affects speed, not how much fits into Redis.

## 1. How long 768 MB of Redis last while OpenSearch is down

Each run (`run.sh`): a fresh homelab stack, syslog lines over TCP at a fixed rate, OpenSearch stopped after 70 s, lines on
until Redis refuses writes. The table's sizes are the JSON of the two copies of an event that wait (normalized and scored):
1.7 KB is a line with 245 characters of text on average, 4 KB one with 1,395 (each between half and one and a half times
that). The lines raise no alerts.

| Run | Rate | Size | Events until the first refusal | Time after the stop |
|---|---|---|---|---|
| `slow50-4000` | 50/s | 4 KB | 173,781 | **57.9 min** |
| `slow50-1700` | 50/s | 1.7 KB | 423,094 | **2.35 h** |
| `fast-1700`, `fast-1700-hold` | 900/s | 1.7 KB | 373,331 and 354,220 | 415 s and 394 s |
| `fast-4000` | 450/s | 4 KB | 90,386 | 201 s |

**What one event takes** (`model.py`, Redis' own `used_memory`). It fits the samples it uses within 0.4 %. It leaves out those taken while
sealing records from before the outage were still in Redis, until the first clean-up after about 300 s: 4 in each slow run (137 and 54 are used),
8 in each fast one (7 and 6 are used). `fast-4000` has only such samples, so no fit. In all left-out samples Redis holds more than the
model says, by a nearly steady amount per run: 3.5 to 3.9 MB in the slow runs, 28 to 59 MB in the fast ones, 0.4 to 0.6 KB for each sealing
record. At the first refusal of the two slow runs none were left:

| | 1.7 KB event | 4 KB event |
|---|---|---|
| both waiting copies | 1,890 bytes | 4,492 bytes |
| raw line, until the next clean-up (every 300 s) | 560-568 bytes | 1,857 bytes |
| sealing records, alerts and other streams during the outage | none | none |

**From fast to slow.** Raw lines are deleted every 300 s, so up to 300 s of them are in Redis too. Then

    hours = (768 MiB - 1.9 MB - rate x 300 s x raw bytes) / (rate x waiting bytes) / 3600

At 900/s the raw lines took an eighth of the memory, at 50/s one to three percent; that is why the fast runs hold fewer events. The
two fast 1.7 KB runs give 2.34 hours for 50/s this way, 2.35 hours were measured.

| Events per second | 1.7 KB: old, now | 4 KB: old, now |
|---|---|---|
| 1 (calculated) | 5 days, 4.9 days | 2 days, 2.07 days |
| 5 (calculated) | 26 hours, 23.6 hours | 11 hours, 9.9 hours |
| 50 (measured) | 2.6 hours, 2.35 hours | 1.1 hours, 57.9 minutes |

The guide rounds down. The old figures divided 768 MiB by the size of the JSON and left out what Redis adds.
`MEMORY USAGE`, the obvious command, reports 11 to 15 % more than Redis really uses for these streams; it is in the raw
files but not used here.

### What happens at the end

- **Refused, then spooled:** ws1 writes to its 64 MiB syslog spool at once; it held 127,715 and 127,734 short or 40,002
  long lines. `ws3-indexer` answered 503 on `/ready` during the whole outage. Redis was never killed or restarted.
- **Lost:** only lines that came after the spool was full, and ws1 counted each of them. Every line was read back from
  OpenSearch by its number:

| Run | Sent | Counted as dropped by ws1 | Missing in OpenSearch | Stored twice |
|---|---|---|---|---|
| `fast-1700` | 704,523 | 27,937 | 27,937 | 0 |
| `fast-1700-hold` | 709,629 | 27,358 | 27,358 | 0 |
| `fast-4000` | 238,859 | 13,728 | 13,728 | 0 |
| `slow50-4000` | 178,817 | 0 | 0 | 0 |
| `slow50-1700` | 428,125 | 0 | 0 | 0 |

### Getting out of a full Redis

The guide said: raise the limit to 900 MB, not run. It is not enough when the spools are full. Without any help the indexer
may get through or may not, even with almost nothing in the spool: two runs that started alike ended differently.

| Run | What was done | Result |
|---|---|---|
| `slow50-4000` | nothing; 1,480 lines in the spool | caught up by itself in 11 minutes |
| `slow50-1700` | nothing; 1,402 lines in the spool | (after the machine restart, see below) one short burst per clean-up: 24,500 of 848,800 waiting copies indexed in 16 minutes |
| | the guide's new steps, all of them | indexed in 4.5 minutes, all of it done in 5.5, back on the shipped settings |
| `fast-1700` | 5 minutes at 768 MB | about 1,500 events indexed, then nothing |
| | limit 900 MB | the spool (128,000 lines) and the services before the indexer took the room within a minute; it moved in short bursts after each clean-up, then **nothing moved for 18 minutes** |
| | clean-up every 5 s, then 930 MB as well | the first changed nothing, the second lasted about two minutes |
| | `ws2-normalization` and `ws4-detection` stopped, 940 MB | everything indexed within 7 minutes |
| `fast-4000` | after 5 minutes: 900 MB and a clean-up every 5 s | caught up in 4 minutes |
| `fast-1700-hold` | at once: both services stopped, 900 MB, clean-up every 5 s | indexed in 5 minutes, all of it done in 9 |

The steps of `slow50-1700` and `fast-1700-hold` are what the guide says now; the second one ended before the step back to
768 MB. The cause: the indexer has to write a sealing record before it may release a
message, everything else writes too, and what is released is deleted only every 300 s. **Path to yes, not built** in the
version measured here: let the clean-up run at once when Redis refuses writes, and let the spool wait while Redis is nearly full.
Built since, and the four runs repeated without help: [report](redis-full-recovery-2026-12-25-cloud.md). It also changes the
50 per second figures above.

**An unplanned test:** the machine itself was restarted between 08:00 and 09:47, about a minute into the catch-up of
`slow50-1700` (Redis full). When Docker ran again, all containers came back by themselves, and in the end every one of the
428,125 lines was in OpenSearch once. This needs Redis' and OpenSearch's data on disk, as shipped; it is one case, not a proof for
every crash.

**Not proven:** the rows for 1 and 5 events per second over their full time; events that raise alerts, which take more; the
HTTP ingest and its spool; the container's 1 GiB limit at 930 MB and more (1,001 MiB were in use once, file cache included).

## 2. The visit counter

`arp242/goatcounter:2.7.0` (`sha256:791df331...`), started as `docs/guides/deployment.md` says.

**Cookies** (`run.txt`):

| Answer | Set-Cookie |
|---|---|
| page view (`/count`, by curl twice and by a browser on a page with the script twice) | none |
| counter script (`/count.js`) | none |
| sign-in page (`/user/new`) | none |
| dashboard without a sign-in (`/`, redirects to the sign-in page) | `flash`, 60 seconds: the message "Need to log in" |
| after signing in | `key`, one year: the owner's session |

The visitor's browser held no cookie and no local storage at the end, and spoke only to the page and the counter. The views
were counted. The two cookies belong to the owner's dashboard, not to the counted page.

**Connections.** Two captures:

| Run | Capture | Length | Sent by the container, answers on its own port 8081 left out |
|---|---|---|---|
| `run.sh` | its network from before the start, and inside its network namespace from just after it; one restart | 22 min | ARP on its own network, nothing else |
| `run-from-first-packet.sh` | inside the namespace, running before the program starts | 17 min | nothing |

The second run is there because Docker answers name lookups inside the container, where the first capture began a moment
too late. As a control, a lookup and a connection to an outside address were made from the same place; both are in
the capture.

This is with the shipped settings. GoatCounter can be told to send mail or to download a location database; then it does
connect. Its help page asks the owner's browser for a script from `gc.zgo.at`; its own content policy blocked that.
The packet files are cut after the TCP header on port 8081, because the full ones hold the test account's password.
