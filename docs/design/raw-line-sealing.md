# Sealing raw log lines as they arrive: design (2026-12-24)

**Status:** accepted by the owner on 2026-12-25. Only step 1 is built, a library that no service uses. Corrected after
three rounds of outside review. No command marked **(new)** exists. It replaces work package WP-5 of
[ADR-013](adr/013-evidence-sealing.md) (line 284): see Amendment 5 there, which also holds the exact formats. Code
references are to `main` at `8f06b9d4`.

**How numbers are marked:** **[measured]** here, see [Measurements](#measurements). **[repo]** published in this
repository. **[calculated]** from those two. **[estimate]** not measured.

## Short version

- Today WS-10 seals what WS-3 stored. A line changed or removed between WS-1 and WS-3 leaves no trace.
- **Recommendation, in this order:** first a separate Redis user for each service. Then option B: WS-1 numbers every
  line it hands on and signs a short statement over each batch (every 5 seconds or 1,000 lines), and WS-10 seals the
  statements. The stored event **keeps the original record**, and a check parses it again. WP-5 is dropped.
- A new command then says for a period which lines were changed, are missing or were planted, whether each event is what
  the parser makes of its line, and **for which minutes nothing can be proven**.
- **Without the kept record B is not worth building.** Whoever can write to the bus could take out a line and put
  their own event in its place, with the same id and number, and the check would say "clean".
- It **reports** tampering afterwards. It does not prevent it, and it does not catch a sender that lies, a line lost
  before WS-1 has it, a changed score or alert, or someone who controls WS-1.
- **A harmless crash of the collector raises an alarm too**, because the check cannot tell it from an attack.
- New storage at 100 events/s: about 4.4 GB a day, of which 0.36 GB is the sealer's log, which nothing deletes today. At
  500 events/s: about 22 GB a day, of which 1.8 GB is the log **[calculated, before compression]**.

## What the code does today

| Fact | Where |
|---|---|
| WS-1 gives a syslog line a random id and the time in seconds. No hash is stamped | `services/ws1-collectors/collectors/syslog_dispatch.py:158-165` |
| The text is decoded with replacement and loses its line ending first, so it is not always the bytes on the wire | `services/ws1-collectors/collectors/syslog_udp_server.py:325`, `syslog_tcp_server.py:350`, `:407`, `:444` |
| Over HTTP, `raw` is the parsed JSON record, not the bytes sent | `services/ws1-collectors/collectors/http_json_collector.py:762`, `:1293` |
| WS-2 makes one event or none from a line. No event means a dead letter, never a silent drop | `services/ws2-normalization/main.py:156`, `:377-387` |
| The dead letter keeps the whole original record | `services/ws2-normalization/main.py:340`, `:356-362` |
| WS-3 seals after the write and before the ack, and only what it stored | `services/ws3-indexer/main.py:108-109`, `:174` |
| WS-3 drops an event it cannot route, without a dead letter | `services/ws3-indexer/main.py:107`, `:129` |
| **No parser stores the raw line.** The evidence package looks for it in `siem.raw` or `raw` and finds nothing | `services/ws3-indexer/evidence_package.py:146-153` |
| The hash and leaf functions for raw lines exist since WP-1 and have no caller in a service | `services/shared/sealing.py:33`, `:79`, `:133` |
| WS-1 already signs some records for WS-2 (HMAC), only from senders with their own token or certificate | `services/shared/sender_auth.py:53`, `syslog_dispatch.py:167-173` |

Generic syslog events hold the message part of the line in `message` (`parsers/generic_syslog.py:191`, `:228`), after
control characters were removed (`services/ws2-normalization/main.py:208`). That is not the exact line either.

## 1. The threat

"Yes" below means: found afterwards, and provable. Only C can also refuse a bad line before detection reads it.

A = hash per line (WP-5 as planned). B = signed batches **with the original record kept on the event**, as recommended.
C = signature on every line.

| Who, where | Today | A | B | C |
|---|---|---|---|---|
| **The sender lies**, or a stolen sender token is used | no | no | no | no |
| **On the network** before WS-1 (plain UDP or TCP syslog can be forged or dropped) | no | no | no | no |
| **Inside WS-1 before the record is handed on:** kernel buffer, full queue (`syslog_udp_server.py:394-396`), rate limit without a spool, or with a full one (`syslog_dispatch.py:274-280`) | counters only | counters only | the counts are signed, the lines are not named | counters only |
| **Bus, line changed** in `raw.events` | no | only if the writer leaves the hash as it was, or comes after WS-10 has read the line: the hash is unsigned | yes | yes |
| **Bus, `source_type` or another field changed**, so another parser is used | no | no: the leaf covers the text, id, tenant and time (`sealing.py:133`) | yes | yes |
| **Bus, line planted** | no | no | yes | yes |
| **Bus, event planted** in `normalized.events`, past WS-2 | no | yes: no leaf has its id | yes, by the id rule in section 3 | yes |
| **Bus, line removed** before WS-10 reads it | no | **no** | yes | yes, once a later line arrives |
| **Bus, line removed** after WS-10 read it | no | yes: a leaf without an event | yes | yes |
| **WS-1's spool file** or its `.dead` file: a line changed or taken out on disk | no | no | yes, a missing line within the hour | changed: yes; taken out: once a later line arrives |
| **WS-2 loses a line**, or WS-3 drops an unroutable event | no | yes | yes | yes |
| **The event's content changed after the parser**, another event put in its place with the same id and number, or the line filed in the error pile | no | no | yes, by parsing the kept record again | only if the record is kept too |
| **A whole run of WS-1 hidden:** all its lines and all its statements | no | no | shown as minutes without proof, not as tampering | no, until a later line arrives |
| **Score or alert changed** (`services/ws4-detection/main.py:414`, `:532`), or `reputation` and `location` of an address | no | no | no | no |
| **Forged "new device" note** in the name of WS-6 | no | no | shown as not proven, not as forged | same |
| **OpenSearch changed after storage** | yes, since WP-4 | yes | yes | yes |
| **WS-1 taken over**, or its key stolen (lines sealed before that stay provable) | no | no | no | no |
| **WS-10 taken over, or the host's admin** | no | no | no | no |

Who can reach the bus is in ADR-013, "Who can write what" (line 53): anyone who reaches Redis, whose password is
optional and unset by default. With a password set, every service still shares that one password
(`infra/docker-compose.yml:145`), so one taken-over service can do everything in the bus rows.

**Each "no" and its path to yes**

| Limit | Path to yes |
|---|---|
| A lying sender | None in FENGARDE: a seal proves what arrived, not that it is true. A second source that saw the same thing helps |
| Network before WS-1 | Syslog over TLS with client certificates, or a token per sender; both exist |
| Lines lost inside WS-1 | Name the shed lines too, for the price of hashing them during a flood; turn on the spool |
| Score or alert changed; or WS-4 was given another event than WS-3 | Run the rules again over the stored, checked events and compare the alerts |
| Forged device note | WS-6 numbers and signs its notes like a collector, with the same library and its own key |
| WS-1 taken over | Signing at the source, by the sender's own agent |
| Host admin | A copy outside the host (ADR-013 Amendment 4). The statements lie in the same store, so they go along |

## 2. The options

**A. Hash per line at the entrance (WP-5 as planned).** WS-1 adds `meta.raw_sha256`. WS-10 reads `raw.events` with
its own consumer group, hashes the text again and seals one leaf per line (`contracts/bus-topics.md:107-110`).

- For: smallest change, already accepted, functions exist.
- Against: unsigned, so it stops no one who can write to the bus. No numbers, so a line removed early is invisible.
  WS-10, which holds the signing key, would read all log content; today it gets hashes and document ids only
  (ADR-013:170). While WS-10 is down, Redis must keep every raw line, because a stream is trimmed only once every group
  has acked (`services/shared/bus.py:708`).

**B. Signed batches from the collector.** WS-1 numbers each line, keeps its hash, and closes a batch every 5 seconds
or 1,000 lines. It signs one statement per batch with its own Ed25519 key and sends statement and hash list on a new
topic `seal.raw`. WS-10 checks both, stores them, and seals one leaf per batch.

- For: finds changed, planted and removed lines. WS-10 still sees no content. Smallest log.
- Against: a new key on the service that faces the network, a new topic, a new store file. A crash of WS-1 leaves up
  to 5 seconds of lines without a statement, and even a harmless one raises an alarm.
- **With or without the record.** The event can carry only the line's number and hashes, or the whole original record
  (`source_type`, `raw`, `meta`). Only with the record can anyone check the event's *content*. It has to be the whole
  record and not only the text, because `source_type` and `meta` decide which parser runs.

**C. Collector's signature on every line.** WS-1 numbers and signs each line. WS-10 reads `raw.events` as in A and
checks each signature; WS-2 can check too and refuse a bad line **before detection sees it**.

- For: the only option that can stop a planted or changed line at once. Nothing is open after a crash.
- Against: the most expensive in every column, and it keeps A's drawbacks for WS-10 and Redis.
- An HMAC instead of a signature costs 3.5 µs instead of 42 µs **[measured]**, but WS-2 and WS-10 then hold the key
  that makes it, and nobody outside can check it.

### What each option costs

Mean line: 115 characters, the mean of the four valid syslog samples in `services/ws1-collectors/mocks/`. Larger JSON
records change the share, not the added bytes.

**Per line, in bytes**

| | A | B, record kept | B, hashes only | C | Basis |
|---|---|---|---|---|---|
| Added to the record on `raw.events` (325 today) | 82 | 100 | 100 | 239 | [measured] |
| Added to each copy of the event (791 today) | 82 | 471 | 265 | 404 | [measured] |
| Extra bus traffic, written plus read | 1,350 | 2,670 to 2,730 | 1,640 to 1,700 | 3,430 | [calculated] |
| Same, against today's roughly 6,000 per line | +23 % | +45 % | +28 % | +57 % | [calculated] |
| Sealer's log | 222 | 41 to 59 | 41 to 59 | 322 | A [measured], others [calculated] |
| OpenSearch, beside the event | 300 (a receipt) | 1 to 16 | 1 to 16 | 300 | receipt size [repo, estimate] |

B adds *more* bus traffic than A. Nearly all of it is what the event carries, because an event is written twice and
read three times (`normalized.events` by WS-3 and WS-4, `scored.events` by WS-3). A and C also add one more read and
ack per line on `raw.events`; B adds one message per batch instead. The message to the AI stage does not grow, because
the kept record is left out there (section 5).

A and C are shown as they would be without a kept record. To check an event's content they would need it as well, about
400 bytes more per copy for A. They include one receipt per line, which the `seal.receipts` contract provides for.
Without receipts they would save 370 bytes on the bus and 300 in OpenSearch, but finding a line's leaf would then mean
searching the log.

**By event rate** (B: 50, 500 and 1,000 lines per batch)

| | 10 events/s | 100 events/s | 500 events/s |
|---|---|---|---|
| **All new storage per day**, log, events and receipts | | | |
| A | 0.52 GB | 5.2 GB | 26 GB |
| **B, record kept** | **0.47 GB** | **4.4 GB** | **22 GB** |
| B, hashes only | 0.29 GB | 2.7 GB | 13.2 GB |
| C | 0.89 GB | 8.9 GB | 44 GB |
| **Of that the sealer's log**, which nothing deletes today: A / B / C | 0.19 / 0.05 / 0.28 GB | 1.9 / 0.36 / 2.8 GB | 9.6 / 1.8 / 13.9 GB |
| The log per year: A / B / C | 70 / 19 / 102 GB | 700 / 132 / 1,015 GB | 3.5 / 0.65 / 5.1 TB |
| Kept records after 90 days, B | 37 GB | 366 GB | 1.8 TB |
| Extra bus traffic, kB/s: A / B kept / B hashes / C | 14 / 27 / 17 / 34 | 135 / 267 / 164 / 343 | 676 / 1,330 / 817 / 1,716 |
| Redis backlog per hour that WS-10 is down: A / B / C | 17 / 3 / 25 MB | 166 / 21 / 249 MB | 832 / 103 / 1,246 MB |

All **[calculated]**, before OpenSearch compresses anything and without replicas. For scale: the sealer's log grows
today by about 1 GB a day at 10 events/s and 9 to 15 GB at 100 [repo, estimate] (`docs/guides/sizing.md:202`), and
nothing is pruned. An idle collector adds one empty statement a minute, about 2.6 MB a day.

**Processor time and ceilings in events per second**

| | A | B, record kept | C |
|---|---|---|---|
| WS-1, per line | 1.6 µs | 27 µs | 65 µs |
| WS-2, per line | 1.6 µs | 5 to 11 µs, for writing a larger event | 217 µs if it checks signatures |
| WS-1 at 500 events/s, share of one core | 0.1 % | 1.3 % | 3.3 % |
| WS-2's ceiling, about 2,100 events/s today [repo] | about 2,090 | 2,050 to 2,080 | about 1,440 |
| WS-10 at 500 events/s, share of one core | about 1.5 % | under 1 % | about 12 % |
| WS-10, leaves per second in batches of 1 / 13 / 100 / 500 | 810 / 6,700 / 25,000 / 45,000 | about 600 batches a second | below 4,800, the signature check alone |
| The daily check, processor time per day at 10 / 100 / 500 events/s | cannot check content | 3 to 5 min / 25 to 50 min / 2 to 4 h | cannot check content |

The rows per line and per second are **[measured]**, or sums of measured pieces; the shares are **[calculated]**. The
check needs 0.18 to 0.35 ms per event **[measured]**, plus reading from OpenSearch, which I did not measure. The
WS-2 ceilings are **[estimate]**: a time from this container added to a throughput from the laptop in the sizing guide.

**The risk that no table shows:** Redis was the limit at 500 events/s. It used 78 to 88 % of a core in short ramps
(`docs/guides/sizing.md:138`) and **94 % in the 12-minute run**, on a busy host (`:139`). B with the record kept adds
about 45 % more bytes to that bus. My Redis test measured the server alone, so it is good for comparing options and not
for saying whether 500 events/s still holds. I would not promise it before a run on the live stack (step 8).

## 3. How a line and its event are tied together

This describes option B with the record kept.

**On the line.** WS-1 adds `meta.raw_ref = {run, seq, salt}`: `run` is a random number for this start of the
collector, `seq` counts up from 1, `salt` is 16 random bytes. WS-1 keeps one hash per line over `run`, `seq`, `salt`,
and one hash over the whole record (`source_type`, `raw` and `meta`). The exact formats, and what building them
changed, are in ADR-013, Amendment 5.

**A line gets its number before it goes to the bus *or to the spool*.** This matters: a line over the rate limit goes to
the spool at `syslog_dispatch.py:274-275`, before the send at `:282`, and the spool later sends the stored record as it
is (`syslog_udp_server.py:458`). With a number given only at the send, 8 of 10 lines reached the bus without one in my
run with the real dispatcher and spool, and would have looked planted. With the number given first it was 0 of 10. UDP,
TCP and HTTP share one counter. (The syslog spool is off in the shipped Compose file, `infra/docker-compose.yml:178`.)

**On the event.** WS-2 copies the record as it received it, before an adapter rewrites it
(`services/ws2-normalization/main.py:170`), into `siem.raw_record = {source_type, raw, meta}`, and adds a short hash
of its own parser code and settings as `siem.raw_parser`. WS-3 stores the event and seals it as today, so both are
sealed with it.

**The statement**, signed by WS-1, 547 bytes **[measured]**:

```json
{"scheme": "fengarde.seal.raw-batch.v1", "tenant_id": "default", "collector": "<key id>", "run": "<16 hex>",
 "batch": 17, "prev": "<hash of the statement before>", "first_seq": 16001, "count": 1000, "root_hash": "<64 hex>",
 "opened_ms": 0, "closed_ms": 0, "not_handed_on": [], "final": false,
 "spooled": [], "parked": [], "replayed": [], "held": null, "not_sealed": [],
 "counts": {"empty": 0, "shed": 0, "dropped": 0, "queue_full": 0, "kernel_drops": 0}}
```

`not_handed_on`, `spooled`, `parked`, `replayed` and `held` name a run and its line numbers, because a line can be
spooled in one run and sent in the next. An entry looks like this: `{"run": "<16 hex>", "lines": [[16010, 16014]]}`.

- `parked` are lines that WS-1 moved from the spool to its `.dead` file, because the bus refused them while it took
  others (`services/ws1-collectors/collectors/spool.py:462`).
- **`held` lists every line that WS-1 finds in both files**, at each start and then once an hour. Watching the order of
  sending would not be enough: a line taken from the end of the file may never be passed over, and the order in the
  file is not always the order of the numbers **[measured]**.
- `not_sealed` names batches that WS-1 had to give up itself.

In a flood these lists take up to about 20 bytes per spooled line **[estimate]**. A long list then travels beside the
statement, like the hash list, and the statement holds its hash.

**The first statement goes out as soon as WS-1 starts, and there is at least one every 60 seconds, also without any
line.** Each one begins where the last one ended, so the statements cover the time without a hole, and a hole means
something.

The hash list beside it has 40 bytes per line: the line's hash, and a tag of 8 bytes from a hash over `run` and the
event id. The tag lets the check find the event's sealed entry even after the event was deleted. **The signed root must
cover all 40 bytes of an entry, tag included.** Otherwise someone on the bus could swap a tag and plant an event that
fits it. With the whole entry under the root, WS-10 refuses such a list. This costs about 1.1 µs more per line in WS-1
and in WS-10 **[measured]**.

One collector process serves one tenant (`services/shared/envelope.py:55`), so a statement covers one tenant. Two
collectors have two runs and two keys.

### What the check compares

1. **Number:** every line in a signed list has exactly one event or dead letter, and no event has a number that is in
   no list. Two signed lines with the same id are listed as "sent again", without a finding or an alarm. A second
   event for the same line is a finding, unless both are numbered parts.
2. **Record:** the kept record has the hash that WS-1 signed.
3. **Id:** the tag fits the event's own id. Records are readable on the bus, so without this rule anyone could plant an
   event with a copied one.
4. **Content:** WS-2's own code parses the kept record again, and the result must equal the stored event. Left out are
   the fields that are added after the parser or come from lists that change: `siem.score`, `siem.time_clamped`
   (`services/ws4-detection/main.py:414`, `services/ws4-detection/engine.py:363`), and `reputation` and `location` of
   an address. `siem.sender.auth` is compared with the signed record. **Records in the error pile are parsed again
   too:** if the parser accepts one, that is a finding. Otherwise someone on the bus could hide a line by filing it
   there.
5. **Time:** the statements of every known collector cover the whole period.

The answer has three grades:

- **Found:** one of rules 1 to 4 is broken; **a batch or line number jumps inside one run**; the statement that a new
  run names as its predecessor is missing; two statements contradict each other; or a run ended without its last
  statement.
- **Not proven:** a time without statements between two runs; batches that WS-1 itself reported as given up; a line
  that waits in the spool; a line that WS-2 or WS-3 has not confirmed yet; a record without a number from WS-6; an
  event from another parser version; a field that depends on WS-2's clock.
- **Clean:** neither of these. The check never says "clean" for a period with a part that is not proven.

A jump inside a run is a finding because a restart cannot cause it: a restart begins a new run. WS-1 reports every
batch it gives up itself, and sends waiting statements in their order. A finding still does not prove an attack: a
crash of WS-1 or data lost by Redis gives one too. The finding says how many lines are gone, because the next
statement names its first line number.

**Rule 4 needs a parser that gives the same answer twice.** Three parsers do not, because they use WS-2's own clock:

| Parser | When | What happens today |
|---|---|---|
| `generic_syslog.py:102-103` | the date in the line does not exist: "Feb 30", hour 29 | the time is the moment of parsing |
| `generic_syslog.py:98` | a line without a year, which is every line in the old syslog format | the year is the one at the moment of parsing. A line received just before New Year and parsed just after gets a time a year ahead |
| `sysmon.py:338`, `windows_eventlog.py:419` | `TimeCreated` is there but cannot be read | the time is the moment of parsing |

The first two also hit lines declared as Cisco, SSH, Siemens, RuggedCom or CEF, because a line that those parsers
decline goes to `generic_syslog` (`services/ws2-normalization/main.py:192`). **So any sender could make the check
report tampering, at will, with one bad date.** An earlier version of this text said it was enough to set the clock to
the time of receipt. That was wrong: WS-2 parses later than WS-1 receives. My model had missed it, because it ran WS-2
at the time of receipt too. Two changes close it:

1. **The parsers take every time from the record** (step 0b): the time of receipt when the line's own time cannot be
   read, and the year that brings the line closest to the time of receipt. This is worth doing without sealing: today
   such an event gets another time whenever it is parsed again.
2. **The check does not trust that every parser does so**, plugins included. When an event differs, it parses the
   record again with the clock set to another year. A field that changes with the clock is "not proven"; any other
   difference is still a finding.

The parser must also be the same version, which is what `siem.raw_parser` is for. An event that names another version
is "not proven" until the check runs with that version. On a day without an update there should be none, so the daily
run raises an alarm for it. I gave every one of the 23 source types a date that does not exist, or a plain sample if
the type reads no date, and parsed it at two times: only the three parsers above gave different events.

### Case by case

| Case | What happens |
|---|---|
| **One line, one event** | The event's record names the line. This is every event today |
| **One line, several events** | No parser does this now, and it would need ids of its own, since the event id is the document id (`services/ws3-indexer/router.py:193-198`). Each event then carries the same record plus `part: 1/3`, and its id is the line's id with the part added, so that the id rule still holds |
| **One line, no event** | WS-2 sends it to `raw.events.deadletter` with its number. The check lists it as "refused, in the error pile". Two shapes must be read: WS-2's own and the runner's, which puts the record one level deeper (`services/shared/runner.py:338-341`) |
| **Error pile put back into the queue** | `tools/dlq_peek.py --requeue` sends the *entry* back, and that is not the original record. **WS-2's own entries** come back with two more fields, `errors` and `deadletter` (`services/ws2-normalization/main.py:356-362`). `source_type`, `raw` and `meta` are the same, so number and hash still fit, and WS-2 must copy only these three. **The runner's entries** come back inside their wrapper, addressed to the group that failed on them. Since 2026-12 the runner opens the wrapper (`open_requeued`, `services/shared/deadletter.py`) and WS-2 gets the original record, so nothing is left to build for them. All services must be updated before a requeue |
| **Error pile emptied** | The line then reads "missing". Whoever empties the pile must keep the check's report first |
| **Delivered twice by the bus** | Same id, same number: one event, no finding. WS-10 drops a second copy of a statement, and raises an alarm if the same batch number comes with other content |
| **Sent twice by the source** | Two lines with two numbers. Without a resend key: two events, as today |
| **Sent twice with an HTTP `X-Fengarde-Idempotency-Key`**, for example an ordinary retry after a 429 or 503 | The same event id, so two lines and one event. Two signed lines with the same id are listed as "sent again", without a finding or an alarm. That hides nothing: the id is a hash over the key and the record itself (`http_json_collector.py:735-745`), so both lines have the same content. If neither has an event, both are missing |
| **WS-2 or WS-3 is behind or was down** | A line that WS-2 or WS-3 has not confirmed yet is "not proven: still in the queue". The check looks for the line itself on `raw.events` and `normalized.events`, so a line taken out of the queue is still "missing". It reads the queues before the events, so that a line on its way is not called missing |
| **Over the rate limit, or sending fails: line goes to the spool** | It has its number already and is listed under `spooled`, later under `replayed`. **Until then the check says "not proven: waiting in the spool since ...". If the line has no event and the next `held` list does not name it, it is "missing"**, so a line taken out of the file is found within the hour. The same holds for a line in the `.dead` file, which WS-1 tries again from time to time (`services/ws1-collectors/collectors/spool.py:551`) |
| **Refused by the spool, or no spool** | A line that got a number is listed in `not_handed_on`: a loss that WS-1 admits. If Redis had taken it after all, its event is there and counts as normal. Without a spool, a line over the rate limit gets no number and is only counted (`shed`) |
| **A statement is removed inside a run**, with or without its lines | Found: "batch 3 is missing, lines 6 to 10". WS-10 sees the jump as soon as the next statement arrives and raises an alarm then |
| **Collector stops normally** | It closes the batch with `final: true`. **The time until its next start is "not proven"**, because a stopped collector and one whose restart was hidden look the same from outside |
| **Collector is killed** | Up to 5 seconds of lines are in no statement. Their events read "in no signed batch", and a line planted with a number from that gap reads the same. **This is a finding, also after a harmless crash**: the check cannot tell the two apart, the operator can, from the container's log. The waiting file below makes sure that a statement which was signed is not lost with the crash |
| **The waiting file is put back to an older state** | If the run in between reached WS-10, two statements name the same predecessor: a finding. If that run was hidden completely, the time without statements is still there: "not proven", with its start and end |
| **The waiting file is lost** | The first statement says so (`prev: null`). The check reports once that this run names no predecessor |
| **`seal.raw` cannot be written** | Collecting goes on. WS-1 writes each statement with its list to a small **waiting file** on the `ws1-spool` volume (`infra/docker-compose.yml:188`) before it sends it, and keeps the last one there. **When the bus is back, WS-1 sends the waiting statements first, oldest first, never a later one before an earlier.** After a restart it does the same; WS-10 drops copies. So a new run always knows its predecessor. The limit is 1,000 statements, about 50 MB (proposal). Beyond it WS-1 drops the oldest and names them under `not_sealed`: "not proven", with the line numbers |
| **A date that does not exist, or a line around New Year** | Same event again, so clean, once the parsers take the time from the record. With a parser that does not: "not proven: the time depends on WS-2's clock", never a finding |
| **Records not from a collector** | WS-6's "new device" notes (`services/ws6-inventory/bus_consumer.py:89-93`) and WS-1's demo seed (`services/ws1-collectors/main.py:129`) have no number. **Anyone who can write to the bus can forge such a note, and the check cannot tell.** It counts them as "not proven", next to WS-6's own count of new devices. Any other source type without a number is a finding |

### The collectors' keys

The sealer's own key is made by a one-shot container and never leaves its volume
(`services/ws10-sealer/INTERFACE.md:46`). The collector's key works the same way, with one more question: how does
WS-10 learn it?

| Question | Answer |
|---|---|
| **How is it made?** | A one-shot container `ws1-seal-keygen` **(new)** writes the private key once to a volume that only WS-1 mounts |
| **How does WS-10 learn the public key?** | From a file, never over the bus. `collector-keys.txt` **(new)** has one line per key: public key, tenant, name, and optionally an end or "stolen since". In Compose the one-shot writes the first line. For a collector on another host the operator adds the line that the one-shot prints. The file lies on its own volume, which WS-10 and the check mount read-only. It must not lie next to the tenant list, because WS-3 may write there (`infra/docker-compose.yml:276`). WS-10 reads it again when it changes, as it does with the tenant list (`services/ws10-sealer/INTERFACE.md:111`) |
| **How does an investigator learn it?** | WS-10 seals every new or changed line of that file as an entry of its own in the tenant's log. Whoever trusts the sealer's key can then follow it to the collector's key, and a key added later in secret shows |
| **How is it replaced?** | Make the new key, add its line, restart WS-1, set an end on the old line. The first statement with the new key names the last one with the old key. Old lines stay in the file for good, so old statements stay provable, as with the sealer's retired keys (`services/ws10-sealer/main.py:136`). **The end is judged by the collector's own clock,** so that statements that waited out an outage still count. Whoever still has the old private key can therefore sign later and date it back, and it is accepted. So destroy the old private key; in doubt mark the line "stolen since" instead |
| **What if the key is lost?** | Nothing old is lost: checking needs only the public key. WS-1 keeps collecting and numbering, but cannot sign, so everything until the new key is in place is "not proven", and WS-10 raises an alarm after 5 minutes without a statement. Then replace it as above |
| **What if it is stolen?** | Mark the line "stolen since" with a time. WS-10 refuses the key from then on. Statements that WS-10 sealed before that time stay provable, by WS-10's clock; later ones count as "not proven" |
| **What if a statement comes with an unknown key?** | WS-10 does not seal it, raises an alarm and puts it in an error pile, which holds only hashes. If the operator had only forgotten the line, the pile can be put back once it is added. I tried this in the model: clean afterwards |

**Two rules for building it.** (1) `doc_of_input` refuses a leaf type it does not know
(`services/shared/seal_tiles.py:269-271`), and WS-10 then stores a gap instead of the input, which moves `map_from` up
for good (`services/ws10-sealer/service.py:145-148`). I checked this: a batch leaf is not storable today. So the readers
must learn the new types first. (2) `seal_lost.py --upto` rebuilds lost leaves from receipts and accepts document
receipts only (`services/ws3-indexer/seal_lost.py:170-182`). WS-3 must therefore store the statements, so that a lost
batch leaf can be rebuilt. Option A has the same problem for every line, because a raw receipt has no receive time
(`services/ws3-indexer/seal.py:303-304`).

### Does it find what it says?

I built option B as a small model with the real `normalize_one` of WS-2 and real Ed25519 keys. It is not committed and
not the product. WS-2 runs 2.5 seconds after the receipt in it.

| Done to 12 lines | The check said |
|---|---|
| Nothing; a line delivered twice; a statement delivered twice; a line in the error pile | clean |
| Text changed; `source_type` changed | found: line 4 was changed |
| Line removed | found: line 4 is missing |
| Line planted without a number, or with an invented one | found: no number; in no signed batch |
| Event planted after WS-2 with a copied record | found: the line belongs to another id |
| The same, with the tag in the list swapped to fit | found: list refused, batch 2 is missing, lines 1 to 5 |
| The same, with an id that happens to fit (tried with a tag of 1 byte) | found: second event for line 1 |
| **Event replaced by another with the same id and number, record not kept** | **clean: not found** |
| The same, record kept and parsed again | found: event of line 4 is not what the parser makes of it |
| The same, and the kept record changed to match | found: line 4 was changed |
| Line sent again under the same id, also when one of the two copies was lost on the bus | listed: sent again, no finding |
| Both copies lost | found: both lines are missing |
| WS-2 down, lines 9 to 12 still in the queue | not proven: those four lines |
| The same, and line 10 taken out of the queue | found: line 10 is missing |
| Bus outage while WS-1 runs, waiting statements sent oldest first | clean, no alarm. **With a later one first: a false jump alarm** |
| **One batch message removed inside a run, with its lines, or without them; its list replaced** | **found: batch 3 is missing, lines 6 to 10** |
| A batch that WS-1 gave up itself and reported | not proven: batch 3, lines 6 to 10 |
| Collector killed, checked 2 minutes later | found: lines 11 and 12 in no signed batch, run not closed |
| Killed before the last statement was sent | found: run not closed. No line is missing: the next start sends the statement |
| A good line filed in the error pile | found: the parser accepts it. Without parsing error piles again: **clean** |
| Newest lines removed together with their statements, checked 2 minutes later | found: run not closed; not proven: everything after the last statement |
| First run hidden after a restart | found: the statement before is missing; not proven: 14 s |
| Lines spooled and replayed, in the same run or in the next one | clean |
| **A line taken out of the spool file: one from the middle, or the last one** | not proven until the next `held` list, then **found: the line is missing** |
| **A line deleted from the `.dead` file** | the same |
| **"Feb 30", hour 29, a bad `TimeCreated` for Windows and Sysmon, a line at New Year**, parsers as they are | with the rule published before: **false findings for all of them**. With the second clock: not proven, for the time only |
| Such a line, and its text changed as well | found: not what the parser makes of it |
| Such lines, with the parsers changed as in step 0b | clean |
| Clean restarts, 20 s and 10 s | not proven: those 20 s and 10 s |
| Clean stop, then a restart that was hidden completely | not proven: no statement for the last 61 s |
| Old waiting file put back, the run between hidden completely | not proven: no statement for 41 s |
| Old waiting file put back, the run between was sealed | found: two statements name the same predecessor |
| Key replaced | not proven: the 4 s of the restart |
| Key not on the list; ended key used again | alarm, and found: lines in no signed batch; alarm |
| Forged device note | not proven: 1 record without a number (`inventory_diff`) |
| **Only the score changed** | **clean: not found** |

## 4. What an investigator can prove

| Statement | Command | State |
|---|---|---|
| This event is what FENGARDE stored, as of a signed time | `fengarde-verify package.json --trusted-key HEX` | exists (`tools/verify_evidence.py:415`) |
| This event came from line N of collector X, which had exactly this text and arrived between two times | the same command; the package then also holds the record, the statement and the collector key's entry | **(new)**, step 7 |
| From 10:00 to 11:00, **by the collector's clock, in UTC**: every line that WS-1 numbered has exactly one stored event or dead letter, no stored event has a wrong number, and every event is what this parser version makes of its record | `python tools/raw_check.py --tenant T --from 2026-12-24T10:00Z --to 2026-12-24T11:00Z` | **(new)**, step 5 |
| The same for every day, without anyone asking | the daily run of that command, with an alarm | **(new)**, step 6 |

**What the third row does not say.** It does not cover the score, the alerts, `reputation` and `location`, or whether
WS-4 was given the same event as WS-3. Device notes from WS-6, lines still in the spool or the queue, and minutes
without a statement are listed as "not proven" in the same answer, never left out. A line that was sent again shares
one event with its first copy and is listed as such.

**Which clock.** `--from` and `--to` select lines by the times in WS-1's signed statements. A planted event can claim
any time, so events are not selected by their own: the check takes every event that WS-10 sealed between the last
checkpoint before the period and the first one after it, by WS-10's clock. If the two clocks are more than 5 minutes
apart, the answer says so.

**Where it runs.** In a container of its own from WS-2's image, which already holds the parsers and `tools/`
(`services/ws2-normalization/Dockerfile:3-6`). WS-3's image has no parsers (`services/ws3-indexer/Dockerfile:3-5`). It
mounts the sealer's store read-only and reads OpenSearch, the two queues and the error piles. It works hour by hour,
because one hour at 500 events/s is already 72 MB of line hashes. Exit codes follow `seal_lost.py`: 0 clean, 3
something found or not proven, 2 no answer possible.

The package grows by about 3 kB per event: the statement, about 10 hashes up to the batch, about 24 up to the
checkpoint **[calculated]**.

**What the investigator must not claim**

- Not that the log is true, only that this text arrived.
- Not that the source sent nothing else. The counts in the statement say how many lines WS-1 had to give up.
- Not the exact time. The times are WS-1's clock, to within one batch. WS-10's checkpoint gives a second, later time
  from another service, mostly on the same host.
- Not which address a syslog line came from. That address is only the bus key and not in the record
  (`syslog_dispatch.py:282`). Path to yes: put it into `meta`, which the hash covers.
- Not that a file on the device matches. The device's own log file often lacks the `<PRI>` part that goes over the
  wire, and invalid UTF-8 was replaced. Path to yes: also hash the bytes before decoding, about 1.5 µs a line.
- Not that a "not proven" period was attacked, or that it was not. A stopped collector and a hidden one look the same.

## 5. Personal data

Not legal advice. ADR-013 already recommends a legal review before anyone relies on retention.

**A hash of a line can be personal data.** A syslog line is guessable: a known format, a name, an address, a time.
Whoever has the plain hash can test guesses, about 650,000 a second on one core in plain Python **[calculated]**. So:

- **Option A** keeps `raw_sha256` without a salt in the sealer's `inputs.log`, which is never pruned. After the event is
  deleted at 90 days, a guess can still be confirmed, for as long as the log exists.
- **Option B** keeps the salted hash and an 8-byte tag. The salt lives on the event and is deleted with it. After that
  nobody can test a guess against the **line hash**. The **tag has no salt**: whoever can guess the event's id can
  confirm the guess. For a random id, which is the normal case, that means nothing. An id is derived from the line only
  when an HTTP sender sends a resend key (`X-Fengarde-Idempotency-Key`); whoever knows or guesses that key and the line
  can compute the id and confirm the line. The document's own entry in the sealer's log holds the same id in the clear,
  today and without this design, so the tag gives away nothing that is not there already (ADR-013:1003, :1033). This
  matters most for a copy in a locked bucket, which cannot be erased early.
- **Could the tag get a salt?** Yes, for no extra byte, but it would keep no promise: the id next to it in the
  document's entry can still be tested. And it would cost the answer "stored and sealed, content deleted since", because
  without the salt nobody finds the document's entry for a deleted line. **What would keep the promise** is an id that
  cannot be guessed: WS-1 derives it with a secret key (HMAC instead of a plain hash). Then neither the tag nor the
  document's entry can be tested without that key. Cost: about 0.7 µs more per line that has a resend key
  **[measured]**, nothing per line otherwise; one more secret that every WS-1 behind one address must share and keep
  over restarts; and at the change, a batch sent before it and sent again after it is stored twice. Not decided and not
  built; it is a change to WS-1 of its own and helps without this design too.
- Whether a salted hash without its salt still counts as personal data is a question for a lawyer. The technical
  statement is only: the line hash can no longer be tested, and the tag only as far as the id can be guessed.

| Where | Holds | Must go when | Changed by this design? |
|---|---|---|---|
| Event in OpenSearch | content, and new: **the whole original record**, with the salt | 90 days, `events-bank-*` 400 days | same date, but more content |
| The same event on `normalized.events` and `scored.events` | now also the original record | when every group has acked | same date, but more content |
| Their error piles, `normalized.events.deadletter` and `scored.events.deadletter` | the whole event (`services/shared/runner.py:338-341`), so now also the original record, **without any time limit** (`:857`) | today: when the operator empties it | more content, so they need the limit from question 7 too |
| **The AI stage:** `ai.requests` and the prompt | today the parsed event, whole: WS-4 puts it on the bus (`services/ws4-detection/main.py:562-565`) and WS-5 writes it into the prompt (`services/ws5-ai/llm_adapter.py:287-297`) | the bus as above; a model on another host (`OLLAMA_URL`) is outside our control | **must not change: WS-4 leaves the kept record out** (step 3) |
| `raw.events` | the raw line | when every group has acked | B no. A and C keep it longer while WS-10 is down |
| `raw.events.deadletter` | the raw line, **without any time limit** (`services/shared/runner.py:857`) | today: when the operator empties it | no, but the check gives a reason to keep it, so it needs a limit |
| WS-1's spool and its `.dead` file | the raw line | after replay; `.dead` by hand | no |
| Hash lists and statements at WS-10 | salted hashes, counts, times | proposal: lists after 400 days, statements stay | new |
| Sealer's `inputs.log` | document ids, hashes | open since Amendment 1 (ADR-013:1003) | no |
| Reports of the check | line numbers, ids, times, no content | proposal: after 400 days | new |

**A request to erase one person's data:** delete the events and their dead letters. The kept records and the salts go
with them, and the hash lists stay. The check then says "stored and sealed, content deleted since" for those lines,
because the tag still leads to the sealed document entry. From then on nobody can check what those events said.

**Deleting old lists is possible only with B.** The tree holds one leaf per batch, so a day's list file can go and
every proof over statements still works. With A the line hashes are the tree.

**Keeping the original record is the real change here.** It adds no new date, because it sits in the same document. It
does add content: everything that a parser ignores today would be stored, for example a password that someone typed
into the wrong field, or a name in a part of the line that no parser reads. Whoever may read events may then read that
too. The record also needs escaping wherever it is shown, because WS-2 removes control characters from events on
purpose. A sealed package of a closed incident (ADR-013 WP-6, 365 days) would carry the record longer than the event.

**It must not reach the AI model.** WS-4 hands the whole event on today, so a kept record would go along. I tried it
with the real WS-2, WS-4 and WS-5 code and a stand-in for the model: a password in a field that no parser reads is not
in the prompt today, and it is in the prompt once the record is kept. So WS-4 leaves the record out of `ai.requests`.
The event on `scored.events` keeps it.

## 6. Recommendation

**In this order, after the next release:**

1. **A separate Redis user for each service.** Useful at once, also without the rest.
2. **Option B with the original record kept and parsed again**, after a small fix to three parsers (step 0b). Both or
   neither.
3. **Drop WP-5.** Its hash is not signed, so whoever can change the line can change the hash. It cannot see a removed
   line, it needs four to five times the log, and it keeps hashes that can be guessed for ever.

Settings I would fix now: 5 seconds or 1,000 lines per batch, at least one statement a minute, one key per collector,
and collecting never waits for sealing.

### Do I agree with the outside review?

The review proposes the same order, and B "only with raw lines kept and parsed again". **Yes, on all three points.**
The first version of this document proposed B with hashes only and the kept line as an extra. That was wrong. The
attacker B is meant for can write to the bus, and that attacker could swap an event without being found; I confirmed
it in the model. Two additions:

- **Keep the whole record, not only the line.** Which parser runs depends on `source_type` and `meta`. With the text
  alone the check could not repeat the parsing.
- **If the owner does not want to keep original records, stop after steps 0a and 0b.** B with hashes only would still
  find lines lost by mistake, but a simple count of lines in and events out does most of that for far less work.

The second round found four more holes, and all four were real: a removed batch that raised no alarm, a line deleted
from the spool, a sender that could trigger findings with a bad date, and the kept record on its way to the AI model.
They are closed above. For the spool I chose a signed list of what is still there instead of the order of sending, for
the two reasons given in section 3.

The third round found three harmless cases that would have raised an alarm: an ordinary HTTP retry, a short outage of
the bus, and a night in which WS-2 or WS-3 was down. All three were real and are corrected above.

### The strongest argument against it

**B reports an attacker that a simpler change mostly stops, and it now costs more.** Its real gain is against someone
who can write to Redis but does not control WS-1. In the shipped Compose setup everything runs on one host, so an
attacker with the host has WS-1's key too, and B says nothing. The attacker who has *only* Redis gets in because all
services share one optional password, and separate users close that door in one pull request, with no new key, store
or growth. B is eight pull requests, three of them large, where WP-5 was one of medium size, and it needs a small one
for the parsers before it. It stores every line twice, adds 45 % to the traffic of a Redis that already ran at 94 %,
and keeps personal data that is thrown away today.

**It is also easy to get wrong.** Three rounds of review and my own checks found ten mistakes in the rules on paper:
four ways to hide something, one attack that was only noted in the report, and five false alarms, two of which a
sender could trigger. More are likely. So step 5 has to try every row of the model on the real services, and the claim
comes last.

**Why I still recommend B.** Separate users narrow the circle, but they do not close it. I tested them on Redis 7.0.15:

| Tried with a user of its own | Result |
|---|---|
| WS-1's user: delete an entry, shorten the stream, or delete the whole stream | refused |
| WS-1's user: **add an entry with a length limit, which pushes older ones out** | **allowed: all 10 older entries were gone** |
| WS-1's user: add an entry and set the oldest one that may stay | **allowed: the stream was empty afterwards** |
| A rule that forbids only the limit | does not exist: Redis refuses it as unknown |
| WS-2's user: write to `raw.events` | refused |
| WS-2's user: confirm lines as done without working on them | allowed |

So **every service that may write to a stream can also empty it.** For `raw.events` these are WS-1, WS-6 and WS-3,
which trims all streams (`services/ws3-indexer/main.py:820`). WS-4 may rewrite every stored event through
`scored.events`, where the last version wins (`services/ws3-indexer/main.py:442`); that is its job. Only signed
statements and the kept record show such a thing afterwards. They also show lines lost by mistake: a bug in WS-2, an
unroutable event, a stream trimmed by hand. And an investigator who asks "how do you know nothing was removed?" gets
evidence, not a configuration file.

**What would change my mind:** the owner does not want to keep original records; or the live run shows that Redis cannot
carry the larger events at the rate that matters. If a planted line must never reach detection at all, only C does that.

### Steps, one pull request each

Sizes as in ADR-013. The order matters: readers first, WS-1 last among the services.

| # | Pull request | Size | Tests |
|---|---|---|---|
| 0a | One Redis user per service. Separate work, useful without this design. The guide says plainly that a writer can still empty its own stream | M | Live: each service works with its user; each forbidden write is refused; for every stream the test shows who can push older entries out by adding one with a length limit; Sentinel setup too |
| 0b | The three parsers take every time from the record, never from WS-2's clock. Also useful without this design | S | Every source type, with a date that does not exist and around New Year, parsed at two times: same event. A line from 31 December that arrives on 1 January keeps the old year |
| 1 (**built**, no service uses it) | Amendment to ADR-013 (WP-5 dropped), contract rows as planned, shared library for line hash, statement, key entry and check, `doc_of_input` knows the new leaves | M | Fixed test vectors; every field changed once must fail, each tag in the list included; property tests with odd text and deep JSON; an old store opens as before |
| 2 | WS-10 takes `seal.raw`: key file, signature, list and numbering; stores, seals, publishes the statement; alarm for an unknown key, a contradiction, a jump in batch or line numbers inside a run, or 5 minutes without a statement | L | Kill at each write; a batch removed inside a run raises the alarm when the next one arrives; a batch reported as given up does not, and neither do statements that waited out a bus outage; twice delivered; same number with other content; two statements after the same predecessor; key unknown, replaced, ended, stolen; a bad message never blocks the queue; store size as calculated |
| 3 | WS-2 keeps the original record and stamps its parser version. WS-3 stores statements; mapping, schema; `seal_lost.py` rebuilds batch leaves; of WS-2's own entries that were requeued it copies only `source_type`, `raw` and `meta`. WS-4 leaves the record out of `ai.requests` | M | **A password in a field that no parser reads is neither on `ai.requests` nor in the prompt**, and it is still on `scored.events`; record survives adapters, scoring and both kinds of dead letter, control characters included; it is deleted with the event; `--upto` proves a log with batch leaves; switch off means byte for byte as today |
| 4 | WS-1 numbers, hashes and signs: one object for UDP, TCP and HTTP, number before bus and spool, first statement at once, one a minute when idle, key one-shot, waiting file, `held` list at start and every hour, clean stop. Off by default | L | Many threads: no number twice or lost; rate limit with spool, 10 of 10 lines numbered; spool and replay across a restart; kill and restart, also before the last statement was sent; waiting file old, full or lost; bus gone and back while WS-1 runs: statements arrive oldest first; a line taken out of the spool and of `.dead`; bus down; at most 30 µs a line |
| 5 | `raw_check.py`, with the second parsing, in its own container | L | Every row of the model above on the real services, including the ones it does **not** find; every source type parsed again a year later gives the same event; a plugin that reads the clock gives "not proven", never a finding; WS-2 and WS-3 stopped: "still in the queue", never "missing" |
| 6 | Daily run and alarm | S | A removed line leads to an alert, and so does a removed batch of 5 seconds with its lines; a check that did not run leads to one too; a clean restart of a few seconds does not, nor does an HTTP retry with the same key |
| 7 | Package and `fengarde-verify`: record, statement and key entry | M | Changed statement, list path, record and key each fail; old packages verify as before |
| 8 | Run on the live stack at 10, 100 and 500 events/s, sizing guide, then the claim | S | 12 minutes per rate, on and off, no lost line, Redis load written down; no claim changes before this |

WS-1's image has no signing library today (`services/ws1-collectors/requirements.txt`). Step 4 adds the one that WS-10
already uses, with the same pinned hashes. If step 8 shows Redis at its limit, the first thing to try is to let WS-4
leave the kept record out of `scored.events` and WS-3 keep it from the first write. That saves two of the five copies.

### Questions for the owner

**All eight are decided (2026-12-25), each as recommended.** Both sides stay here, so that the reasons can be read
later.

**1. Which way do we go?** **Decided on 2026-12-25: signed batches with the original record kept; WP-5 is dropped.**

- *Build B with the original record kept, and drop WP-5.* You can show afterwards that no line was changed, removed or
  planted between arrival and storage, **except in the minutes and for the lines that the answer lists as not
  proven**. It costs eight pull requests, after a small one for the parsers, and about 4.4 GB a day at 100 events/s.
- *Build WP-5 as planned.* One pull request. It shows that a line existed, but not that none is missing, and someone on
  the bus can get around it.
- *Build neither.* No work and no growth. The published gap stays, and "nothing was changed before storage" remains
  something FENGARDE cannot show.
- **My recommendation:** build B with the record kept and drop WP-5, because it is the only one of the three that
  holds against someone who knows how it works.

**2. Separate Redis users first?** **Decided on 2026-12-25: yes.** It is being built separately.

- *Yes:* one pull request makes it much harder to get at the lines at all, and it helps every installation, also without
  sealing. It delays B by that one step, and an existing installation has to set new passwords.
- *No, B first:* the evidence comes sooner, but it would mostly report break-ins that a password per service would have
  prevented.
- **My recommendation:** yes, first.

**3. Keep the original record inside the event?** **Decided on 2026-12-25: yes.** The complete record is kept, deleted
with the event, and never sent to the AI model.

- *Yes:* the check can parse it again and see whether an event says what its line said. An investigator can show the
  exact line. It takes about 1.8 GB a day at 100 events/s on top, and it stores things that are thrown away today,
  among them personal data that no parser reads, for example a password typed into the wrong field. That part stays
  out of what the AI model gets.
- *No:* less storage and less personal data. **But then B is not worth building:** someone on the bus could swap an
  event and the check would say "clean". The answer to question 1 would be "neither", and only the separate Redis
  users and the parser fix remain.
- **My recommendation:** yes, always together with B and with one switch for both; it is deleted together with the
  event.

**4. Does each collector get its own key?** **Decided on 2026-12-25: yes.**

- *Yes:* an investigator can check the signature without trusting us, and one stolen key affects one collector. There is
  one more key per collector to keep, replace and list.
- *No, one shared secret, as WS-1 and WS-2 already have:* simpler. But every service that can check can also forge, and
  nobody outside can check anything.
- **My recommendation:** yes, a key of its own that can sign only batches, never a checkpoint.

**5. Should the check run every day and raise an alarm?** **Decided on 2026-12-25: yes, every night.**

- *Yes:* a swap or a loss is noticed the next day, while the lines may still exist at the source and the parser
  version is the same. It takes about half an hour to an hour of one core a day at 100 events/s, and someone has to
  look at the alarms. **A harmless crash of the collector raises one too.**
- *No, only on request:* no load and no false alarms. But nobody may ask for months, and by then the events are
  deleted and the check can say nothing about their content.
- **My recommendation:** yes, every night for the day before. An alarm for every finding, which includes a single
  removed batch; for more than 5 minutes in a row without proof; for a line that has waited in the spool or the queue
  for more than a day; and when the check itself did not run. Clean restarts and lines sent again only go into the
  report, and so would a run of less than 5 minutes that was hidden together with an older waiting file.

**6. How long do the hash lists stay?** **Decided on 2026-12-25: 400 days.**

- *400 days, like the other sealing records:* the store stops growing with them (about 0.35 GB a day at 100 events/s).
  After that, nobody can show for an old day that no line was missing; single events in a sealed package stay provable.
- *For ever:* that proof never ends, but the store only grows. Without the salt the line
  hashes tell nobody anything about a line; the tags still confirm a guessed event id (section 5).
- **My recommendation:** 400 days, and the signed statements stay.

**7. How long may lines lie in the error piles?** **Decided on 2026-12-25: 90 days.**

- *90 days, like ordinary events:* personal data has an end date everywhere. A line nobody looked at by then is lost.
- *No limit, as today:* nothing is lost, but original lines stay for ever, and a request to erase data has to search
  there.
- **My recommendation:** 90 days, and the check's report about them is kept.

**8. On or off in the first release?** **Decided on 2026-12-25: off at first.**

- *Off:* nobody gets more storage, more personal data or a slower Redis by an update. Few will turn it on, so problems
  show late.
- *On:* everybody has the evidence at once, but the load at 500 events/s is not proven yet.
- **My recommendation:** off at first, and on for new installations once the run at 500 events/s has passed. For
  existing ones it stays the operator's choice, because it keeps more personal data.

## Measurements

Made on 2026-12-24 in a Linux cloud container: 4 virtual cores, Intel Xeon 2.8 GHz, Python 3.13.18, Redis 7.0.15,
PyCA cryptography 50.0.1, ext4. The services ship with Python 3.12 and cryptography 51.0.1. The scripts are not
committed. **No run of the full stack was made.**

| Piece | Result |
|---|---|
| `raw_sha256` of a line | 1.6 µs |
| Raw leaf input and leaf hash | 8.7 µs |
| B in WS-1: number, salt, both hashes, line hash, tag, lock | 23.4 µs, plus 3.5 µs a line for the batch's root over whole entries |
| B in WS-2: both hashes, if the record is not kept | 11.1 µs (`normalize_one` itself: 163 µs here) |
| Writing and reading an event as JSON, today and with the kept record | 13 to 26 µs and 18 to 37 µs |
| Kept record and parser version on the event, 4 syslog samples | 471 bytes |
| The check, per event: hash, tag, parse again, compare | 176 µs in a quiet run, 350 µs in a busier one |
| Statement; the same as stored with its signature | 547 and 766 bytes |
| Real `SyslogDispatcher` and `BoundedSpool`, 10 lines, limit 2 per second | 2 sent, 8 spooled; without a number after the replay: 8 if numbered at the send, 0 if numbered before the spool |
| Real `BoundedSpool`, 6 lines, one taken out of the file | the other 5 are sent, and nothing reports the sixth, neither from the middle nor from the end, nor when `.dead` is deleted |
| Real `BoundedSpool`, 8 threads that take a number and then append | in 1,197 of 12,000 places the file order is not the number order |
| All 23 source types parsed at two times, 4 seconds apart across New Year | three parsers give another time, see section 3 |
| Real WS-2, WS-4 and WS-5 code, stand-in for the model, a password in an unread field | not in the prompt today; in the prompt with the record kept |
| Ed25519, sign and check 600 bytes; sign one line | 67 µs and 206 µs; 42 µs |
| WS-10 checks a batch of 50 / 500 / 1,000 lines | 0.31 / 1.38 / 2.58 ms with a root over the line hashes only; whole entries add about 1.1 µs a line |
| Real `Sealer`, raw leaves, batches of 100 and 500 | 25,300 and 44,700 leaves/s, 222 bytes each, 158 of them `inputs.log` |
| Real `Sealer`, document leaves, batches of 500 | 11,300 leaves/s, 637 bytes each |
| Real `Sealer`, one leaf per append, a checkpoint every 12 | 603 appends/s |
| Full open and verify, 100,000 raw / document leaves | 8 / 87 µs per leaf |
| Redis memory per entry on `raw.events`: today, A, B, C | 379, 462, 519, 692 bytes |
| Redis server time per line for one more consumer group | about 9 to 10 µs, in reads of 100 |
| `seal.raw` message for 50 / 500 / 1,000 lines | 3,450 / 27,450 / 54,118 bytes |

Limits: one run per disk figure, medians of five for the times. Flushing to disk is cheap on this machine, so the
leaves per second are higher than the laptop's in ADR-013 Amendment 3 and must not be compared with them. The bytes
per batch in WS-10 (about 970) are the measured statement line (766) plus the measured leaf, node and input sizes, not
a finished store. "Today's 6,000 bytes per line" adds the measured record and event sizes for each write and read,
with 150 bytes per message on `seal.leaves` from ADR-013's own estimate.