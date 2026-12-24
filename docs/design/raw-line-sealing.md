# Sealing raw log lines as they arrive: design (2026-12-24)

**Status:** proposal for the owner. Nothing here is built, and no command marked **(new)** exists. It would replace
work package WP-5 of [ADR-013](adr/013-evidence-sealing.md) (line 284), which needs an amendment there first.
Code references are to `main` at `d44b158`.

**How numbers are marked:** **[measured]** here, see [Measurements](#measurements). **[repo]** published in this
repository. **[calculated]** from those two. **[estimate]** not measured.

## Short version

- Today WS-10 seals what WS-3 stored. A line changed or removed between WS-1 and WS-3 leaves no trace.
- **Recommendation: option B.** WS-1 numbers every line it hands on and signs a short statement over each batch
  (every 5 seconds or 1,000 lines). WS-10 seals the statements. The stored event carries its line's number and hash.
- A new command then says for a period: which lines were changed, which are missing, which were planted.
- It **reports** tampering on the bus afterwards. It does not prevent it, and it does not catch a sender that lies, a
  line lost before WS-1 has it, or someone who controls WS-1.
- Cost at 100 events/s: about 0.36 GB a day in the sealer's log, against 1.9 GB for WP-5 as planned **[calculated]**.
- One gap needs the owner: **FENGARDE does not keep the raw line.** A hash proves something only to whoever has the
  exact text.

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

A = hash per line (WP-5 as planned). B = signed batches. C = signature on every line.

| Who, where | Today | A | B | C |
|---|---|---|---|---|
| **The sender lies**, or a stolen sender token is used | no | no | no | no |
| **On the network** before WS-1 (plain UDP or TCP syslog can be forged or dropped) | no | no | no | no |
| **Inside WS-1 before the record exists:** kernel buffer, full queue (`syslog_udp_server.py:394-396`), rate limit (`syslog_dispatch.py:274-280`) | counters only | counters only | the counts are signed, the lines are not named | counters only |
| **Bus, line changed** in `raw.events` | no | only if the writer leaves the hash as it was, or comes after WS-10 has read the line: the hash is unsigned | yes | yes |
| **Bus, `source_type` or another field changed**, so another parser is used | no | no: the leaf covers the text, id, tenant and time (`sealing.py:133`) | yes | yes |
| **Bus, line planted** | no | no | yes | yes |
| **Bus, event planted** in `normalized.events`, past WS-2 | no | yes: no leaf has its id | yes, by the id rule in section 3 | yes |
| **Bus, line removed** before WS-10 reads it | no | **no** | yes | yes, once a later line arrives |
| **Bus, line removed** after WS-10 read it | no | yes: a leaf without an event | yes | yes |
| **WS-1's spool file** changed on disk before replay | no | no | yes | yes |
| **WS-2 loses a line**, or WS-3 drops an unroutable event | no | yes | yes | yes |
| **WS-2 or the bus after it changes the event's content** but keeps the line's reference | no | only with the exact line, by parsing it again | same | same |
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
| Event content changed after WS-2 | Keep the raw line (step 7), then parse it again and compare |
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
  to 5 seconds of lines without a statement.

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

| | A | B | C | Basis |
|---|---|---|---|---|
| Added to the record on `raw.events` (325 today) | 82 | 100 | 239 | [measured] |
| Added to each copy of the event (791 today) | 82 | 265 | 404 | [measured] |
| Extra bus traffic, written plus read | 1,350 | 1,640 to 1,690 | 3,430 | [calculated] |
| Same, against today's roughly 6,000 per line | +23 % | +28 % | +57 % | [calculated] |
| Sealer's log | 222 | 41 to 58 | 322 | A [measured], B and C [calculated] |
| OpenSearch, beside the event | 300 (a receipt) | 1 to 15 | 300 | receipt size [repo, estimate] |

B adds *more* bus traffic than A. Nearly all of it is the reference on the event, which is written twice and read
three times (`normalized.events` by WS-3 and WS-4, `scored.events` by WS-3). A and C also add one more read and ack per
line on `raw.events`; B adds one message per batch instead.

A and C include one receipt per line, which the `seal.receipts` contract provides for. Without receipts they would save
370 bytes on the bus and 300 in OpenSearch, but finding a line's leaf would then mean searching the log.

**By event rate** (B: 50, 500 and 1,000 lines per batch)

| | 10 events/s | 100 events/s | 500 events/s |
|---|---|---|---|
| Extra bus traffic A / B / C, kB/s | 14 / 17 / 34 | 135 / 164 / 343 | 676 / 817 / 1,716 |
| **Sealer log per day** A / B / C | 0.19 / **0.05** / 0.28 GB | 1.9 / **0.36** / 2.8 GB | 9.6 / **1.8** / 13.9 GB |
| Same, per year | 70 / 18 / 102 GB | 700 / 132 / 1,015 GB | 3.5 / 0.65 / 5.1 TB |
| Added to stored events per day, before compression | 0.07 / 0.23 / 0.35 GB | 0.7 / 2.3 / 3.5 GB | 3.5 / 11.4 / 17.5 GB |
| New receipts or statements in OpenSearch per day | 0.26 / 0.01 / 0.26 GB | 2.6 / 0.01 / 2.6 GB | 13 / 0.03 / 13 GB |
| Redis backlog per hour that WS-10 is down | 17 / 3 / 25 MB | 166 / 21 / 249 MB | 832 / 103 / 1,246 MB |

All **[calculated]**. For scale: the sealer's log grows today by about 1 GB a day at 10 events/s and 9 to 15 GB at 100
[repo, estimate] (`docs/guides/sizing.md:201`), and nothing is pruned.

**Processor time and ceilings in events per second**

| | A | B | C |
|---|---|---|---|
| WS-1, per line | 1.6 µs | 27 µs | 65 µs |
| WS-2, per line | 1.6 µs | 11 µs | 217 µs if it checks signatures |
| WS-1 at 500 events/s, share of one core | 0.1 % | 1.3 % | 3.3 % |
| WS-2's ceiling, about 2,100 events/s today [repo] | about 2,090 | about 2,050 | about 1,440 |
| WS-10 at 500 events/s, share of one core | about 1.5 % | under 1 % | about 12 % |
| WS-10, leaves per second in batches of 1 / 13 / 100 / 500 | 810 / 6,700 / 25,000 / 45,000 | about 600 batches a second | below 4,800, the signature check alone |

The first two rows and the last are **[measured]**, or sums of measured pieces; the shares are **[calculated]**. The
WS-2 ceilings are **[estimate]**: a time from this container added to a throughput from the laptop in the sizing guide.

**The risk that no table shows:** Redis already used 78 to 88 % of a core at 500 events/s (`docs/guides/sizing.md:137`)
and was the limit there. My Redis test measured the server alone, so it is good for comparing options and not for
saying whether 500 events/s still holds. Only a run on the live stack can say that (step 8).

## 3. How a line and its event are tied together

This describes option B.

**On the line.** WS-1 adds `meta.raw_ref = {run, seq, salt}`: `run` is a random number for this start of the
collector, `seq` counts up from 1, `salt` is 16 random bytes. The number is given after the rate limit and before the
send, for UDP, TCP and HTTP together. WS-1 keeps one hash per line over `run`, `seq`, `salt`, the text's hash, and the
hash of everything else in the record (`source_type` and `meta`).

**On the event.** WS-2 computes both hashes from what *it* received, before an adapter rewrites the record (as it
already does for the sender's signature, `services/ws2-normalization/main.py:168-170`), and stores
`siem.raw_ref = {run, seq, salt, raw_sha256, meta_sha256}`. WS-3 stores the event and seals it as today, so the
reference is sealed with it.

**The statement**, signed by WS-1, 488 bytes **[measured]**:

```json
{"scheme": "fengarde.seal.raw-batch.v1", "tenant_id": "default", "collector": "<key id>", "run": "<16 hex>",
 "batch": 17, "prev": "<hash of the statement before>", "first_seq": 16001, "count": 1000, "root_hash": "<64 hex>",
 "opened_ms": 0, "closed_ms": 0, "not_handed_on": [], "final": false,
 "counts": {"empty": 0, "shed": 0, "dropped": 0, "spooled": 0, "queue_full": 0, "kernel_drops": 0}}
```

The hash list beside it has 40 bytes per line: the line's hash, and a tag of 8 bytes from a hash over `run` and the
event id. The tag has two jobs:

- **The id rule:** an event counts for a line only if the tag fits the event's own id, and a second event for the same
  line is a finding (unless both are numbered parts). References are readable on the bus, so without this rule anyone
  could plant an event with a copied one.
- It lets the check find the event's sealed entry even after the event was deleted.

**The signed root must cover all 40 bytes of an entry, tag included.** My first model signed only the line's hash. Then
someone on the bus could swap a tag, plant an event that fits it, and the check said "clean". With the whole entry under
the root, WS-10 refuses such a list. This costs about 1.1 µs more per line in WS-1 and in WS-10 **[measured]**.

One collector process serves one tenant (`services/shared/envelope.py:55`), so a statement covers one tenant. Two
collectors have two runs and two keys.

| Case | What happens |
|---|---|
| **One line, one event** | The event's reference names the line. This is every event today |
| **One line, several events** | No parser does this now, and it would need ids of its own, since the event id is the document id (`services/ws3-indexer/router.py:193-198`). Each event then carries the same reference plus `part: 1/3`, and its id is the line's id with the part added, so that the id rule still holds |
| **One line, no event** | WS-2 sends it to `raw.events.deadletter` with its reference. The check lists it as "refused, in the error pile". Two shapes must be read: WS-2's own and the runner's, which puts the record one level deeper (`services/shared/runner.py:338-341`) |
| **Error pile replayed** | `tools/dlq_peek.py --requeue` sends the record unchanged, so the event gets the old reference |
| **Error pile emptied** | The line then reads "missing, no event". Whoever empties the pile must keep the check's report first |
| **Delivered twice by the bus** | Same id, same reference: one event, no finding. WS-10 drops a second copy of a statement, and raises an alarm if the same batch number comes with other content |
| **Sent twice by the source** | Two lines with two numbers. Without a resend key: two events, as today |
| **Sent twice with an HTTP `Idempotency-Key`** | The same event id (`http_json_collector.py:738-742`), so two lines and one event. The tag shows it: "sent again under the same id" |
| **Sending fails, line goes to the spool** | The line keeps its number and is in the batch. After the replay it is an ordinary line |
| **Sending fails without a spool** | The number is used up. The statement lists it in `not_handed_on`: a loss that WS-1 admits. If Redis had taken the line after all, its event is there and counts as normal |
| **Collector stops normally** | It closes the batch with `final: true` |
| **Collector is killed** | Up to 5 seconds of lines are in no statement. Their events read "in no signed batch", not "changed", and a line planted with a number from that gap reads the same. The next start names the last batch of the run before, from a small file on the `ws1-spool` volume (`infra/docker-compose.yml:188`), so a hidden run shows as a gap |
| **`seal.raw` cannot be written** | Collecting goes on. Up to 1,000 statements wait in memory (proposed limit, about 50 MB). If they are lost, the check shows a gap |
| **Records not from a collector** | WS-6's "new device" notes (`services/ws6-inventory/bus_consumer.py:89-93`) and WS-1's demo seed (`services/ws1-collectors/main.py:129`) have no reference. The check lists them by `source_type` as "made inside FENGARDE", not as clean |

**Two rules for building it.** (1) `doc_of_input` refuses a leaf type it does not know
(`services/shared/seal_tiles.py:269-271`), and WS-10 then stores a gap instead of the input, which moves `map_from` up
for good (`services/ws10-sealer/service.py:145-148`). I checked this: a batch leaf is not storable
today. So the readers must learn the new type first. (2) `seal_lost.py --upto` rebuilds lost leaves from receipts and
accepts document receipts only (`services/ws3-indexer/seal_lost.py:170-182`). WS-3 must therefore store the statements,
so that a lost batch leaf can be rebuilt. Option A has the same problem for every line, because a raw receipt has no
receive time (`services/ws3-indexer/seal.py:303-304`).

### Does it find what it says?

I built option B as a small model with the real `normalize_one` of WS-2 and real Ed25519 keys. It is not committed and
not the product.

| Done to 12 lines | The check said |
|---|---|
| Nothing; a line delivered twice; a statement delivered twice; a line in the error pile | clean |
| Text changed; `source_type` changed | line 4 changed |
| Line removed | line 4 missing |
| Line planted without a reference, or with an invented number | no reference; in no signed batch |
| Event planted after WS-2 with a copied reference | the line belongs to another id |
| The same, with the tag in the list swapped to fit | list refused, gap, lines 1 to 5 |
| The same, with an id that happens to fit (tried with a tag of 1 byte) | second event for line 1 |
| Line sent again under the same id | sent again |
| One batch message removed, with or without its lines; its list replaced | gap, lines 6 to 10 |
| Collector killed | lines 11 and 12 in no signed batch, run not closed |
| Newest lines removed together with their batches | run not closed: **looks like a crash** until the next run starts |
| First run hidden after a restart | the run before is not here |
| **Event text rewritten after WS-2, reference kept** | **clean: not found** |

## 4. What an investigator can prove

| Statement | Command | State |
|---|---|---|
| This event is what FENGARDE stored, as of a signed time | `fengarde-verify package.json --trusted-key HEX` | exists (`tools/verify_evidence.py:415`) |
| This event came from line N of collector X, which arrived between two times | `fengarde-verify package.json --trusted-key HEX --collector-key HEX` | **(new)**, step 6 |
| That line had exactly this text | the same with `--raw-line FILE` | **(new)**, step 6 |
| From 10:00 to 11:00, nothing changed, went missing or was planted between WS-1 and storage | `python services/ws3-indexer/raw_check.py --tenant T --from ... --to ...` | **(new)**, step 5 |
| The event has the content that the parser makes of this line | `raw_check.py --reparse` | later; needs the kept line and the same parser version |

`raw_check.py` runs in WS-3's container, like `seal_lost.py`: WS-3 reads the sealer's store, OpenSearch and the bus.
Exit codes follow that command: 0 clean, 3 something found, 2 no answer possible.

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

## 5. Personal data

Not legal advice. ADR-013 already recommends a legal review before anyone relies on retention.

**A hash of a line can be personal data.** A syslog line is guessable: a known format, a name, an address, a time.
Whoever has the plain hash can test guesses, about 650,000 a second on one core in plain Python **[calculated]**. So:

- **Option A** keeps `raw_sha256` without a salt in the sealer's `inputs.log`, which is never pruned. After the event is
  deleted at 90 days, a guess can still be confirmed, for as long as the log exists.
- **Option B** keeps only the salted hash. The salt lives on the event and is deleted with it. After that nobody can
  test a guess against the list. What document ids reveal is a separate, open question (ADR-013:1003, :1033). This
  matters most for a copy in a locked bucket, which cannot be erased early.
- Whether a salted hash without its salt still counts as personal data is a question for a lawyer. The technical
  statement is only: it can no longer be tested.

| Where | Holds | Must go when | Changed by this design? |
|---|---|---|---|
| Event in OpenSearch | content, and new: salt and both hashes | 90 days, `events-bank-*` 400 days | no, same document |
| `raw.events` | the raw line | when every group has acked | B no. A and C keep it longer while WS-10 is down |
| `raw.events.deadletter` | the raw line, **without any time limit** (`services/shared/runner.py:857`) | today: when the operator empties it | no, but the check gives a reason to keep it, so it needs a limit |
| WS-1's spool and its `.dead` file | the raw line | after replay; `.dead` by hand | no |
| Hash lists and statements at WS-10 | salted hashes, counts, times | proposal: lists after 400 days, statements stay | new |
| Sealer's `inputs.log` | document ids, hashes | open since Amendment 1 (ADR-013:1003) | no |
| Raw line on the event, if step 7 is turned on | the exact line | with the event | yes: more content, same date |

**A request to erase one person's data:** delete the events and their dead letters. The salts go with them, and the
hash lists stay. The check then says "stored and sealed, content deleted since" for those lines, because the tag still
leads to the sealed document entry.

**Deleting old lists is possible only with B.** The tree holds one leaf per batch, so a day's list file can go and
every proof over statements still works. With A the line hashes are the tree.

**Keeping the raw line** adds no new date, because it sits in the same document. It does add content: fields that a
parser ignores today would be stored. It also needs escaping, because WS-2 removes control characters from events on
purpose. A sealed package of a closed incident (ADR-013 WP-6, 365 days) would carry the line longer than the event.

## 6. Recommendation

**Build option B, after the next release, in place of WP-5.** Only B does all three: it finds removed lines, keeps log
content away from the signing service, and needs less log space than what is already planned. Settings I would fix now:
5 seconds or 1,000 lines per batch, one key per collector, and collecting never waits for sealing.

### The strongest argument against it

**B reports an attacker that a simpler change would stop.** Its one real gain over today is against someone who can
write to Redis but does not control WS-1. In the shipped Compose setup everything runs on one host, so an attacker with
the host has WS-1's key too and B says nothing. The attacker who has *only* Redis gets in because all services share one
optional password. Redis can give each service its own user: I tested it on Redis 7.0.15, and a WS-1 user could add to
`raw.events` but not delete, and a WS-2 user could read it but not write it. That is one pull request, no new key, no
new store, no growth. B is eight, two of them large, where WP-5 was one of medium size. And since the raw line is not
kept, most installations could not even use B's best proof.

**Why I still recommend B.** Separate users prevent, but leave nothing to show. An investigator who asks "how do you
know nothing was removed?" gets a configuration file, not evidence, and evidence is what FENGARDE is for. Separate
users also do nothing about lines that are lost by mistake: a bug in WS-2, an unroutable event, a stream trimmed by
hand. B finds those too. And WS-3 must keep the right to trim every stream (`services/ws3-indexer/main.py:820`), so a
taken-over WS-3 could still remove lines. The two belong together, and the Redis users should come first.

**What would change my mind:** if the owner does not want a statement about *missing* lines, build A with a salt
instead: one pull request of medium size. If a planted line must never reach detection, only C does that.

### Steps, one pull request each

Sizes as in ADR-013. The order matters: readers first, WS-1 last among the services.

| # | Pull request | Size | Tests |
|---|---|---|---|
| 0 | One Redis user per service. Separate work, useful without this design | M | Live: each service works with its user; each forbidden write is refused; Sentinel setup too |
| 1 | Amendment to ADR-013, contract rows as planned, shared library for line hash, statement and check, `doc_of_input` knows the batch leaf | M | Fixed test vectors; every field changed once must fail, each tag in the list included; property tests with odd text and deep JSON; an old store opens as before |
| 2 | WS-10 takes `seal.raw`: checks signature, list and numbering, stores, seals, publishes the statement | L | Kill at each write; twice delivered; same number with other content; unknown key; a bad message never blocks the queue; store size as calculated |
| 3 | WS-2 puts `siem.raw_ref` on the event. WS-3 stores statements; mapping, schema; `seal_lost.py` rebuilds batch leaves | M | Reference survives adapters, scoring and dead letters; `--upto` proves a log with batch leaves; events without a reference stay valid |
| 4 | WS-1 numbers, hashes and signs: one object for UDP, TCP and HTTP, key file, small state file, clean stop. Off by default | L | Many threads: no number twice or lost; spool and replay; kill and restart; bus down; the speed stays within 30 µs a line |
| 5 | `raw_check.py` | M | Every row of the model above as a test, on the real services, including the row it does **not** find |
| 6 | Package and `fengarde-verify`: `--collector-key`, `--raw-line` | M | Changed statement, list path, line text and key each fail; old packages verify as before |
| 7 | Switch to keep the raw line on the event | S | Exact text comes back, control characters included; it is deleted with the event; off means byte for byte as today |
| 8 | Run on the live stack at 10, 100 and 500 events/s, sizing guide, then the claim | S | 12 minutes per rate, on and off, no lost line; no claim changes before this |

WS-1's image has no signing library today (`services/ws1-collectors/requirements.txt`). Step 4 adds the one that WS-10
already uses, with the same pinned hashes.

### Questions for the owner

1. **Which option?** Proposal: build B, signed batches from the collector, instead of WP-5 as planned.
2. **Does the collector get its own key?** Proposal: yes, a separate key per collector that can sign only batches and
   never a checkpoint.
3. **Separate Redis users first?** Proposal: yes, as its own work before step 4, because it stops what this design only
   reports.
4. **Keep the raw line?** Proposal: no by default, with one switch that stores it inside the event, so that it is
   deleted together with the event.
5. **How long do the hash lists stay?** Proposal: delete them after 400 days, like the other sealing records, and keep
   the signed statements.
6. **How long may lines lie in the error pile?** Proposal: 90 days like ordinary events, and the check's report is kept
   when they go.
7. **On or off at first?** Proposal: off in the first release that has it, and on by default once the run at 500
   events/s has passed.

## Measurements

Made on 2026-12-24 in a Linux cloud container: 4 virtual cores, Intel Xeon 2.8 GHz, Python 3.13.18, Redis 7.0.15,
PyCA cryptography 50.0.1, ext4. The services ship with Python 3.12 and cryptography 51.0.1. The scripts are not
committed. **No run of the full stack was made.**

| Piece | Result |
|---|---|
| `raw_sha256` of a line | 1.6 µs |
| Raw leaf input and leaf hash | 8.7 µs |
| B in WS-1: number, salt, both hashes, line hash, tag, lock | 23.4 µs, plus 3.5 µs a line for the batch's root over whole entries |
| B in WS-2: both hashes | 11.1 µs (`normalize_one` itself: 163 µs here) |
| Ed25519, sign and check 600 bytes; sign one line | 67 µs and 206 µs; 42 µs |
| WS-10 checks a batch of 50 / 500 / 1,000 lines | 0.31 / 1.38 / 2.58 ms with a root over the line hashes only; whole entries add about 1.1 µs a line |
| Real `Sealer`, raw leaves, batches of 100 and 500 | 25,300 and 44,700 leaves/s, 222 bytes each, 158 of them `inputs.log` |
| Real `Sealer`, document leaves, batches of 500 | 11,300 leaves/s, 637 bytes each |
| Real `Sealer`, one leaf per append, a checkpoint every 12 | 603 appends/s |
| Full open and verify, 100,000 raw / document leaves | 8 / 87 µs per leaf |
| Redis memory per entry on `raw.events`: today, A, B, C | 379, 462, 519, 692 bytes |
| Redis server time per line for one more consumer group | about 9 to 10 µs, in reads of 100 |
| `seal.raw` message for 50 / 500 / 1,000 lines | 3,391 / 27,391 / 54,059 bytes |

Limits: one run per disk figure, medians of five for the times. Flushing to disk is cheap on this machine, so the
leaves per second are higher than the laptop's in ADR-013 Amendment 3 and must not be compared with them. The bytes per
batch in WS-10 (907) are the measured statement line (703) plus the measured leaf, node and input sizes, not a finished
store. "Today's 6,000 bytes per line" adds the measured record and event sizes for each write and read, with 150 bytes
per message on `seal.leaves` from ADR-013's own estimate.
