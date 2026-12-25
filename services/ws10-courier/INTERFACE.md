# WS-10 courier: interface (ADR-013 Amendment 4, step 4)

**Status: opt-in, off by default. Tested in the gate against a small S3 server inside the test, and once by hand against
a real one, MinIO with object lock, on the same machine.** See "The live run" and "Not proven".

The evidence sealer (WS-10) signs a Merkle log on the host it runs on. Whoever controls that host and holds the key can
replace the whole history. The courier puts every signed checkpoint into a bucket with object lock, outside the host.
From then on a replaced history can be seen by whoever compares the two: `fengarde-verify --outside`.

It repairs nothing and prevents nothing on the host. Without the overlay nothing of this exists in a deployment.

| It has | It does not have |
|---|---|
| the sealer's store, mounted read-only | the signing key (it refuses to start with `SEAL_KEY_FILE`) |
| the public keys that checkpoints may be signed with | Redis, OpenSearch (it refuses to start with their variables) |
| credentials that write, read and list objects in one bucket | credentials that delete, change a retention or bypass it |
| its own volume `seal-outside` | a published port, or any request from WS-10: the sealer does not know of it |

## Setting it up

1. **The bucket.** On another host, with another admin: a bucket on the same host, or one that the same person
   administers, adds nothing, and no software can see that. It needs object lock **and** a default retention, both set
   on the bucket, because the courier sends no lock of its own. With the AWS command line (other products: their own
   way, or the same with `--endpoint-url`):
   ```sh
   aws s3api create-bucket --bucket BUCKET --object-lock-enabled-for-bucket
   aws s3api put-object-lock-configuration --bucket BUCKET --object-lock-configuration \
     '{"ObjectLockEnabled": "Enabled", "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 400}}}'
   ```
   400 days are as long as receipts are kept. With fewer the courier warns.
2. **Credentials for the courier:** `s3:PutObject` and `s3:GetObject` on the objects, and
   `s3:GetBucketObjectLockConfiguration` and `s3:ListBucket` on the bucket. Nothing else: no delete, no `PutObjectRetention`, no
   `BypassGovernanceRetention`, no change of the bucket's configuration or lifecycle. The courier lists nothing, but
   without `s3:ListBucket` AWS S3 is documented to answer 403 instead of 404 for an object that is not there
   **[UNVERIFIED]**. A lost object is then only `not checked`, not `missing`, and a product that answers like this and does
   not know conditional writes (`If-None-Match`) gets nothing. MinIO says 404 also without that right, so there a lost
   object is `missing` all the same (seen, "The live run").
   **Other credentials for the auditor:** `s3:ListBucketVersions`, `s3:GetObjectVersion`.
3. **A directory on the host,** mounted read-only, readable by uid 10001:

   | File | Content |
   |---|---|
   | `credentials` | AWS format: `[default]`, `aws_access_key_id`, `aws_secret_access_key`, optional `aws_session_token` and `region` (default `us-east-1`). Mode 0400, owner 10001, or 0440 with a group of its own. Read again before every request, so a new key needs no restart |
   | `trusted-keys` | The deployment's public key as `ws10-seal-keygen` printed it (64 hex digits), one per line, `#` comments. Retired keys stay in it: old checkpoints are signed with them. Read at start |
   | `ca.pem` | Optional, for a private CA |
4. **Settings** in `infra/hardened.env` and the start:
   ```sh
   FENGARDE_SEAL_OBJECT_URL=https://s3.example.org/BUCKET/optional/prefix
   FENGARDE_SEAL_OUTSIDE_DIR=/srv/fengarde/seal-outside
   ```
   ```sh
   make up-hardened SEAL_OUTSIDE=1
   ```
   `make check-surfaces SEAL_OUTSIDE=1` and `make down-hardened SEAL_OUTSIDE=1` take the same switch.

| Variable in the container | Default | |
|---|---|---|
| `FENGARDE_SEAL_OBJECT_URL` | - | `https://HOST[:PORT]/BUCKET[/PREFIX]`, path style only. `http` is refused in prod. No credentials in it |
| `FENGARDE_SEAL_OBJECT_CREDENTIALS_FILE` | `/run/fengarde/seal-outside/credentials` | |
| `FENGARDE_SEAL_OBJECT_CA_FILE` | the system's CAs | Only this CA is then trusted |
| `SEAL_TRUSTED_KEYS_FILE` | `/run/fengarde/seal-outside/trusted-keys` | |
| `SEAL_STORE_DIR`, `SEAL_OUTSIDE_DIR` | `/var/lib/fengarde/seal`, `/var/lib/fengarde/seal-outside` | |
| `FENGARDE_SEAL_OBJECT_CHECK_S` | 3600 | How often it asks whether the newest object is still there: 10 to 604800 seconds, 0 = never |
| `PORT` | 8011 | `/health`, `/metrics` |

The overlay always sets `FENGARDE_PROFILE=prod`. Exit codes: 1 prod gate, 2 refused at start.

### If the bucket has no lock

Before the first object goes out, the courier asks the bucket for its object lock (`GET ?object-lock`):

| The bucket says | The courier |
|---|---|
| object lock and a default retention | sends |
| no object lock, or no default retention | **stops, exit 2.** Nothing was sent |
| the credentials may not ask, or the product does not know the question | **warns at every start** ("NOT KNOWN whether the bucket has object lock"), `bucket_lock_confirmed` is 0, and sends |
| nothing (down, wrong key, no such bucket) | sends nothing, is `behind`, and asks again |

It asks again every minute, or with the next try after a failure. What `/health` and `/metrics` say about the lock is
never older than five minutes: without a fresh answer it is `unknown`, and `bucket_lock_confirmed` and
`bucket_retention_days` are 0. A lock that went away later is an error in the log and in the metrics, and sending goes on:
to stop would only leave less outside. What the bucket says is all that software can know. Whether its admin helps the
operator, it cannot.

## What it sends

One object for each line of a tenant's `checkpoints.jsonl` that the newest valid tail record counts, the newest first,
then the rest from the oldest on. A line that no record counts is never sent: after a crash it can still be cut, and
what is outside cannot be taken back.

- **Name:** `[PREFIX/]<tenant directory>/<tree size, 20 digits>-<SHA-256 of the object>.json`. The directory is the one of
  the store, a hash of the tenant id. The hash is that of the bytes that are sent, so every copy can be checked.
- **Content:** the message that WS-10 publishes on `seal.checkpoints` for this line (`contracts/bus-topics.md`):
  signature, root, size, previous size, consistency proof. The proof is checked before it goes out.
- **The other side sees** tenant ids in clear text (they are signed), sizes, roots and times, so how busy each tenant
  is. No documents and no document ids.
- **Once:** a put asks for "only if nothing has this name". If the same bytes are there, that is a success. If other
  bytes are there, somebody else wrote them: the courier's object goes in as another version next to them, and an error
  says so. A product without conditional writes is asked first whether the name is there.

It looks every 10 s. After a failure it waits twice as long each time, at most a minute as long as the storage answers
the question about its lock, else at most an hour. One object that the storage fails on (5xx) holds up only its own
tenant: the others go on, and only three failures in a row, each for another tenant, count as an outage for that
round. **Limit:** within that tenant the older checkpoints after the bad one wait; new ones still go. If the bad one
is the tenant's **newest**, all its older ones that are waiting wait too, until the object goes through or the tenant
has its next checkpoint.

Of one tenant's backlog at most 200 lines go in one pass, and for at most 30 s; an object that is on its way is finished.
So a long backlog on a slow storage does not hold up the others for longer than that, for each tenant that has one.

## States

`/health` gives the worst state of all tenants (`outside`; in this order: `conflict`, `missing`, `different`, `behind`,
`not checked`, `ok`), `/metrics` the numbers, the log the tenants and reasons. Neither
endpoint names a tenant: they have no login. Until the storage has answered once, `/health` says `behind`, also without
any tenant, and the log says why.

| State | Means | What to do |
|---|---|---|
| `ok` | Everything that the record counts is outside | - |
| `behind` | Something is not there yet: storage down or refusing, store or tail record not readable, a line that cannot be sent (its reason is in the log) | Look at the reason. Sealing goes on; nothing is lost, it is sent later |
| `missing`, `different` | The newest object of a tenant is no longer there, or has other content | "If the storage loses objects" |
| `not checked` | Everything was sent, but whether the newest object is still there is not known (yet) | The reason is in the log |
| `conflict` | The newest record it has sent under is **not an earlier state of the store**: it was put back or replaced, or the tenant's log is gone | Below |

An outage is not unhealthy (HTTP 200, `behind`): a restart does not help against it. Only a loop that gives no sign of
life for five minutes is.

**After a `conflict`** the courier goes on and sends the other history as well, so both lie in the bucket. The state
stays until somebody removes the note `conflict-*.json` in the tenant's directory on `seal-outside`. The note holds both
signed records. If nobody of yours put an old copy of the store back, treat it as tampering.
`services/ws3-indexer/seal_lost.py --upto SIZE ROOT` with `size` and `root` of the record `sent_under` lists the
documents that the log has lost. A damaged `sent.json` gives a conflict too, because without it nobody can tell; a
missing one does not, and everything is offered again under the same names.

### If the storage loses objects

The courier remembers what it sent and does not send it again. So once an hour (`FENGARDE_SEAL_OBJECT_CHECK_S`), and at
every start, it reads back the newest object that it sent for each tenant and compares it with the SHA-256 in its name:

| `newest_object` | Means |
|---|---|
| `ok` | The newest object of every tenant was there, as it was sent, at the last check |
| `missing` | The storage says that it has no such object (deleted, or hidden by a delete marker), or no such bucket |
| `different` | The newest version under that name has other content. If the bucket locked it, the one that was sent is still there as an older version |
| `not checked` | No answer, not allowed, an answer that is not understood, or not asked yet. Neither `missing` nor `ok`; the log has the reason. It asks again after five minutes. Also: a note about a lost object that cannot be read (step 3) |
| `nothing sent`, `off` | No tenant has an object yet; the interval is 0 |

**What `ok` proves:** that one object per tenant was there. Not the older ones, not the lock, not that nothing was added.
`fengarde-verify --outside` over a full download is the full check.

`missing` and `different` stay, also over a restart and when newer checkpoints arrive, until a later check finds **that**
object again, as it was sent. The log names the tenant and the object. The check has its own thread and sends nothing:
deliveries go on, and nothing is uploaded again by itself. What to do:

1. Ask the storage's admin what happened. With object lock nobody without a bypass can delete a version. If only a delete
   marker or another version lies on top, have that removed: the next check finds the object.
2. If the objects are gone: stop the courier, keep a copy of the volume `seal-outside`, because the comparison with the
   last record sent starts anew, empty it, and start the courier. It offers everything again under the same names. The
   arrival times are then new.
3. "The note about it cannot be read": `newest-lost.json` is damaged, so an object was missing or different, but nobody
   knows which. The state stays `not checked`, whatever is found meanwhile. Check a full download with `--outside`; when
   that is settled, stop the courier, move the file away and start it.
4. An object of a history that is no longer in the store cannot be sent again. When you have looked into it, stop the
   courier, remove `newest-lost.json` in the tenant's directory on `seal-outside`, and start it.

**A new installation, or a store that you deleted on purpose, needs a new prefix in the bucket** and an empty
`seal-outside` volume. Under the old prefix both histories would lie side by side, and `--outside` would report two
histories for as long as the bucket keeps the old one. `make down` deletes the volume together with the store.

| Metric | |
|---|---|
| `tenants`, `tenants_behind`, `tenants_conflict` | |
| `behind_s` | how long the tenant that waits longest has been behind; survives a restart |
| `objects_sent`, `bucket_failures_in_a_row` | since the start |
| `bucket_lock_confirmed` | 1 only if the bucket itself said in the last five minutes that it locks new objects |
| `newest_there`, `newest_missing`, `newest_different`, `newest_not_checked` | tenants by what the last check of their newest object said |
| `newest_check_interval_s` | 0 if the check is off; then the four above are 0 |
| `bucket_retention_days` | its default retention, 0 if not known or not fresh |

Alert on `tenants_conflict > 0`, `newest_missing + newest_different > 0`, a `newest_not_checked` that stays above 0, `bucket_lock_confirmed == 0` and a `behind_s` that is too long for you. Prometheus:
add `ws10-courier:8011` to the targets in `infra/prometheus.yml`. It is not there by default, because without the
overlay it would read DOWN.

## For the auditor

Download with **your own** access, on another machine, all versions and the bucket's own list. The names come from the
bucket, so the filter lets only the courier's names become paths:

<!-- tools/test_verify_outside.py runs this block against a stand-in for `aws` -->
```sh
BUCKET=seals; PREFIX=""; DIR=outside        # PREFIX: "" or "some/prefix/"
mkdir -p "$DIR/objects"
aws s3api list-object-versions --bucket "$BUCKET" --prefix "$PREFIX" --output json > "$DIR/versions.json"
python3 -c 'import json, sys
for v in json.load(open(sys.argv[1])).get("Versions") or []: print(v["Key"], v["VersionId"])' "$DIR/versions.json" |
grep -E "^$PREFIX[0-9a-f]{32}/[0-9]{20}-[0-9a-f]{64}\.json [A-Za-z0-9._-]{4,}\$" |
while read -r key version; do
  mkdir -p "$DIR/objects/$key"
  aws s3api get-object --bucket "$BUCKET" --key "$key" --version-id "$version" "$DIR/objects/$key/$version" </dev/null >/dev/null
done
```

Then, with the public key that you got by another way than the package:

```sh
fengarde-verify --trusted-key HEX --outside outside package.json
```

| It says | Exit |
|---|---|
| "also found in the copy you downloaded": the package's signed checkpoint is among the copies, and they form one history | 0 |
| "contradicts the package" (the same size with another root), "two histories lie outside", "no consistency outside" | 1 |
| "cannot be checked": no copies; the package is newer than the newest copy; its checkpoint is not among them; checkpoints in between are missing; the download is not complete: no usable `versions.json`, a listed version is not there with its version id and size, the content does not have the SHA-256 in its name, or a signed copy is not in the list | 3 |

It also prints how old the newest copy is and the longest pause between two arrivals, **from the bucket's list only**.
The time inside a checkpoint is the sealer's own clock, and a courier that was switched off sends everything later.
Without the list: "arrival time unknown", and exit 3. A plain sync, without version ids in the paths, is enough only while
every name has one version. A pause can also mean that the tenant had no new entries.

### An object that does not fit its name

"does not fit its name: KEY/VERSION" names an object whose content does not have the SHA-256 in its name. It was damaged on
the way, or somebody who can write to the bucket put it there: the courier sends no such object, and a locked version
does not change.

1. Download that version again and check again. If the message is gone, only the download was damaged.
2. If it stays, check the rest without it, in a copy. `KEY` is the part up to `.json`, `VERSION` the rest:

   <!-- tools/test_verify_outside.py runs this block, too -->
   ```sh
   cp -r "$DIR" "$DIR-rest" && rm -- "$DIR-rest/objects/$KEY/$VERSION"
   python3 -c 'import json, sys
   path, key, version = sys.argv[1:]
   with open(path) as f: d = json.load(f)
   d["Versions"] = [v for v in d["Versions"] if (v["Key"], v["VersionId"]) != (key, version)]
   with open(path, "w") as f: json.dump(d, f)' "$DIR-rest/versions.json" "$KEY" "$VERSION"
   ```
   ```sh
   fengarde-verify --trusted-key HEX --outside "$DIR-rest" package.json
   ```
   Exit 0 now means: every other version is there, fits its name, and they form one history with the package. Keep the
   first `DIR` and write down which object you set aside.
3. Find out who can write to the bucket, and change the courier's credentials.

**Until its lock ends nobody can delete that object without a bypass, so every check of the full download ends with exit
3.** That is not a contradiction (exit 1): it says that one object could not be compared, and nothing about the others.
Step 2 is the answer for them. After the lock has ended, the storage's admin can delete that one version by its version id,
and the full download passes again.

The warning "local, not write-once" stays on every package. WS-10 signs before a copy is outside, so no package can say
more; only somebody who has looked at the copies can.

## What it cannot stop

- A history that was changed before the first copy outside, or since the last one.
- False documents that a host admin with the key seals from now on. The time is right, the content is not.
- A courier that is switched off. It sends everything later, so nothing is missing then. Only the arrival times show
  the pause, if somebody looks.
- Whoever may bypass governance mode, and a storage admin who helps the operator.
- Somebody with the courier's credentials can add objects. Without the signing key they cannot make another history
  pass, but they can spoil the check:
  - An object that the commands above do not download, under a name that ends like the courier's, or one whose content
    does not fit its name, gives "cannot be checked" ("An object that does not fit its name" above says what to do).
  - The previous size and the proof are **not signed**. A signed checkpoint sent again with others can give a false
    "two histories lie outside: the copy of size B follows size P" or "no consistency outside" (exit 1) as long as the
    courier's own copy of it is not there, and it can turn the first into "cannot be checked". The tool cannot tell a
    changed previous size from a real second history that left out the same checkpoint: no signature speaks for either.
    "Different roots" at one size and "another root" rest on signatures and cannot be made this way.

  **What to do** after one of the two messages that rest on unsigned fields: let the courier send everything (`/health`
  says `ok`), download again and check again. Its own copy, with a proof that holds, clears a false message. If the
  message stays, or the courier says `conflict`, treat it as a second history.

## The live run

Two runs on 2026-12-24 and one on 2026-12-25 against MinIO (`bitnamilegacy/minio:2025.7.23-debian-12-r5`, digest `sha256:6dabb4a2...1467fb20`,
server build 2025-07-23T15-54-02Z), by hand, not in the gate. The courier's image was built from its Dockerfile and
started with the hardened profile's files plus the overlay; of the stack only the volume guard, Redis, the key and volume
helpers and `ws10-sealer` ran. TLS came from a private CA (`ca.pem`), and courier and auditor had only the rights listed
above. The storage ran on the **same machine**, so the run shows the protocol and the lock, not the distance.
The second run repeated the first with the names that hold the SHA-256 of the object, and added the rows marked (2). The
store with 1000 checkpoints was made by the sealer's code, without its container.
The third run, rows marked (3), was only for the check of the newest object, with an interval of 20 s: the built courier
image and MinIO, without the stack, on a store with two tenants made by the sealer's code.

| Tried | Seen |
|---|---|
| Storage not there, no tenant yet | `behind`, one warning, nothing sent. (Before this run it said `ok`; corrected) |
| Bucket without lock; bucket with lock, without default retention | "refusing to run", exit 2, both times |
| Credentials that may not ask for the lock | "NOT KNOWN whether the bucket has object lock", `bucket_lock` `unknown`, runs on |
| The documented bucket (governance mode, 400 days) | 2 checkpoints sealed, 2 objects |
| Storage stopped for 4 minutes while 3 more were sealed | sealer healthy; `behind` with its age; after the storage came back 5 objects with 1 version each |
| `kill -9`, and the volume `seal-outside` emptied | everything offered again, still 5 objects with 1 version each |
| Delete by version id, a shorter retention | refused for the courier and for the storage's admin without a bypass |
| Bypass, the bucket's retention, a list, with the courier's credentials; a put with the auditor's | access denied (the list, too: these credentials were still without `s3:ListBucket`) |
| Other bytes put under a name of the courier by the storage's admin | a second version, locked too; after the volume was emptied again the courier logged it as an error and put its own object as the newest version |
| The sealer's store deleted and sealed anew with the same key, with the courier running and with it stopped | `conflict` both times; the old copies stayed |
| The auditor's commands above, then `--outside`, with packages and a store that `tools/test_verify_outside.py` makes | three packages "also found", exit 0, with arrival times from the list; another history signed with the same key put next to them: "two histories lie outside", exit 1; nothing downloaded: "cannot be checked", exit 3 |
| (2) The SHA-256 of all 8 versions of the sealer's store, compared with their names | 7 fit; the 8th is the other content that the admin put there |
| (2) 1000 checkpoints waiting; courier killed (`kill -9`) at 351 objects, storage killed at 703 | 1000 objects with 1 version each; the same after the volume `seal-outside` was emptied and everything was offered again |
| (2) A damaged object of the same size put under a genuine name | `--outside` names it, exit 3; the rest checked as described above: exit 0. Deleting it: refused while locked. After a delete with a bypass, in place of the end of the lock: the full download passes |
| (2) One file damaged after the download | named, "cannot be checked", exit 3 |
| (2) The **storage** lost its data volume; the bucket was made again, empty | "the bucket NO LONGER locks" within a minute, `on` again with the new bucket. The courier did **not** notice that its objects were gone and said `ok`; after `seal-outside` was emptied and it was started again, all 1000 were there. The check that notices it was built after this run |
| (3) Every object deleted by the admin with a bypass | `missing` for both tenants with the next check; it stayed while a newer checkpoint arrived, over a restart and while the storage was down. After `seal-outside` was emptied and the courier started: `ok`, 8 objects with 1 version each |
| (3) A delete marker on the newest object; other content on top of it | `missing`; `different`; `ok` after the marker or the version was removed |
| (3) Storage stopped | `not checked`, never `missing`; `ok` after it came back |
| (3) Credentials without `s3:ListBucket` | MinIO answers 404 all the same, so a lost object is `missing`. AWS S3 is documented to answer 403 **[UNVERIFIED]**; that would be `not checked` |
| The logs of courier and sealer searched for the three passwords | none |

MinIO answers for a bucket that does not exist as for one without a lock, so the courier then refuses with "no object lock".

## Not proven

- **Any other product, AWS S3 included.** **[UNVERIFIED]** there: conditional writes, the answer about the object lock,
  the lock on a second version under one name, credentials limited as above, the format of the list. To prove one: the
  run above with that product, recorded here with its version.
- **A bucket on another host, with another admin.** That is what the copies are for, and only the operator can set it up.
- **The whole stack with the overlay,** and a run of days: the store was small, and no retention ran out.
- fsync of the sealer's record through a read-only mount works; it was not tested with a power cut.

## Tests

`test_courier.py` (this directory) and `tools/test_verify_outside.py`, both in the gate; the overlay in
`tools/test_check_open_surfaces.py`.
