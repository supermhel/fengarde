# Labelling tool and the real-data lane (WP-2.2)

The owner labels alerts from their own network once and gets per-rule
precision — instead of the synthetic-benchmark recall/precision on the
scorecard. Nothing from a private network is ever committed; everything that
may contain live traffic lives in git-ignored directories.

## The lane

All default paths below are under the git-ignored `eval/real/` area.

```
1. dump          alerts.ndjson (make_alert shape, e.g. OpenSearch alerts-*
                 scroll) + events.ndjson (normalized.events docs)
2. export        python tools/alert_labeller.py export \
                   --alerts alerts.ndjson --events events.ndjson
                 (-> eval/real/review/alerts.jsonl)
3. review+label  look at the exported records (each carries the alert facts
                 + contributing_events joined from the event dump), then
                 python tools/alert_labeller.py label \
                   --alert-id <id> --verdict fp --note "office port scan"
                 (-> eval/real/labels.jsonl)
4. scrub         python tools/alert_labeller.py scrub \
                   --dir eval/real/review/ --labels eval/real/labels.jsonl
                 (-> eval/real/out/scrubbed/)
5. publish       python tools/alert_labeller.py publish --review
                 (eval/real/out/scrubbed/ -> eval/real/out/published/;
                  re-scans every line and REFUSES on any unstamped, tampered
                  or private-looking record, then asks you about every word
                  it does not know, one after the other)
6. grade         python eval/real/grade.py \
                   --review-dir eval/real/out/published/ \
                   --labels eval/real/out/published/labels.jsonl
                 (-> eval/real/out/latest.{json,md})
```

The result (`latest.json` / `latest.md`) is explicitly marked
**"single-site, owner-labelled"** — it is deliberately NOT comparable with
the synthetic benchmarks and is never merged into `SCORECARD.md`.

## Output paths are guarded

Every command that writes (`export --out`, `label --jsonl`, `scrub --out`,
`publish --dst`, `grade --out`) first asks `git check-ignore` and **refuses
(exit 2, nothing written)** any target the repo's `.gitignore` does not cover —
a tracked location, a path outside the repo, or a machine without `git`. Live
data cannot be written to a tracked path by accident.

## Export semantics

- contributing events = the alert's `event_ids` that exist in the event dump,
  joined by `siem.ingest_id`, in the alert's own order (the triggering event
  first when `trigger_event_id` is present);
- unknown ids are listed under `missing_event_ids`;
- `make_alert` caps `event_ids` and records the cut as `event_ids_omitted`.
  Export carries it into the record, `event_ids_total` = listed + omitted,
  and the export command prints a `TRUNCATED:` line. A capped alert never
  looks like a complete review;
- malformed lines in either dump are counted and skipped (same contract as
  the parsers).

## Labels

`labels.jsonl` records one object per line:

```json
{"alert_id": "…", "verdict": "fp", "note": "…"}
```

Verdicts: `tp` | `fp` | `unknown`. A duplicate `alert_id` is refused unless
`--override` is passed. A **malformed line makes `label` exit 2 without
writing**: the file is never rewritten from a partial read, so a corrupt line
cannot wipe your labels or bypass the duplicate guard (fix or remove the line
by hand). Writes go through a temp file and `os.replace`.

`unknown` is reported separately by the grader and NEVER folded into the
precision denominator.

## Scrubbing (the publish gate)

`scrub` reads every `.jsonl` file line by line (a malformed line aborts; other
files in the directory are skipped and counted) and, in ONE run with ONE
mapping:

- recurses into **every** string value and key, including all of
  `contributing_events`; nothing is assumed public. The rule facts (`rule_id`,
  `rule_title`, `level`, `score`, `time`, counts, `verdict`) are copied as they
  are when they are text or numbers, and `publish` reads them like any other text;
- IPv4/IPv6 → collision-free pseudonyms (IPv4 in `198.18.0.0/15`, one map per
  run, never two real IPs on one pseudonym), also written with dashes,
  underscores or commas (FTP `PASV`/`PORT`);
- hosts, domains, e-mail addresses and user names → `host-<h>` / `user-<h>`, found
  in two ways. **By shape:** e-mail addresses (mail-gateway and Kerberos local
  parts too), `user@host`, `user@address`, `name/instance@REALM`, `DOMAIN\name`,
  LDAP names that end in `DC=`, the account in a URL
  (`https://name:password@…`, the password is dropped), the server of a UNC path,
  share or URL, service principals (`cifs/SRV1`), `~name`, profile paths, command
  switches (`/node:`, `-ComputerName`), Windows default computer names
  (`DESKTOP-…`, `LAPTOP-…`, `WIN-…`, `MININT-…`), AWS ARNs and account numbers
  behind an account label. A value in brackets behind a user or host label
  (`user=<name>`, `owner=(name)`, `acct={name}`) is replaced whole. **By label:** `user=`, `acct=`, `hostname=`, `owner:`,
  `Account Name:`, XML `<Data Name=…>`, JSON inside a string. A label may follow an
  escaped line break or tab (`\n`, `\r`, `\t`, as JSON held in a string writes them).
  A rule can take a label word as a name (`login: user: x` becomes two pseudonyms),
  so at the end the scrub compares with the raw text. The value behind a `user` or
  host label, and behind the other user labels (`acct`, `owner`, `login`, …) where
  a rule took one of those, is replaced wherever it is still in that field. Where
  another rule has already rewritten a piece of the value (`name-10.1.2.3`), its
  words count on their own. Left out: single letters, numbers of fewer than five
  digits, a drive path or a URL (the path and address rules take those), and words
  such as `from` or `not`, which follow an empty field;
- every value under a key from the name list (`user`, `host`, `domain`,
  `computername`, `owner`, `tenant`, `caller`, `sender`, …, the four
  parser-written fields `unmapped.directory.object_dn` and `.value`,
  `unmapped.ot.server_id`, `unmapped.mcp.server`, and `{"Name": "TargetUserName",
  "Value": …}` pairs) is replaced, and then replaced wherever it occurs in any
  text of every file in the run, in any case and next to an underscore.
  `DOMAIN\name`, `name@domain`, an LDAP name, a host's first label and a computer
  account's name without `$` teach those shorter names too (a first label that is a
  common word such as `mail` or a folder word such as `files` is not taught). Three fields are not
  taught to other text: `metadata.product.name`, `unmapped.directory.value` and
  `unmapped.mcp.server` (a server is often called `files` or `git`, which would
  rewrite every such word). The last two are still replaced where they stand;
- before a text field is written, `scrub` looks once more for every name it
  learned, with escapes undone (URL, HTML, JSON, `+` for a space, another
  Unicode form). If one is still readable, the **whole field** is replaced by one
  pseudonym and the command says how many were;
- MAC addresses → `mac-<h>`: with colons, dashes or underscores, in the Cisco
  form (`aabb.ccdd.eeff`), the H3C and HP forms (`aabb-ccdd-eeff`,
  `aabbcc-ddeeff`), without separators and with `0x`, also behind a label;
- Windows SIDs in the domain/machine range (`S-1-5-21-…`) and every SID with a
  number of six or more digits (Entra ID `S-1-12-1-…`, service and logon-session
  SIDs) → `sid-<h>`, also when glued to other text. Well-known SIDs (`S-1-5-18`,
  `S-1-5-32-544`, …) are public constants and stay readable;
- the user segment of profile paths (`C:\Users\<name>\…`, `/Users/…`,
  `/home/<name>/…`, `/home2`, `D:\Profiles`, `var/mail`, `Documents and
  Settings`) → the same `user-<h>` pseudonym the name gets elsewhere. Behind a
  plain slash, `%5C` and `%2F` belong to the folder name (`/home/CORP%5Cname`). A
  profile named like a root (`C:\Users\Home2\…`) is replaced, and so is the folder
  behind it. `Public`, `Default`, `Shared` and unexpanded variables are left alone;
- `alert_id` → `alert-<h>` (make_alert ids are `rule:group:bucket`, so they
  embed the source IP/user), and so is any `missing_event_ids` entry that is not
  a UUID or hash. Review and labels must therefore be scrubbed in the **same
  run** (`--labels`) so their ids line up;
- the label `note` and the export header's source file names are dropped;
- every output line carries `"scrubbed": true` + a digest.

`scrub` refuses an input file whose **name** holds a name it learned, and writes
nothing until every file is done.

Scrubbing is deliberately aggressive (`process.name` is hashed too): the scrubbed
copy exists for rule-level grading, not forensics.

Pseudonyms are HMAC-SHA256 under a secret that is **never written to the
output** (unsalted hashes of short names are dictionary-reversible). By
default the secret is random per run, so pseudonyms differ between runs and
are not linkable across them. Pass `--secret-file` to get stable pseudonyms
across runs; whoever holds that file can confirm guesses, so keep it private
and outside the repo.

### What `publish` checks

`publish` does **not** trust the stamp (it is self-declared and the digest is
an integrity check, not authenticity). It validates every line of every file
first (stamp + digest + its own re-scan), reports where and what kind of hit —
never the value — and copies nothing unless everything passes. A file name in which
the re-scan finds anything (a host name too), a file with no records and a number under a name key
refuse too.

The re-scan has its own patterns, so that a shape the scrub misses has a second
chance of being seen. The two are not independent all the way: they share the
lists of name keys, of public server names and Windows authorities and of file
endings, and one person wrote both. The tests show that the re-scan sees their
raw shapes with every scrub pattern switched off. They cannot show that no shape
is missed by both.

It undoes URL, HTML and JSON escapes, look-alike and zero-width characters and
`[.]`, removes the pseudonyms the scrub writes, and refuses what its patterns
still match. Some of that the scrub does not replace:

- a profile name with spaces, two spaces or a parenthesis, where the end of the
  name is unknown (`C:\Users\Ann Marie Smith logged in: …`). This also refuses
  harmless text there (`C:\Users\bob ran x: …`);
- a second word behind the pseudonym of a user or account label, or behind
  `DOMAIN\name`. `publish` walks the line word by word: every word up to the next
  `key=` or `key:` that looks like a name is refused (a capital, or a letter of a
  script without capitals; behind `User Name:`, `Display Name:`, `Full Name:` or
  `Real Name:` also a lower-case one), so `user=Anna Zedmann logged on`,
  `user="Anna" Zedmann`, `user=Anna Zedmann7` and `user=Anna Zedmann id: 4`;
- a value in brackets behind a user or host label, also in up to four brackets and
  behind `SourceUserName:`, `TargetUserName:` and the like;
- four or more single letters with signs, spaces or line breaks between them, and
  four or more fields or list items in a row that hold one letter each;
- a display name in front of an address (`Ann Smith <ann@…>`), a capitalised
  second word after `User Name:` or `Account Name:`, or after a comma behind
  `user=`, an unclosed `user="Ann Smith`;
- a user or host pseudonym followed by `=` and a word (or a pseudonym and a
  capitalised word), or by `:` and one last word: the scrub may have taken the
  label of what follows. A line such as `zedbox: started` is refused too;
- LDAP names without `DC=`;
- MAC addresses made of digits only or letters only, spaced, or in a DUID;
- addresses with a date or a port attached by dashes or underscores, wildcard and
  short CIDR forms, auditd `saddr=`;
- escaped or disguised values (`192.168.1[.]5`, full-width digits), binary SIDs.

Some harmless text is refused too: a capitalised word anywhere behind a user name,
before the next `key=` or `key:` (`user=bob Restarting`, `user=bob logged on from
Berlin`), or four one-letter values in a row (`e.g. i.e.`,
`a, b, c, d`). A 12-digit number that is not a MAC (a serial number, a cloud account)
is refused as well, and so is a scrubbed `failed.\nuser=name` (`failed.\n` reads as a
domain). To publish after a refusal, correct that text in the **review**
file and run `scrub` again (editing the scrubbed copy breaks its digest).

### Every unknown word gets an answer

The patterns above know what an address or a name looks like. They do not know that `zedmann` in `backup for zedmann
failed` is a person. So `publish` then looks at every word that is left, with the same code and the same list of public
words as the lab scrubber ([`scrub_public_words.txt`](../../tools/scrub_public_words.txt): words of Windows messages,
commands and programs). A word that is neither on the list nor a pseudonym stops it: nothing is published, the exit code
is 3, and each such word is listed with a count and the first three places. **That list can hold names and passwords:
do not share it.**

`publish --review` shows one word after the other, with the text around it, and takes one answer for each:

| Answer | Effect |
|---|---|
| `a` | harmless: the word stays, here and in every later run |
| `r` | replaced everywhere by a pseudonym `word-<h>`, here and in every later run; the scrubbed source stays as it is |
| `q` | stop; the answers so far are kept |

There is no answer for all words. The question needs a terminal, and what was typed or pasted before a question is on the
screen does not count.

The answers are in `eval/real/words.jsonl` (`--words`), so the next run asks only about new words. The file is
git-ignored, and `publish` refuses a place that is not. **It can hold names in clear text: keep it private.** To take an
answer back, delete its line. An answer is about the word as it is written: `Mark` and `mark` are two words. It holds
wherever that word stands later, so accept a word only if it is harmless everywhere.

A word that cannot be replaced where it stands (in encoded text, one sign in each of several fields, in a file name)
stops `publish` too. Correct it in the review file and scrub again.

Expect a long list the first time: numbers of three digits and more, product names and the names of log sources are
unknown words too. A word that holds a replaced one (`svc-zedmann`) needs no answer of its own; what is left of it does.

Not listed, because the form and the place say what it is:

| Not listed | Where |
|---|---|
| keys of the event schema and of the review record | anywhere |
| numbers within their range: times from 2000 to 2099 in milliseconds, scores to 100, ports to 65535, process ids to 4194304, class and type numbers | only in the schema's own field of an event, or at the top of the record (`time`, `score`, `src_endpoint.port`, the two counts of event ids to 99999) |
| ids: a UUID, or 16, 32 or 64 hex digits | only under `siem.ingest_id` and `siem.trace_id` of an event, and `missing_event_ids`, `alerts_digest` and `scrub_digest` of the record; not if it has no letter, or is text written as hex |
| ids and titles of the rules in `contracts/rules`, the fixed values of `level`, `verdict`, `kind` and `deck` | only at the top of the record |
| a date with its time | in any text |
| a number to 65535 behind `port` | in any text |
| a process id to 4194304 (`sshd[4021]:`) | only in front of `]:`, at the start of a text or behind a date and one word |

**A private value that has such a form, at such a place, is not listed either.** For example: a five-digit postal code
or staff number behind the word `port`; a number of up to seven digits in brackets at the start of a text (`Haus[10115]:`);
a number of up to nine digits written as the fraction of a second; a 13-digit number under a time field that is also a
time from 2000 to 2099; a card number with a letter added, or a short name written as hex among other bytes, under an id field.

What the list does not show:

- a value made only of public words, or of single letters and numbers of one or two digits with fewer than four of
  these in a row;
- a name that is also a public word: many common names (`Mark`, `Rose`, `Schwarz`) are taken off the list and are asked
  about, but not every name;
- a name cut into pieces that are all public or accepted words, or one letter per record;
- a word that the reader takes for harmless.

### What can still get through

**Neither `scrub` nor `publish` is proof that a file holds nothing private. Read
the published files before you share them.** The patterns let the following pass.
Most of it then stands on the list of unknown words, so there it depends on your
answer; what that list does not show is above.

- **not looked for at all:** passwords, tokens, API and access keys and other
  secrets, GUIDs (a MachineGuid too), phone numbers, base64 or otherwise encoded
  text, addresses written as one number, cloud resource names (Azure resource
  groups, GCP projects, instance ids);
- **a name in running text with no label and no name key anywhere:** `for user
  bob from`, `net user bob`, `-Identity bob`, a mail subject, the full name in a
  `passwd` line, `ssh srv1`, `connect srv1:445`;
- **a name under a key that is not on the list** (`vm`, `server`, `device`,
  `node`, `cn`, `subject`, …), a name used as a dictionary key, a value split
  into a list (`argv`, address parts);
- **a second word of a name:** in lower case behind `user=`, `User:`, `acct=`,
  `owner:` and the like (`user=anna zedmann`); behind a host label
  (`host=Anna Zedmann`); on the next line; after the next `key=` or `key:`
  (`user=Anna port=1 Zedmann`) or as such a key with `=`; directly followed by a
  colon and a digit (`Zedmann:4`); one of the words that usually follow a name in a
  log (`Server`, `Access`, `Command`, …, the full list is `_NOT_SECOND` in the
  tool); one that ends like a field name (`ZedId`, `McType`); one with a dot or a
  slash inside, or starting with a digit; and a name with no label and no `DOMAIN\`
  in front (`Anna Zedmann: denied`);
- **a value in brackets:** in five brackets or more, holding a bracket or a quote of
  its own, longer than 256 characters (the scrub leaves these; `publish` refuses
  most of them), or behind a label that is not a user or host label (`from=<name>`);
- **a name in pieces:** fewer than four letters; letters with a literal `\n`, digits
  or other letters between them (`a1n1n1a`); one-letter switches or folders, the
  same `-` or `/` before every letter (`-a -n -n -a`, `/a/n/n/a`); one letter per
  record or per event; and parts of two letters and more in two fields (`zed` and
  `mann`) or with no key or label that taught the name;
- **parts the scrub does not take:** `SN=` and `GN=` in an LDAP name, a domain that
  starts with a digit, the domain of a host name given alone
  (`zedbox.zedcorp.test` does not teach `zedcorp`), the CEF names `suser`,
  `duser`, `shost`, `dhost` as JSON keys (as `key=value` text they are handled), a
  service principal right after an escaped line break (`\ncifs/srv1`), an address
  in triple quotes with `%40`, the MCP server name in other text;
- **a number behind `acct`, `owner`, `login` or a host label that no rule took:**
  `acct: 7712345`;
- **a second folder of a profile path:** `C:\Users\ZEDCORP\name` (the first is
  read as the folder);
- **a learned name written differently:** words reordered, glued to other
  characters, a number of fewer than five digits, a name learned only from
  `metadata.product.name`;
- **other spellings:** `ZEDCORP/name`, a second backslash after the name, a domain
  with a space in it (its first word stays), a domain that is also a public
  Windows word (`DATA\name`), spaced dots, octal or caret escapes, a shell-escaped space, a path encoded
  as one word (`C--Users-bob-…`), a fifth number glued to an address;
- a real host name that looks like a pseudonym (`host-20261222`).

**A set that an earlier version of this tool accepted is not proven clean.**
Run `publish --review` on it again, and read it.

## Grading

Per rule: `n = tp + fp`, `precision = tp / n` (None when n = 0), a 95% Wilson
interval, and a `LOW-N` flag when n < 10 (one label is not "100%"). Labels are
deduplicated by `alert_id` (last wins). Orphan labels (alert_id not in the
review) are counted and **excluded** from every rule row and the verdict
distribution. `grade.py` exits 2 on a missing/empty labels file or an empty
review instead of printing an empty table.

## Git hygiene

`.gitignore` covers `eval/real/review/`, `eval/real/labels.jsonl`,
`eval/real/words.jsonl`,
`eval/real/out/`, `eval/real/latest.{json,md}`. The committed code
(`tools/alert_labeller.py`, `tools/label_words.py`, `eval/real/grade.py`) is fully synthetic-testable:
`python tools/test_alert_labeller.py` (wired into the fast tier) exercises the
export join, label safety, scrubbing, the publish gate, the output-path guard
and grading on code-generated fixtures; `tools/test_label_words.py` does so for
the word check.

## Workflow note

Steps 1–3 run against a LIVE stack the owner operates (the same dumps the
WP-2.3 report takes). Step 4+ can run anywhere — the scrub makes the
artifacts shareable, which is the only way a labelled file ever leaves the
box. The scrub works by shape and by key, so read "What can still get through"
above before sharing.
