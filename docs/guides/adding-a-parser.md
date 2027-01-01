# Adding a parser

This is a real, end-to-end walkthrough for adding a new source parser to FENGARDE. It
takes about 30 minutes and needs **only Python — no Docker, no OpenSearch, no Redis.**

A parser's whole job: turn one raw bus payload (`{source_type, raw, meta}` from the
`raw.events` topic) into a single **OCSF** event that validates against Contract A.
All the source-format heterogeneity lives here, at the edge; the rest of FENGARDE only
ever sees clean OCSF.

The extension point is deliberately small. Adding a source = **add one module +
register it**. You never touch an existing parser.

---

## Before you start

Make sure the existing tests pass, so you have a clean baseline:

```sh
cd services/ws2-normalization && python test_contract.py
# -> [OK] WS-2 contract test PASS
```

---

## The four edits

These make the parser work and pass its own tests. The full gate asks for a few
more, listed under [Verify](#verify).

We'll add a fictional `acme_firewall` parser as the running example. Substitute your
real source type and OCSF mapping.

### Edit 1 — create the parser module

Copy the Linux SSH parser as your template — it's the cleanest example of the full
pattern (regex classification, `base_event()` scaffolding, `src_endpoint`/`actor`):

```sh
cd services/ws2-normalization/parsers
cp linux_ssh.py acme_firewall.py
```

Now edit `acme_firewall.py`. The key pieces of a parser are:

1. **Subclass `Parser`** and set the class attributes that drive the `siem.*` block
   and metadata:

   ```python
   from .base import Parser, SEV_HIGH, SEV_INFO

   class AcmeFirewallParser(Parser):
       SOURCE_TYPE = "acme_firewall"      # matches raw["source_type"]
       SECTOR = "common"                  # bank | datacenter | common
       ORIGINAL_FORMAT = "syslog"         # metadata.original_format enum
       PRODUCT = {"name": "ACME Firewall", "vendor_name": "ACME"}
   ```

2. **Implement `parse(self, raw)`** — return one OCSF event, or `None` if the line
   isn't relevant (the caller drops `None`). Use `self.base_event(...)` to build the
   common OCSF scaffold, then fill in the source-specific endpoints/actor:

   ```python
   def parse(self, raw: dict) -> Optional[dict]:
       line = raw.get("raw")
       if not isinstance(line, str):
           return None
       meta = raw.get("meta") or {}

       # ... your regex / field extraction here ...
       # classify into an OCSF class_uid + activity_id + severity

       event = self.base_event(
                 class_uid=4001,          # e.g. Network Activity; pick the right OCSF class
                 activity_id=6,           # per contracts/ocsf-classes.md
                 severity_id=SEV_HIGH,
                 time_ms=to_epoch_ms(...) or receipt_ms(meta),   # both from .timeutil; never the current time
                 # a text line with a date in front of the tag or in a field: .line_time (line_time, header_stamp, mark)
                 meta=meta,               # the payload's "meta" dict (received_at, trace_id, tenant_id, ...)
                 ingest_id=meta.get("ingest_id"),
                 sector="common",         # bank | datacenter | common -- feeds siem.sector for rules
                 status="...",            # optional
                 message="...",           # optional human-readable summary
             )
       event["src_endpoint"] = {"ip": src_ip}   # parser fills these in; only when valid_ip() accepts src_ip
       # event["dst_endpoint"] = {...}
       # event["actor"] = {"user": {"name": user}}
       return event
   ```

   **What `base_event()` does for you** (see `parsers/base.py`): it builds the
   `metadata` block (version, product, original_format), sets `category_uid` to
   `class_uid // 1000` (floored), and — importantly — **derives** `type_uid` via
   `make_type_uid(class_uid, activity_id)`. Never hand-set `type_uid`; the contract
   test enforces the invariant `type_uid == class_uid * 100 + activity_id`. It also
   always sets the `siem.*` block (`sector`, `source_type`, `ingest_id`, `trace_id`,
   `tenant`). You only add
   `src_endpoint` / `dst_endpoint` / `actor` on the returned dict.

3. Rename the class and delete the SSH-specific regexes/classification you copied,
   replacing them with your source's logic.

**Invariants every parser must honour** (the contract test checks these):

- `type_uid` is derived, never hand-set — always via `base_event()`.
- The `siem.*` block is always set (handled by `base_event()`).
- `category_uid == class_uid // 1000`.
- The output validates: `shared.ocsf.validate(event) == []`.

### Edit 2 — register the parser

Open `services/ws2-normalization/parsers/__init__.py` and register your class in the
registry (the `_REGISTRY` dict). Add the import and add an instance to the `_REGISTRY`
comprehension:

```python
from .linux_ssh import LinuxSshParser
from .acme_firewall import AcmeFirewallParser     # <- add the import

_REGISTRY: dict[str, Parser] = {
    p.SOURCE_TYPE: p
    for p in (CiscoAsaParser(), ActiveDirectoryParser(), VmwareVsphereParser(),
              LinuxSshParser(), AcmeFirewallParser())   # <- add the instance
}
```

That's all the wiring WS-2 needs. `get_parser(source_type)` now returns your parser, and
`resolve(...)` will route to it on an exact `source_type` match. If your source is a
text syslog line that arrives over WS-1's UDP listener, it will arrive labelled
`source_type=generic_syslog` (WS-1 stamps every datagram that way): add a branch to
`_sniffed()` in `parsers/__init__.py` so `resolve()` can hand the line to your
parser. For that label the sniffed parser is used only if its `parse()` returns an
event; otherwise the line falls back to `generic_syslog`. Any other explicit
`source_type` stays authoritative and is never re-routed by content.

### Edit 3 — make the contract test exercise it

The WS-2 contract test (`services/ws2-normalization/test_contract.py`) is
sample-driven. Three small additions:

1. Add a raw sample for your source to
   `services/ws2-normalization/mocks/raw_samples.json` (under `"samples"`), shaped like
   the existing entries: `{"source_type": "acme_firewall", "raw": "...", "meta": {...}}`.

2. Add your source to the `expected` map in `test_contract.py` (the `expected = {` dict in `run()`),
   declaring the `(category_uid, class_uid, activity_id, sector)` that is right for that sample:

   ```python
   expected = {
       "cisco_asa": (4, 4001, 6, "common"),          # deny
       # ... the other sources ...
       "acme_firewall": (4, 4001, 6, "common"),      # <- add yours
   }
   ```

3. Add one sample per **kind of record** your parser knows (allow, deny, log on, log off, an action it does not
   know, ...) to `services/ws2-normalization/mocks/class_samples.json`, each with `expect`: its
   `[category_uid, class_uid, activity_id]`. Take the ids from
   [`contracts/ocsf-classes.md`](../../contracts/ocsf-classes.md) and the meaning of the record, **not from your
   parser's output**: copied from there, a wrong class would prove itself.
   `python tools/test_ocsf_profile.py` fails when your parser gives an activity that no sample shows. A new kind of
   record that no test contains stays unseen, so think of the sample yourself.

The test then parses your samples, validates the OCSF output, checks the `type_uid`
invariant, and confirms category, class, activity and sector match — and runs your sample through the full
in-memory bus loop alongside the others.

### Edit 4 — add a rule-producer fixture (do not skip this)

`tools/check_rule_producers.py` is a separate, mandatory gate (`make test` runs it) from
the contract test above — it proves every detection rule's fields are actually
producible by SOME real parser, not just present in a synthetic sample. It works off its
OWN fixture set, `FIXTURES` in that file, keyed by `source_type` — **your new parser
needs its own entry there too**, even though it already has one in
`raw_samples.json` for Edit 3.

This step has a real history of being skipped: the `sysmon` parser shipped without a
`FIXTURES` entry and sat completely unchecked for a month before anyone noticed (the
gate's own missing-fixture check existed but wasn't wired into its exit code at the
time). That's now fixed — a missing entry is a hard `[FAIL]`, not a silent skip — so
skipping this step no longer ships silently, but it still means your first CI run fails
instead of your PR being clean the first time.

Add an entry mirroring your Edit-3 sample(s):

```python
FIXTURES: dict[str, list[dict]] = {
    ...
    "acme_firewall": [
        {"raw": "...", "meta": {}},
    ],
}
```

Verify it's wired correctly:

```sh
python tools/check_rule_producers.py
# -> [OK] all N rules are satisfiable by a real event ...
```

---

## Verify

One command, no infrastructure:

```sh
cd services/ws2-normalization && python test_contract.py
# -> [OK] WS-2 contract test PASS
```

If it fails, the output lists exactly what's wrong (invalid OCSF with the validation
errors, a class/sector mismatch, or a `type_uid` invariant violation). Fix and re-run.

Finally, run the full gate before opening your PR:

```sh
make test     # or: ./run_all_tests.sh
```

With only the four edits the full gate still fails. It also asks for:

- **WS-1's list of source types**: add yours to `REGISTERED_SOURCE_TYPES` in
  `services/ws1-collectors/collectors/http_json_collector.py`; without it HTTP ingest
  answers 400. If your parser keeps `TEXT_LINE = True` from the template, also add it to
  `TEXT_LINE_SOURCE_TYPES` in `collectors/text_line_types.py`.
- **A fuzz harness**: `tools/fuzz/fuzz_acme_firewall.py`, copied from a neighbour. The
  fuzz workflow finds it by its file name.
- **The parser count**: `python tools/check_counts.py` names each page to update,
  `python tools/build_site.py` rebuilds the project site. `docs/claims.yml` quotes the
  count too: change it there and run `python tools/claims.py`.
- **Hostile values**: `parsers/test_extreme_values.py` mutates your Edit-4 fixture, and
  every event that still comes out must be valid OCSF.

---

## Bonus: see it detect

If your source emits OCSF Authentication failures (`class_uid: 3002` with `status: Failure` and
`activity_id` 4 or 1; add a sample to `services/ws4-detection/test_failed_logon_sources.py`), the bundled brute-force rule
(`contracts/rules/common_bruteforce.yml`) will fire on it for free — 10 failures from
one `src_endpoint.ip` within 60 seconds. That's the same source-agnostic path the
Linux SSH and Active Directory parsers already light up. The WS-4 detection contract
test asserts the alert triggers on the 10th attempt — also runnable with zero infra:

```sh
cd services/ws4-detection && python test_contract.py
```

---

## Where to look

- `services/ws2-normalization/parsers/base.py` — the `Parser` contract and
  `base_event()` helper.
- `services/ws2-normalization/parsers/linux_ssh.py` — the template to copy.
- `services/ws2-normalization/parsers/__init__.py` — the registry (Edit 2).
- `contracts/ocsf-classes.md` — OCSF classes and activity_ids you can map to.
- `services/ws2-normalization/test_contract.py` — the zero-infra verifier (Edit 3).
- `tools/check_rule_producers.py` — the anti-dormancy fixture gate (Edit 4).
