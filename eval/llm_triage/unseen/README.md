# eval/llm_triage/unseen: a second, unseen set for WS-5 triage

112 alerts (56 malicious, 56 harmless) that nobody has tuned a prompt against. **We made them up; they are
not real incidents.** How they were made and what they may be used for was fixed before the first case
existed: [`PROTOCOL.md`](PROTOCOL.md). How far simple rules get on them, and how far they are from the old
cases: [`CHECKS.md`](CHECKS.md) (generated).

**No model has run on this set yet.** So it proves nothing about any model today. It makes a stronger
statement possible than the 54 old cases do.

**It proves nothing about real traffic, not even after a pass.** The alerts are invented, half of them are
malicious (in a real network it is a tiny share), and one author wrote them all.

| File | Role |
|---|---|
| `PROTOCOL.md` | The rules. Committed before any case. Changes only under "Deviations". |
| `scenarios.py` | The 56 pairs: raw log input, label, one sentence of reason, the fields that carry it, the mark for arguable cases, and the rules left out. |
| `build_unseen.py` | Sends the raw input through the real parsers and the detection engine and stores the request WS-5 gets. `--check` compares with the frozen file. |
| `unseen_cases.json` | The frozen set: for each case the raw input, the request, label, reason and marks. |
| `MANIFEST.json` | sha256 of the set. |
| `checks.py` | Leaks, simple rules, distance. Writes `CHECKS.md`. |
| `test_unseen_set.py` | Gate test: hash, balance, checks, every raw input sent through today's code again, and the runner with the stub and a fake server. |
| `results/` | One file per model, from its one scored run, and `STARTED.jsonl`. Not there yet. |

## Running a model: once

```sh
python eval/llm_triage/run_eval.py --set unseen --ollama-url http://localhost:11434 --model <name>
```

- **One scored run per model.** The runner refuses a second one, by the model's name and by its digest, so a
  copy under another name is refused too. A model rebuilt with other settings has a new digest and is not
  recognised; do not do that. Commit the result file, pass or fail.
- **Every start is recorded** in `results/STARTED.jsonl` before the first question, so a run stopped with Ctrl-C
  leaves a trace. It may be started again, and the result then lists the earlier starts. Commit that file too.
- The runner starts a model only from a clean commit: no tracked file changed, **no untracked file** (except in
  `results/`), and no ignored file that Python could import in place of ours. It does not read `__pycache__`, and
  it stops if a WS-5 module comes from outside the checkout. It cannot vouch for Python itself. The result holds the commit, the hash of the prompt, the hash of the
  set and the digest of the model.
- Run the model on the old 54 cases first. That is the first hurdle, it loads the model into memory, and it
  shows whether the machine answers within the time limit (`--timeout`, here 120 seconds unless given).
  An answer that comes too late counts as an error and cannot be repeated.
- The runner always works without the stub (`--direct`), takes one named model, and refuses to start if the
  set differs from the manifest.
- If the server cannot be reached, nothing is written and the model keeps its run.
- Without `--model` only the stub runs. That is allowed at any time and is only printed.

## The bar: 80 of 112 and 32 of 56 pairs

A model passes only with **at least 80 of 112 cases right and both partners right in at least 32 of the 56
pairs**. The conditions of the old bar hold as well (abstain below 20 %, error below 5 %, no stub answers).
The runner prints `PASS` or `FAIL` itself. The owner set both numbers on 2026-12-24, before any model ran.

Why so high:

| What it takes | Right |
|---|---|
| always "malicious", or a coin on average | 56 of 112 |
| the best one-line rule without AI (the length of the source address) | 65 of 112 |
| the point where the 95 % interval lies above guessing | 67 of 112 |
| counting words without AI, on pairs it has not seen | 79 of 112, 27 of 56 pairs |
| **the bar** | **80 of 112, 32 of 56 pairs** |

So 67 right is about the level of a one-line rule without AI. It would show that a model does not guess, not
that it is worth running. The bar starts where word counting ends. The pairs guard against a model that leans
to one answer: it gets one partner right for free and the other one wrong. The figures without AI come from
[`CHECKS.md`](CHECKS.md).

## What is in it

56 pairs over 31 of the 60 detection rules and 12 log sources. The partners of a pair raise the same rules from
the same source with the same score, so only the content can tell them apart. 17 cases are marked as arguable.

Addresses are private or reserved for documentation and tests (RFC 1918, RFC 5737, RFC 2544). Companies and
people are invented. Products and a few public web sites are named as they are.

### Rules without a case

| Rules | Why |
|---|---|
| `common_port_scan`, `common_port_scan_by_target`, `common_port_sweep`, `common_refused_connection_scan`, `common_lateral_movement`, `common_lateral_movement_by_source`, `common_impossible_travel`, `common_password_spray`, `common_password_spray_by_source`, `common_credential_stuffing_sustained`, `common_bruteforce_sourceless`, `common_rapid_account_lifecycle`, `dc_mass_vm_delete`, `dc_mass_vm_delete_by_source`, `ot_new_engineering_connection` | The alert is about many events together (how many targets, accounts or places), but the request holds only the last of them, so a reader has nothing to decide on. |
| `common_bruteforce_by_account` | No case written: it is dropped when the per-source rule fires on the same event, so it needs a burst split over several addresses, of which the request shows one. |
| `common_priv_grant`, `common_after_hours_admin`, `cloud_root_console_login`, `n8n_workflow_modified_after_hours` | The request says who did it, where and when, but not what for; a label would be a guess. |
| `dc_privileged_container` | The event names user, namespace and pod but not what the pod may do. |
| `ot_modbus_unauthorized_write` | The request holds function, unit and register numbers without their meaning. |
| `ot_config_change`, `ot_write_outside_maintenance`, `common_dns_exfil`, `common_dns_tunnel_by_domain` | Tried and dropped: two such events differ only in one id (the OPC UA node, the name looked up); the distance check removes ids, so every case counts as a copy of an old one. |
| `ot_modbus_unauthorized_write_ticketed` | Its score of 10 keeps it away from WS-5. |
| `ot_opcua_write_unauthorized_node`, `ot_write_unlisted_source` | Off by default. |
| `cloud_logging_turned_off`, `cloud_logging_turn_off_refused`, `cloud_key_turned_off`, `cloud_key_turn_off_refused` | Added after the set was frozen (2026-12-25). |

## If the product moves on

The set stays frozen when parsers, rules or scores change. The gate test then names the fields that no longer
come out as stored. If the change is intended, enter it in `ACCEPTED_DRIFT` in `test_unseen_set.py` with a
reason. Do not rebuild the set: a rebuilt set is a new set and needs a new protocol.
