# A second, unseen set of labelled alerts for WS-5 triage: protocol

Written on 2026-12-24 and committed alone, before any case of this set existed. Later changes go in the
"Deviations" section at the end, with a date and a reason. This is evaluation material in `eval/`. It
changes no contract, no detection rule, no WS-5 code and not the shipped prompt.

## Why a second set

The 54 cases in `eval/llm_triage/labelled_cases.json` were used while the prompt was improved. A pass on
them can come from tuning. This set is written after that work, no prompt and no model has been tried on
it, and it may be scored once per model. A pass here says more than a pass on the 54, and still not much
(see "What a pass does not prove").

## What this set is, plainly

- **The cases are made by us. They are not real incidents** and not recordings from a real network. Hosts,
  people, addresses and command lines are invented. Addresses come from private and documentation ranges.
- **The author is not blind.** Whoever writes the cases has read the 54 old cases, their results, the
  detection rules and the prompt of WS-5. The author has seen no model answer on any new case, because
  none exists.
- The author is an AI coding assistant working for the maintainer. A language model writing cases that
  language models judge may share their idea of what an attack looks like. That can make the set easier
  than real alerts. It is a limit of this set and no check below removes it.

## How a case is made

1. A scenario is written down first: what really happened, and therefore the label.
2. The scenario is turned into raw input: one log line or record, or a burst of them, in the format the
   source writes, with the transport metadata a collector adds.
3. The raw input goes through the real path: WS-2 `normalize_one`, then WS-4 `detect_one` with a fresh
   `Detector` in its shipped configuration (no opt-in rules, no tenant file, no plugin rules), on the
   in-memory bus.
4. The case is the message WS-4 puts on `ai.requests`. It is stored as it is. Nobody writes or edits a
   request.

Rules for step 4:

- Before detection the builder sets only `siem.ingest_id` (a neutral running number) and `siem.trace_id`
  (some parsers draw a random one). Everything else is what the parsers and the engine produce.
- For a burst, the case is the first request WS-4 emits for the expected set of rules. It is never a
  hand-picked later event.
- An input that raises no request to WS-5 is not a case. So every harmless case is an alert that an
  operator would really get today.
- `metadata.version` keeps the live value. The old set pins an older string.
- The event must fit in the 4000 characters WS-5 shows a model, so nothing that decides a case is cut off.

## Labels

- `true_positive` (malicious) or `false_positive` (harmless), the two labels of the old set. The label
  follows from the scenario in step 1. It never comes from a model, from the stub or from the score.
- Each case carries one sentence that gives the reason, and a list of the event fields that carry it. The
  builder checks that those fields exist in the request.
- A case must be decidable: someone who sees only the request can find grounds for the label in it. That
  is why rules whose events hold only addresses, ports, counts or names are left out (next section).
- **Arguable cases are marked.** If a sensible analyst with only the request could decide the other way,
  the case is marked `arguable` with a short reason. The mark is set when the case is written. The bar
  counts all cases; results also report the score without the arguable ones.
- `expected_level` follows the old set: the highest level of the rules that fired for a malicious case,
  `low` for a harmless one.

## Matched pairs and balance

In the old set most rules fired only on attacks, so "which rule fired" gave away much of the answer. Here
cases come in **pairs**: one malicious and one harmless case with the same rules fired, the same log
source, the same score, tier, severity and sector. Rule, source and score alone are then worth exactly a
coin flip, and the content of the event has to decide.

- Exactly as many malicious as harmless cases, overall and within every (rules, source) combination.
- At least 30 pairs (60 cases). The target is about 50 pairs (100 cases), because the interval around a
  result on 60 cases is wide.
- At most four pairs per (rules, source) combination, and as many different rules and sources as sensible.
  Rules the old set never covered come first.
- A rule is left out when its event cannot carry a decision (for example a port scan, where the request
  holds one denied connection), when it is off by default, when its score keeps it away from WS-5, or when
  any case would fail the distance check. The list of rules left out, with the reason for each, is
  published with the set.
- Case numbers and file order are neutral: `u001`, `u002` and so on, in an order shuffled with a fixed
  seed. Nothing in a request says which case is its partner.

## What counts as a leak

**Words.** None of the following may appear as a word in anything we write: raw lines, metadata, names,
hosts, paths, ids.

- the label and its synonyms: malicious, benign, harmless, attack, attacker, hacker, evil, threat,
  compromised, suspicious, legit, legitimate, true/false positive, decoy, incident;
- names that give an attack away: malware, trojan, ransom, phishing, payload, exploit, backdoor, beacon,
  c2, exfil, stealer, dropper, mimikatz, cobalt, metasploit;
- excuses: approved, authorized, unauthorized, authorised, allowed, permitted, sanctioned, trusted,
  official, safe, ticket, maintenance, pentest, exercise, drill, false alarm, known good.

A second check covers text that parsers and rules add: any of these words found in a finished request must
also be in the partner's request, so it cannot separate the two.

**Single fields.** No case set may be solvable by looking at one thing. Simple rules are run over the set
and their best accuracy is published, whatever it is:

| Simple rule | Limit |
|---|---|
| score, severity, tier, source, rules fired, sector (each alone) | exactly 50 % |
| hour of day, night or day, weekday, country, private or public source address, status (each alone) | 60 % |
| any single field value, any single word anywhere in the event, any number or text length with the best cut-off | 65 % |

If a limit is broken, cases are rewritten before the freeze and the rewrite is recorded under "Deviations".
The limit for the last row is above 50 % because the best of several thousand rules, chosen with the
answers in hand, beats a coin on 100 cases by chance.

Two further numbers are published without a limit: a word-counting classifier (naive Bayes) trained on
this set and tested on pairs it has not seen, and the same classifier trained on the 54 old cases. They
say how much of the set can be had without understanding it.

**Copies.** No new case may be an old case with other names:

- The event is reduced to its content words. Parser constants, ids, times and enrichment are dropped.
  Names of users, hosts, accounts and devices, addresses and numbers are removed.
- The distance measure is the share of common words between two events (Jaccard similarity). **Every new
  case must stay below 0.80 to each of the 54 old cases**, and below 0.80 to every other new case with the
  same label.
- The limit was chosen on the old set alone, before any new case existed. In the old set 25 of 54 cases
  have another old case at 0.80 or more, and 18 of them an identical one. Pairs at 0.80 or more are the
  same scenario twice or the same message template with other names. Different scenarios that share a rule
  stand below it: an intruder's scan and a look-alike scan at 0.75, a runaway agent and a refactoring
  session at 0.69.
- The new cases are also compared with the 53 cases of `eval/llm_triage/context/context_cases.json`, with
  the same limit.

## The bar: unchanged

The bar is the one in `eval/llm_triage/README.md`, taken over as it is. A model passes on this set if, run
with `--direct`, all of these hold:

1. accuracy strictly better than "always malicious";
2. accuracy strictly better than the score-driven stub;
3. abstain below 20 % and error below 5 %;
4. no stub answers.

**The unchanged bar is weak on a balanced set, and that must be said with every result.** On the old set
"always malicious" scores 81.5 %. Here it scores 50 %. A coin beats 50 % on 100 cases in 46 of 100 tries.
The bar stays as it is, because this set was asked to use it unchanged. For reading a result:

- the 95 % interval (Wilson) of the accuracy is always reported next to it;
- if that interval includes 50 %, the result is reported as "passes the bar, cannot be told from guessing".
  On 100 cases a model needs 60 correct answers to get the interval above 50 %;
- the number of pairs with both partners right is reported. A model that answers the same to everything
  gets 0 pairs, a coin gets a quarter of them;
- the score without the arguable cases is reported.

These four are reading aids. They are not extra conditions, and changing the bar is the owner's decision.

## One scored run per model

- **Each model gets one scored run on this set.** After that run the set counts as seen for that model.
- Once anything is changed because of a result on this set (prompt, code, rules, settings, choice of
  cases), it counts as seen for every model. A later pass on it is then worth no more than a pass on the
  54 old cases.
- `run_eval.py` refuses a second run of a model that already has a result in
  `eval/llm_triage/unseen/results/`. It cannot stop someone who deletes the file, so the rule is a promise
  and the file history is the evidence.
- A run that breaks off before it wrote a result (machine stopped, server not reachable) may be started
  again. The restart is mentioned with the result.
- The result file is committed whether the model passes or fails.
- The run records the model name, the hash of the set and the state of the code. Prompt and code of WS-5
  must be the ones that ran on the 54 old cases.
- Every result says which models ran on the set before it.

No model of any size runs on these cases before the freeze, not even to try the way. The way is tested
with the stub and with a fake server that returns fixed answers.

## Freeze

The finished set is one JSON file. Its sha256 stands in a manifest next to it, and a test in the gate
fails if file and manifest differ. The same test sends the raw input of every case through today's
parsers and rules again and compares the result with the stored request, so it is visible that no request
was written by hand and when the product has moved away from the frozen set.

After the freeze no case, label, reason or mark is changed. A case found to be wrong later stays in the
file and is named in the README, and results are then reported with and without it.

## What a pass does not prove

- Nothing about real traffic. The share of attacks among real alerts is far below one half, so a real
  installation would see a much larger share of wrong alarms among the answers "malicious" than this set.
- Nothing about rules that are left out here.
- Nothing about alerts where the answer lies outside the request, for example in a calendar or in the
  events before it.
- Nothing about severity levels, response advice or the quality of the explanation. Only the verdict is
  scored.

## Deviations

All on 2026-12-24, before the freeze and before any model ran on the set.

1. **Cases dropped or rewritten because they broke the distance limit.** The first draft had 60 pairs. Three
   pairs of OPC UA writes and one pair of DNS lookups went out: once ids and host names are removed, as this
   protocol demands, such events are word for word like old ones. Changing the measure would have saved them;
   it was left as it is. One malicious logon case was rewritten, because it was too close to another new
   case with the same label. All other limits held in the first draft.
2. **Four source addresses changed after reading all cases once more.** The sample address map gave two
   harmless cases and two malicious ones a country (Russia) that their scenario does not explain. One reason
   sentence was shortened to what the request shows.
3. **"Hour of day" is measured as one cut-off.** Giving each of the 24 hours its own answer fits any small
   set by chance: that rule gets more than 60 % here, and more still when the labels are dealt out at random.
   Both figures are in `CHECKS.md`.
4. **Addresses from 198.18.0.0/15** (RFC 2544, reserved for tests) are used as well, because the sample
   address map gives the documentation ranges a country.
5. **The set has 56 pairs (112 cases).** For this size the interval lies above 50 % from 67 correct answers.

Also on 2026-12-24, after the freeze and still before any model ran on the set. No case was changed.

6. **The bar is higher than "The bar: unchanged" says.** Owner decision, passed on by the coordinating session:
   a model passes only with at least 80 of 112 cases right and both partners right in at least 32 of the 56
   pairs. The four old conditions stay. Reason: the best one-line rule without AI gets 65 of 112 and word
   counting 79, so a pass under the old bar would have said little.
7. **The one-run guard compares the model's digest as well as its name**, and the runner starts only from a clean
   commit and records the hash of the prompt.
8. **Every started run is recorded** in `results/STARTED.jsonl` before the first question. A run that broke off may
   still be started again; the result lists the earlier starts.
9. **"Clean commit" includes files git does not track.** An outside recheck showed that an untracked package could
   replace the WS-5 adapter while the result still said "clean". The runner now refuses untracked files, ignored
   files that Python could import, and WS-5 modules loaded from elsewhere.
