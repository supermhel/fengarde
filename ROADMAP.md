# FENGARDE roadmap: the next 12 months

FENGARDE is an open-source security evidence pipeline and an alternative to a SIEM. It collects logs
from IT and industrial (OT) systems, normalizes them to OCSF, raises alerts and incidents from
readable rules, and packages the evidence so that someone else can check it. It runs on your own
hardware, and it works without any AI model.

## What we want to reach

### 1. Every public claim backed by a check you can repeat
We want each claim in `docs/CLAIMS.md` to be proven by a repeatable check, or to say plainly that it
is not. This includes tests on real recordings and speed figures with their conditions.
*For you:* you can see what has been shown, how, and run it yourself.

### 2. Evidence that holds up better
We plan a second copy of the newest sealing record, write-once storage for sealed packages, and
sealing of raw log lines as they arrive. Outside timestamps are planned as an opt-in;
entries in a public log are being considered.
*For you:* a later change to your logs or evidence is harder to hide.

### 3. Correct and repeatable events
Event times are to come from the record itself, so that reading the same line twice gives the same
event.
*For you:* timelines you can rely on.

### 4. Clearer incidents
An incident should keep track of all its alerts, show related incidents, and link alerts that come
from the same running process. Linking the events of one Windows logon session is being considered.
*For you:* a fuller picture of an attack, with less manual joining.

### 5. Closer to the OCSF standard
After the next release we plan a strict format test, the missing required fields, better-fitting
event classes and a FENGARDE extension.
*For you:* easier exchange with other tools that read OCSF.

### 6. A project more than one person can carry
We are looking for reviewers, and later for a second maintainer. New log source parsers, for example proxy,
NetFlow, SNMP and custom JSON, are good places to start contributing.
*For you:* more sources and a second pair of eyes on changes.

## What we will not do

- **No Kafka for now.** Redis Streams is the message bus. Kafka is a candidate only if a central
  tier is ever built.
- **No move to Elasticsearch.** Storage stays on OpenSearch.
- **No dependence on a cloud AI service.** AI triage is optional and runs on a model you host.
- **AI does not decide what is detected.** Its verdict is advice; it never creates or suppresses an
  alert.
- **No "causal" label from the order of attack tactics or from machine learning.** A causal link
  needs evidence in the data.
- **No blockchain for evidence sealing.**

## How this plan is kept

We look at this plan with each release. It promises no dates, and items can change as we learn.
The current state of the project is in [`SSOT.md`](SSOT.md), and the status of each claim is in
[`docs/CLAIMS.md`](docs/CLAIMS.md). Ideas and help are welcome in the issue tracker.
