# Public labelled data for the ungraded rules — licence record (WP-4.5)

Status: **licence survey recorded 2026-11-06; ATLASv2 and OpTC desk check appended 2026-12-01 (see the B6 section below).** The datasets listed below are the ones
the survey looked at; it is not an exhaustive search of all public data. Provenance
differs by row: the HAI, Nature (ICS network attack), invictus-ir and SpamAssassin rows quote a
licence clause read at the linked source. The Morris/UAH row records that the page
carries no licence text. The Enron and MITRE ATLAS rows quote no clause and
are judged on fit. The SWaT, WADI and EPIC rows (one shared iTrust page) were **not
re-fetched** when this was edited and rest on the independent PR review's web check of
2026-11-11. The verdicts decide
which public data MAY legally be used to grade FENGARDE's currently ungraded
rule families. **Nothing in this WP downloads, ingests, or commits any of
this data** — it is the licence record the brief asked for.

## Governing statement (the bar)

**Ungraded rules stay ungraded until real data exists.** A rule whose grade
today rests only on synthetic fixtures (the repo's own attack fixtures,
twin/oracle scenarios) is reported as ungraded — scorecard and benchmark
already keep fixture-only rules out of the graded columns
(`untested_rules`, fixture lanes never folded into corpus confusion; see
`eval/detection_accuracy/attack_fixtures.py`). Adding a dataset to this
record does NOT grade anything; a follow-up WP must fetch it, replay it
through the real WS-2→WS-4→WS-8 path into OCSF, and grade it before any rule
leaves the ungraded column.

The repo is **Apache-2.0**. CC BY / CC BY-SA data are compatible to *use*
with attribution (metrics/report output is not an adaptation of the data; a
derived dataset committed to the repo would carry the dataset's own licence
+ attribution). NC (non-commercial) and ND (no-derivatives) data are NOT
usable in a public open-source project's pipeline and are rejected below.

## Verified datasets per family

| Family (rules) | Dataset | URL (checked 2026-11-06) | Licence (verbatim source clause) | Verdict |
|---|---|---|---|---|
| OT `ot_*` (7: config_change, modbus_unauthorized_write[_ticketed], new_device_on_segment, new_engineering_connection, opcua_write_unauthorized_node, write_outside_maintenance) | **HAI 23.05 + HAIEnd 23.05** (HIL-based Augmented ICS; 52 labelled attack scenarios, OPC-UA gateway data collection) | https://github.com/icsdataset/hai | README "License" section: *"This work is licensed under a Creative Commons Attribution-ShareAlike License (CC BY-SA 4.0)"*; the repo's own dataset-metadata table states *"CC BY 4.0"* (discrepancy recorded — both are BY-family with attribution; SA additionally constrains derivatives, not evaluation results) | **Licence cleared; no known fit to any of the 7 `ot_*` rules** (attribution; cite Shin et al., CSET '21; keep the BY-SA-vs-BY discrepancy on record). HAI is process-sensor time-series CSV; the OPC-UA gateway was only the collection path. The 7 rules consume other inputs: `ot_config_change`, `ot_opcua_write_unauthorized_node`, `ot_write_outside_maintenance` need OPC-UA write audit events (OCSF class 6003); `ot_new_engineering_connection` needs OPC-UA audit authentication events (class 3002); `ot_modbus_unauthorized_write` and `_ticketed` need network events (class 4001) tagged `unauthorized_write` with a change ticket id; `ot_new_device_on_segment` needs a new-device network event (class 4001). No HAI file carries any of these, so HAI could not produce an input event for any of the 7 as they stand. Using it would need a sensor-to-OCSF mapping and a different (anomaly-style) rule, not these |
| OT | SWaT (Secure Water Treatment) | https://www.sutd.edu.sg/itrust/itrust-labs/datasets/ | SUTD iTrust dataset page (per the independent PR review's web check on 2026-11-11; not re-fetched when this was edited): free click-through terms and conditions with no named licence; the request form is open to academia **or non-academia**; the terms forbid sharing the data with others, require credit, and the requester's name, organisation and date are published on the site | **NOT cleared for bundling or redistribution** (the no-sharing clause bars committing or shipping the data; it does not by itself bar a local, unredistributed grading run, so "not cleared" for grading is a stricter project choice than the terms require) |
| OT | WADI (Water Distribution) | https://www.sutd.edu.sg/itrust/itrust-labs/datasets/ | same iTrust terms | **NOT cleared** (same reason) |
| OT | EPIC (Electric Power and Intelligent Control) | https://www.sutd.edu.sg/itrust/itrust-labs/datasets/ | same iTrust terms | **NOT cleared** (same reason) |
| OT | Real-world ICS network attack dataset (Nature Scientific Data, 2026) | https://www.nature.com/articles/s41597-026-06738-x | *"CC BY-NC-ND 4.0"* (non-commercial, no derivatives) | **NOT cleared** (NC+ND bar rejection) |
| OT | Morris/UAH ICS Cyber Attack Datasets (gas pipeline, power system) | https://sites.google.com/a/uah.edu/tommy-morris-uah/ics-data-sets | cite-the-paper request only; **no explicit licence text** on the page | **NOT cleared** (no licence grant; cite-only is not a redistribution licence) |
| M365 `m365_inbox_rule_external_forward` | **Office 365 Unified Audit Log Dataset (BEC) — invictus-ir** (9,608 real UAL records: inbox-rule manipulation, mailbox-permission abuse, sign-ins) | https://github.com/invictus-ir/o365_dataset | README + LICENSE: *"CC BY 4.0"* — *"reuse freely, just credit Invictus IR"* | **CLEARED to use** (strongest fit in the survey by its README: `New-InboxRule`/`Set-InboxRule` with Forward operations look like the rule's trigger; not checked whether the data exposes the user's own domain, which the rule's external-forward test needs). **Personal data:** these are real victims' audit logs (user principal names, client IPs, mailbox paths). CC BY does not address privacy law. Process locally, never commit the raw data or samples to the repo, and run a data-protection check before any follow-up WP |
| Mail `email_macro_attachment_delivered` | SpamAssassin public mail corpus (6,047 msgs, spam/ham labels) | https://spamassassin.apache.org/old/publiccorpus/ | readme states *"Copyright for the text in the messages remains with the original senders"* (no blanket licence grant; labels are spam/ham, no macro-attachment label) | **NOT fitting** (no macro labels; per-message copyright — not cleared for bundling) |
| Mail | Enron Email Dataset | https://www.cs.cmu.edu/~enron/ | released by FERC/CMU; research tradition, no labelled macro-attachment instances | **NOT fitting** (no macro labels; historical corpus, not mail-gateway attack traffic) |
| Agent `agent_*` (5) + `n8n_*` (2) | — (surveyed: MITRE ATLAS `atlas-data` is technique/case-study knowledge, not tool-call traffic; no public labelled MCP/agent-security log dataset was found in this survey. No exhaustive search was run, so this is "none found", not "none exists") | https://github.com/mitre-atlas/atlas-data | ATLAS corpus licence governs the knowledge base, not traffic data | **No suitable dataset found in this survey → rules stay ungraded** (existing evidence remains the repo's synthetic ATLAS-mapped fixtures) |

## Causal-key desk check: ATLASv2 and OpTC (B6, 2026-12-01)

Purpose: the ADR-012 causal-link claim is proven only on builder-authored
telemetry. This section records whether two public endpoint datasets could
supply real process keys. It started as a **desk check of the official pages only**
(2026-12-01): nothing downloaded, no data file opened, no account created.
The OpTC column was extended on 2026-12-02 (see its verdict): the owner and
the planning session logged in and read the release note, and a 2 GB head
sample of the first data file was read locally (nothing committed, nothing
redistributed). Every field below is either quoted from the page or note named
in its row or marked **UNVERIFIED**. Pages read on 2026-12-01: the arXiv dataset
note (via ar5iv), the two Bitbucket README pages and the REAPr `atlasv2/`
README, and the IEEE DataPort record. The Bitbucket pages are JavaScript
rendered and only showed their text in a real browser.

| Question | ATLASv2 (UIUC STS-Lab) | OpTC (DARPA TC / Boston Fusion, IEEE DataPort) |
|---|---|---|
| Primary sources | arXiv 2401.01341 (Riddle, Westfall, Bates); https://bitbucket.org/sts-lab/atlasv2 (README); labels: https://bitbucket.org/sts-lab/reapr-ground-truth (`atlasv2/`) | https://ieee-dataport.org/open-access/operationally-transparent-cyber-optc (DOI 10.21227/edq8-nk52) |
| Licence | **NOT STATED** on any primary page: the arXiv note's own page links CC BY 4.0, but that licenses the paper text only and says nothing about the dataset; the ATLASv2 README states no dataset licence, and neither repo root lists a LICENSE file (ATLASv2 root: `docs/`, `README.md`; REAPr root: four folders, `.gitignore`, `README.md`). The README asks users to cite the original ATLAS paper and the arXiv note. Absence of a licence is not a grant. | Licence field reads "Creative Commons Attribution" (link to CC BY 4.0). The page also carries DARPA text "releasing these files in the public domain", "Distribution Statement A: Approved for public release" and an as-is disclaimer. The page does not say which of CC BY and public domain governs; both are permissive, attribution is the only condition either way. The release note read on 2026-12-02 says public domain / Distribution A; the page says CC BY. |
| Redistribution | **UNVERIFIED** (no terms found). Hosted on a University of Illinois Box share linked from the README (12 GB compressed, 160 GB uncompressed per the README; the arXiv note says 154 GB). | CC BY allows redistribution with attribution, per the page's licence field. **Access caveat:** files need a login ("accessible to all logged in users"), a separate box says "requires an IEEE DataPort Subscription", and the two statements conflict on the page. 287.59 GB tarball. |
| Label granularity | Two tiers. **Per event:** Windows Security log only, malicious `EventRecordID` lists per attack (arXiv Sec 3). **Per process:** the REAPr label set (per host-scenario `.labels` and `.seeds` files, 20 of each, `h{1,2}-{s1..s4,m1..m6}`; CONFIRMED present as a listing, file format not opened, UNVERIFIED), derived semi-automatically by forward and backward process-only provenance tracing from known attack events; REAPr README says the label set covers process nodes and uses finer-grained IDs than the PID "if available". No label scheme is stated for the Sysmon or Carbon Black streams, and which stream REAPr's process IDs refer to is **UNVERIFIED**. | "labeled based on data provided by the red team" and "ground truth data on attack insertions documented", split into three attack days (23-25 Sep 2019) plus one night with no threats. The page did not state the granularity and deferred to `OpTC-data-release.md`. **Read 2026-12-02:** labels are per event (`suspicious_activity`), per host (`compromised`) and a red-team timeline to the second; fine enough, but irrelevant once the process-key condition below fails. |
| Process-creation key (ADR-012) | **UNVERIFIED.** Sysmon logs exist (XML exported from Event Viewer, one file per host and day or scenario), but neither the arXiv note nor the READMEs mention `ProcessGuid`, `ParentProcessGuid`, `ProcessId` or EID 1. Whether the Sysmon records carry a GUID can only be settled by opening a Sysmon XML file, which this check did not do. The one identifier the primary pages name is `EventRecordID` (a per-event key, not a process key). Hosts are two Windows 7 32-bit VMs. | **NO (checked 2026-12-02).** The page named the eCAR (MITRE extended CAR) JSON format and deferred the fields to the release note. The release note's eCAR example does **not** match the data: the real records are ETW kernel traces (provider `MSNT_SystemTrace`, the field table in the release note's section 4). In the head sample, Process Start (provider `3D6FA8D0-FE05-11D0-9DDA-00C04FD7BA7C`, opcode 1) carries `ProcessId` and `ParentId` as integers, `UniqueProcessKey` (a kernel object address, child only), `CommandLine`, `ImageFileName` and `UserSID`. There is **no process GUID and no parent key**, so parent links are PID-only and cannot be causal under ADR-012. |
| Size / scope | 2 hosts, 10 attack scenarios, five days in July 2022 (four benign, one attack day); event counts NOT STATED. | 500 clients, three attack days plus a benign night, a 2019 range exercise; one subset of the original collection. Measured 2026-12-02: the first file, `OpTC/24Sep19/Sys652.dat`, is 12.3 GB for one host-day; 9.3 TB unpacked in total (287.59 GB compressed). |
| **Verdict** | **DON'T RUN (yet).** No dataset licence on the primary pages (the paper text is CC BY 4.0, the data is not covered), and this record's bar is that a missing licence is a red light. Reopen if the authors state terms (a one-line email to the maintainers, owner's call) or if the owner accepts a local-only, unredistributed grading run; even then, nothing from the data is committed to the repo. Best-fit asset if reopened: it has Sysmon plus per-process labels and attacks that exercise process trees. | **DON'T RUN for causal grading (owner decision 2026-12-02, roadmap RD2 dropped).** The licence is usable (CC BY per the page, public domain / Distribution A per the release note). The conditions set on 2026-12-01 were (a) a per-process unique id on process-creation events and (b) label granularity finer than a day/host window. (b) holds; **(a) fails**: ETW process-start records have PID and parent PID only (plus a kernel object address for the child), no process GUID and no parent key, so no causal key can be extracted. Do not spend the 288 GB download (9.3 TB unpacked) for ADR-012 grading. Detection-only use would need an ETW parser, which is not planned. |

Recorded cautions that travel with either dataset: both are lab or range
exercises, so a pass on them says the linker follows real keys on real
endpoint logs, not that it generalises to a customer estate; the ten
attacks share a common set of attack steps (arXiv Sec 4) and the REAPr README
calls them highly redundant, so attack-to-attack generalisation must not be
claimed from it; the REAPr `atlasv2/` README also notes background experimenter
activity that wrongly implicates some remote hosts in several attacks, which affects network labels,
not the process chain.

## What "cleared" means and what it does NOT mean

- **Cleared-to-use** rows are licence-usable for a future grading WP, not yet
  graded, and licence is all that "cleared" says. HAI has attack-window labels
  on process-sensor time series. It carries none of the event types the 7
  `ot_*` rules read (see the HAI row), so it is not a grading source for those
  rules. Whether HAI is useful for anything else in this project is the
  follow-up WP's decision, not this record's.
- **NOT cleared / NOT fitting** rows are final for this project as-is: terms
  that forbid sharing (SUTD) or an NC/ND licence would put the public
  repo in violation if the data were bundled; a missing licence is a red light, not a grey light.
- Nothing here changes any scorecard row today. The next WP that wants a
  rule graded first shows: dataset downloaded → licence re-verified at fetch
  time → replayed end-to-end → graded → scorecard row updated → and only
  then does the "ungraded until real data exists" marker leave.
