---
date: 2026-11-06
area: [accuracy-corpora]
prs: []
migrated: true
---
# WP-4.5 public labelled data licence record (2026-11-06, branch wp/4.5-public-labelled-data, docs only)

Moved verbatim from `SSOT.md` section 1 (old line 47) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| **WP-4.5 public labelled data licence record (2026-11-06, branch `wp/4.5-public-labelled-data`, docs only)** | `docs/design/ungraded-data-licences.md` records, per ungraded rule family (OT `ot_*` ×7, M365 `m365_inbox_rule_external_forward`, mail `email_macro_attachment_delivered`, agent `agent_*` ×5 + `n8n_*` ×2), each public dataset candidate the survey looked at, recorded 2026-11-06 with a verdict (clauses read at the source for HAI, Nature, invictus-ir and SpamAssassin; SWaT/WADI/EPIC rest on the PR review's web check, not re-fetched). CLEARED (licence only): HAI 23.05/HAIEnd (github.com/icsdataset/hai — README license section CC BY-SA 4.0, repo metadata CC BY 4.0; discrepancy recorded; 52 labelled attack scenarios; sensor CSV with no input for any of the 7 `ot_*` rules, so no known fit to them) and invictus-ir/o365_dataset (CC BY 4.0, 9,608 real BEC Unified Audit Log records, personal data of real victims — New-InboxRule/Set-InboxRule forwarding, direct fit for the inbox-rule rule). REJECTED: SWaT/WADI/EPIC (SUTD iTrust free click-through terms: no sharing, requester name published; open to non-academics), Nature real-world ICS 2026 (CC BY-NC-ND), Morris/UAH (cite-only, no licence text). NOT FITTING: SpamAssassin corpus (per-message copyright, no macro labels), Enron (historical, no macro labels). NONE FOUND in the survey (no exhaustive search): agent/MCP tool-call traffic (ATLAS = knowledge corpus, not logs) → agent + mail stay ungraded. Governing statement verbatim: "Ungraded rules stay ungraded until real data exists." Nothing downloaded/ingested/committed; scorecard fixture-only discipline unchanged; a follow-up WP must fetch, replay end-to-end into OCSF and grade before any rule leaves the ungraded column. |
