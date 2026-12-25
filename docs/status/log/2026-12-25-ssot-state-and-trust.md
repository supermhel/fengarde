---
date: 2026-12-25
area: [governance]
prs: []
claims: [ssot-area-state, ssot-doc-trust, why-honest]
---
# SSOT.md states come from the register, and "Current" means a check or a dated review

- **State.** A State sentence is the `state` of a claim row, shown with its id and its proof or status;
  `python tools/ssot.py --write` renders it, `--check` compares. Rows `ssot-area-state` and `ssot-doc-trust` are PASS,
  `why-honest` stays INSUFFICIENT: rows that no CI job runs remain.
- **Trust.** The reviewed documents (README, SECURITY, CONTRIBUTING, `contracts/`, `docs/guides/`, the ADRs, the
  degradation matrix, the adversarial README) were read against the code at `311db01e` and corrected.
  `docs/guides/capabilities.md` was read in part. Outside facts, live runs and measurements were not repeated.
- **Claims that were wrong.** `upgrade-persistence` said the WS-6 inventory and its API keys do not persist on the
  shipped compose; the image puts them on a volume, so an operator would have left them out of the backup.
  `cap-chaos` said every pipeline service is killed; ws10-sealer is not. `ops-ism-retention` did not say that indices of
  a first start on the base compose can miss their policy (measured 2026-12-24).
- **Found and not fixed here.** A report backend that answers without `report_id` makes the triage API raise a
  `KeyError` (`services/ws3-indexer/reporting.py`). `docs/guides/shipping/configs/fluent-bit-docker.conf` has `DB` and
  `storage.type` in the filter instead of the input. An unknown operator inside a `not` filter makes a rule fire.
