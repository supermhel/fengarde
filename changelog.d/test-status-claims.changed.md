- `tools/ssot.py`: every State sentence of `SSOT.md` section 1 is the `state` of a row in `docs/claims.yml`, shown with its
  claim id and where it is proven, or its status. A typed fact, a word or number the claim does not have, a dropped
  limit, a word of proof on a row that is not PASS or a changed status fails the check; `--write` renders the cells.
- `SSOT.md` section 3: a document called Current names the check that fails when it drifts, or the date and commit of its
  last review; `tools/ssot.py` fails when a reviewed document changed by more than 30 % of its words since then. It does
  not see code that changed under an unchanged document.
