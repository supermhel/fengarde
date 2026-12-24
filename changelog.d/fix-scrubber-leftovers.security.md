- **The two tools that clean data before publication let a few contrived shapes through.**
  `tools/scrub_capture.py` now names on its review list: a value joined by `+`, `/`, `-`, `_` or an odd sign as a
  whole, and not only word by word; letters separated by a black square; one letter per line or per field; and words
  broken by variation selectors (the Japanese ones too) or other invisible signs. A text first seen too deep in
  encodings is no longer taken as already checked. The list gets somewhat longer.
- `tools/alert_labeller.py` now replaces a value in brackets behind a user or host label (`user=<name>`), and
  `publish` refuses one, many second words of a name behind a user or account label, and four or more single letters
  in a row or in fields side by side. A learned name written with signs or spaces between its letters replaces the
  whole field. Other forms still pass, and it can refuse harmless text. **Run `publish` again on a
  set that an earlier version accepted.** What still passes is in `docs/guides/labelling.md`.
