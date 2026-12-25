- **The size limits of `SSOT.md` stop a pull request now** (`tools/ssot.py`, issue #246 step M4; before, they were only
  reported): 30 KB for the file, 600 characters per line, 800 per table row, no old-style section 1 row that says "not
  merged". The failure names the lines and says what to do: move history to a new file in `docs/status/log/`. The
  current file passes with about 21 KB. The check is in the fast tier of the gate, which runs on every pull request.
