- `.github/workflows/fuzz.yml`: a pull request now fuzzes only the parsers it touches, instead of all 23 for
  10 minutes each. `tools/ci_fuzz_matrix.py` picks them from the PR diff: a changed parser runs its own target
  plus every parser module that imports it (a `dns_query.py` change also runs `suricata_eve` and `zeek_json`).
  Code every harness loads runs the full matrix: the parser registry and shared parser helpers, the
  `services/shared` modules the parsers import, the OCSF validator and schema, the rest of `tools/fuzz/`, the
  seed fixtures, the workflow, and the filter itself. Other changes run no fuzz job, and the workflow does not
  start for PRs outside those paths. Nightly and manual runs keep the full 23-parser matrix. A newer push to a
  PR cancels that PR's older fuzz run. An import the filter cannot follow (a bare `import parsers`,
  `importlib.import_module`, `__import__`) runs the full matrix. Proven by `tools/test_ci_fuzz_matrix.py`
  (parser-only, shared and no-change cases; every import form; a fresh-interpreter import check plus a source
  scan for `services/shared` imports inside functions, so every repo module the harness loads is covered; the
  workflow's `paths` cover the filter). The fuzz targets read `matrix.target` through `env`, not `${{ }}` in
  the shell, and the PR's file names are printed with workflow commands stopped.
