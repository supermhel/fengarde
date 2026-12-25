- WS-4: a word in a rule that the engine does not know no longer makes the rule fire. An unknown operator, a malformed
  operator argument or an undefined selection name counted as "no match", which a `not` turned into "match", also inside
  nested groups; `!name` was read as `name`. `load_rules` now refuses such a rule and names the file, the id and the
  title; `tools/validate_rules.py` reports it too. **Before you upgrade, run `python tools/validate_rules.py <file>` on
  your own and plugin rules:** a rule that loaded with a warning before now stops WS-4 at start-up (a hot reload keeps
  the previous rules). The 60 shipped rules are unaffected. Proven by
  `services/ws4-detection/test_unknown_word_under_not.py`. Not covered: a field name no parser produces still counts as
  absent, so it does match under a `not`.
- WS-3: a report without a `report_id` no longer ends in a `KeyError` and "internal error". An answer of the `http` report
  backend whose `report_id` is missing or belongs to another alert is refused like any other invalid answer: the
  template report is used, with `backend_degraded: true` and a log line. Before, a foreign id overwrote that alert's
  report. Should any other renderer return no valid id, the routes answer 502 and say so, and nothing is stored.
  Proven by `services/ws3-indexer/test_reporting.py`.
- `tools/console_e2e/README.md`: the `demo.mjs` row names port 8737, the one the script opens (was 8099). Checked by
  `tools/test_console_e2e_readme.py`.
