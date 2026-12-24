- `tools/test_ocsf_strict.py`: the gate checks the events of all 23 parsers against the official OCSF 1.10.0 schema and
  counts the errors per parser and attribute (8073 on 2026-12-24, 0 of 1245 events pass). It fails when a number rises,
  when events move to a class or activity that the accepted mapping table does not give them, and when one more of the
  checked events has `activity_id` 99 without `activity_name`. A rise needs a written reason, compared with `main`. This
  is not OCSF conformance: no event changes, the existing errors stay until the rebuild, and 45 of the 94 listed
  class/activity pairs have no event to check.
- `contracts/ocsf/1.10.0/`: the part of the official schema that this needs, pinned by sha256 and written only by
  `tools/ocsf_schema_pin.py`.
- `ocsf-server-crosscheck`: a nightly job (also on pull requests that touch parsers or the vendored schema) that sends the same
  events to the official `ocsf-server` and fails when it and our validator disagree. Run once by hand: they agree on all
  1793 cases. The job itself has not run on GitHub yet. `tools/test_image_licence.py` exempts this one build, because the
  image is not FENGARDE's and is never published.
