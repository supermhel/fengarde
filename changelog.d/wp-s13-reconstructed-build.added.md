- ADR-012 amendment S13: reconstructed process links for Windows estates without Sysmon. WS-2 maps Security 4688
  (parent PID and image) and 4689 (process exit) to `siem.lineage`; a WS-4 lineage tracker rebuilds the parent from
  host + PID + start time (no bare-PID guess, PID reuse after a 4689 never links, cold-host and clock-step guards,
  at most 8 hops) and puts `lineage` on the alert; WS-8 links an alert to its nearest alerted ancestor in the same
  incident with basis `process_reconstructed`, `hops` and `grade`. The console edge view and the NIS2 draft label
  it "reconstructed" / "rekonstruiert". It is never causal: `causal_path_label` returns `reconstructed` for any path
  with such a hop, and the causal gate excludes the basis. The tracker is in-memory, so it is off with more than one
  WS-4 replica. Proven by `test_lineage_fields.py`, `test_lineage.py`, `test_reconstructed_links.py` (ws8 and twin)
  and the `reconstructed_links` section of the scenario matrix: on a SYNTHETIC 4-host estate both grades pass the
  gate (precision 1.0, Wilson lower bound 0.997, n 1453 and 1468, 2 hosts each) with every control holding. Not
  graded on a real capture (claims row `reconstructed-real-capture`, NOT TESTED). Memory is bounded: at most
  8 192 lifetimes per host and 250 000 in all (`FENGARDE_LINEAGE_MAX_LIFETIMES`, about 0.75 KB each), with O(log n)
  eviction; a redelivered record changes nothing.
