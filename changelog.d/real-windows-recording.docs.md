- `docs/reports/windows-recording-2026-12-25.md`: the first complete real Windows recording, in Windows Sandbox on the
  owner's PC. With the network recording of 2026-12-24 the causal gate of ADR-012 passes: 82 of 82 planned process links and
  36 of 36 planned network links, none wrong (own lab, made-up attacks, not independent, sender token set by the grader;
  `eval/real/storyline-gate-2026-12-25.json`). Keyed coverage: Windows 110 of 222 alerts (102 with a process key), Zeek
  222 of 222. A third recording, without exit records, is listed and not pooled. The claim rows
  `why-evidence`, `cap-causal-graph`, `causal-key-linked` and `causal-real-capture` are now PASS.
  `reconstructed-real-capture` stays INSUFFICIENT for one reason, one machine.
