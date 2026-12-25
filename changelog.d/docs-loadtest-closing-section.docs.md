- `benchmark/loadtest.md`: the closing section "What this does and does not show" now agrees with
  sections 1-9. It listed runs as not measured that the report records (rates above 200 events/s,
  soaks above 100 events/s, more than one replica). It now separates runs on a CI runner, runs on
  a busy laptop and what was never measured, including a live-stack run with the current 60 rules
  or a load run with evidence sealing on. Nothing was measured again and no figure changed.
- `docs/guides/sizing.md` and `docs/guides/reproduce.md`: the same correction where they repeated
  the old limits or said every throughput number came from the laptop.
