- **Causal-link gate (`eval/twin/causal_links.py`, ADR-012): quality floors.** A `pass` now also needs, on the pooled
  links, a Wilson 95 % lower bound of precision >= 0.90, recall >= 0.80 and direction accuracy >= 0.95. Before, the gate
  checked the number of links and the `key_shuffle` control only. Enough data below a floor is `fail`; an undefined metric
  never passes. Owner decision of 2026-12-23, taken before any real network capture. The synthetic result (61 of 61)
  stays `pass` and the one real capture stays `insufficient_n`. `eval/twin/test_causal_links.py` removes each floor in
  turn and shows that a set it rejects would then pass.
