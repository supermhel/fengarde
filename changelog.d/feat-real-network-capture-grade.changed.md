- **Causal-link gate (`eval/twin/causal_links.py`, ADR-012): quality floors.** A `pass` now also needs, on the pooled
  links, a Wilson 95 % lower bound of precision >= 0.90, recall >= 0.80 and direction accuracy >= 0.95. Before, the gate
  checked the number of links and the `key_shuffle` control only. Enough data below a floor is `fail`; an undefined metric
  never passes. Owner decision of 2026-12-23, taken before any real network capture. The synthetic result (61 of 61)
  stays `pass` and the one real capture stays `insufficient_n`. `eval/twin/test_causal_links.py` removes each floor in
  turn and shows that a set it rejects would then pass.
- **Causal-link gate: each basis holds on its own** (owner decision of 2026-12-23). A basis counts towards the two
  bases, and is claimable, only with precision >= 0.90, recall >= 0.80 and direction accuracy >= 0.95 on its own links
  and its own collapsing `key_shuffle`; a basis with enough links that misses one is `fail`. Before, a perfect process
  half could carry a network half with every link wrong.
- `eval/real/storyline_gate.py` gates the first complete Windows capture and the first complete Zeek capture only and
  lists and grades every other one apart. It refuses a counted Windows capture recorded with another plan and a summed
  file of an unknown name, labels the result (own lab or simulated) and reports planned beside gradable links. The
  planned network capture grows from 24 to 36 links.
- `eval/real/storyline_gate.py`: a capture made before 2026-12-23 does not count (owner
  decision 2026-12-23), one from the old kit without `workload.json` is listed
  and not graded, two captures that cannot be put in order are refused, and a damaged capture stops the run only if it
  is the one that would count.
- `lab/windows/`: a step or workload that times out is stopped with its whole process tree (`fblab-stoptree.ps1`; a
  process counts as a child only if it is not older than its parent).
