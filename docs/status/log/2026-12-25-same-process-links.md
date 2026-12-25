---
date: 2026-12-25
area: [causal-keys]
prs: []
---
# Two alerts of one process are linked as the same program

`incident.graph` `links[]` has a new basis, `same_process` (ADR-012 amendment 2026-12-25). It is never causal and is
not graded. It closes the first of the pinned process link gaps (`eval/real/test_process_link_gaps.py`); the other five
stay open. The network recording of December 2026 grades the same before and after (it holds no process key, so it has
no such link). No Windows recording has been graded with it.
