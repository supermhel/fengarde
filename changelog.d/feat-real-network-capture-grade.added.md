- `eval/real/storyline_gate.py`: grades real captures per storyline and on both causal bases. It splits a Windows capture
  by the kit's `FBLAB-S<n>` markers through the Security audit parent chain, and grades `network_flow` links from
  Suricata or Zeek logs against a separate truth file (`eval/real/network_truth.py`, format
  `fengarde.network-flow-truth/1`) that names conversations by address, port, protocol and time. The truth never uses
  `flow_id` or `uid`; a truth file with such a field is refused. Missing, refused, ambiguous or unlisted truth is not
  gradable and never counts as correct. All network markers (`FBLAB-N<n>`) are variants of one attack and count as one
  storyline. Proven by `eval/real/test_storyline_gate.py` on simulated captures only: no real Suricata or Zeek capture
  has been graded, and no claim changes its status.
