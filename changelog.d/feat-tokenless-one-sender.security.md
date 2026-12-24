- `services/ws4-detection/lineage.py`: senders without a verified token or client certificate now count together as
  ONE sender in the tables behind the reconstructed process links (hosts, memory guard, dropped hosts), and never take
  a place from a verified sender. Before, 10 000 made-up peer addresses with one host each took all parent links from a
  collector token with 8 000 hosts and no reservation (0/8 000, now 8 000/8 000), and 42 769 of them made ws4 forget
  a dropped host, so that a wrong parent could link again. `FENGARDE_LINEAGE_RESERVED_HOSTS` now also covers the table of
  dropped hosts, by the same fraction.
- What an operator notices: nothing in a deployment without tokens. In a mixed one, all token-less senders share one
  part, and a new token-less host is refused while verified senders hold every slot: its events are scored as before,
  its alerts name no ancestors. New metrics `lineage_tokenless_hosts` and `lineage_tokenless_refused_total`. The limits
  that remain are in `SECURITY.md` section 13. Proven by `services/ws4-detection/test_lineage.py`, not on a live stack.
