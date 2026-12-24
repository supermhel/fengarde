- `services/ws4-detection/lineage.py`: senders without a verified token or client certificate now count together as
  ONE sender in the tables behind the reconstructed process links (hosts, memory guard, dropped hosts), and never take
  a place from a verified sender. Before, 10 000 made-up peer addresses with one host each took all parent links from a
  collector token that already held 8 000 hosts without a reservation (0/8 000, now 8 000/8 000), and 42 769 of them
  made ws4 forget a dropped host, so that a wrong parent could link again. `FENGARDE_LINEAGE_RESERVED_HOSTS` now also
  covers the table of dropped hosts, by the same fraction. Not covered: such a collector still gets 5 000 slots and
  0/8 000 links when the addresses arrive first (after a ws4 restart) or mixed in; reserve its hosts (8 000/8 000 then).
- **Upgrade note (reconstructed process links, WS-4): forwarders without a token can lose their parent links.** Nothing
  changes in a deployment without tokens. In a mixed one, all token-less senders now share one part, and collectors with
  a token that fill the 10 000 host slots first leave them only the slots they hold by then, down to none, until ws4
  restarts. No attacker is needed: a token with 10 000 hosts, then a token-less forwarder with 3 000 hosts, gives that
  forwarder 0/3 000 parent links (3 000/3 000 before). Its events are scored as before; its alerts name no ancestors.
  To see it: the new metric `lineage_tokenless_lost_total` (records refused plus hosts pushed out) and one ws4 warning
  with that count, at most every 10 minutes; `lineage_tokenless_refused_total` counts the refusals only and can stay 0,
  and `lineage_tokenless_hosts` is the number of slots held. To avoid it: give the forwarder a per-sender token and a
  reservation. The limits that remain are in `SECURITY.md` section 13. Proven by
  `services/ws4-detection/test_lineage.py`, not on a live stack.
