- An opened incident now lists its related incidents: those that share an alert with it, directly or over a chain. The
  console shows them as "linked by a shared alert" (German and English), and `GET /incidents/{id}` is the new route
  behind it. They are worked out on each read; nothing is stored, no severity changes, and no cause is claimed. Only
  incidents of the same tenant are searched. At most 100 are listed, and the answer says when a limit cut the list.
  Tested in memory and on a real OpenSearch 2.13 node with 10,000 incidents (0.1 to 0.2 s in the usual cases, 1.8 s in
  the slowest shape measured); not run on the full stack behind nginx. An alert that ws8 dropped from an incident's
  list because of its age cannot link it, and the answer does not show that.
- `link_campaigns` moved from `services/ws8-correlation/campaigns.py` to `services/shared/campaigns.py`. The linking
  rule is unchanged.
