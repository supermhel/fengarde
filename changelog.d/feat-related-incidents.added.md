- An opened incident now lists its related incidents: those that share an alert with it, directly or over a chain. The
  console shows them as "linked by a shared alert" (German and English), and `GET /incidents/{id}` is the new route
  behind it. They are worked out on each read; nothing is stored, no severity changes, and no cause is claimed. Only
  incidents of the same tenant are searched. At most 100 are listed, and the answer says when a limit cut the list.
  An alert that ws8 dropped from an incident's list still links it, through its member record. The answer says when alerts
  were lost without a certain record, when more alerts or time were needed than one answer gets, and when too many people
  asked at once. Run on the full Compose stack behind nginx with 10,400 incidents: 0.1 to 0.5 s in the usual cases, 1.5 s
  in the slowest shape; numbers with many users in `services/ws3-indexer/INTERFACE.md`.
- The console could not open an incident, alert or entity whose id holds a slash, such as a user `CORP/bob`: nginx decoded
  the id before it passed it on. nginx now passes these paths on as the client sent them, and ws3 decodes the id. A client
  that sends an alert id with `%3A` is answered too.
- `link_campaigns` moved from `services/ws8-correlation/campaigns.py` to `services/shared/campaigns.py`. The linking
  rule is unchanged.
