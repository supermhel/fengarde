- An alert, incident or entity opens whatever characters its id holds. An id holds what the log's author wrote, and
  before this an AWS user (`...:user/alice:...`), a Windows account (`CORP\bob`), a name with a space or an umlaut
  answered 404 `no such path` or `not found`, for the graph, the evidence package, the reports and the triage status.
  An id with `%2F` in its text could even answer with the record of another id of the same customer. Two causes: the
  console's nginx passed on its decoded copy of the path, and WS-3 did not decode ids.
- WS-3 splits the path as it was sent and decodes the id once; nginx passes the path on unchanged for `/api/triage/`,
  `/api/incidents/`, `/api/entities/` and `/api/inventory/`. Percent-encode an id in a path; a client that sent `%` unencoded must encode
  it now. A new form, `/incidents/-/graph?id=...`, takes any id on every route with an id. The console uses it for ids
  with a dot segment (`x/../y`), which browsers and proxies resolve in a path (`contracts/triage-api.yaml`, "Ids in
  the path").
- Proven by `services/ws3-indexer/test_ids_in_path.py`, `services/ws7-dashboard/app/src/data/api.test.ts` and, with the
  real nginx, `services/ws7-dashboard/live_id_routes_check.py` (CI job `docker-build`): 25 ids on 8 routes, and no
  decoded slash reaches another route, another customer or past a login, CSRF or role check. WS-6 itself
  needed no change: a device's id is a MAC address, decoded once.
