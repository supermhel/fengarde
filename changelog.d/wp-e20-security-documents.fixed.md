- **`contracts/triage-api.yaml` describes every WS-3 route again.** 10 of 29 operations were missing (users, webhooks,
  rule switch, entities, incident graph, evidence and report, adding an inventory device) and are added. Corrected to
  what the code does: `/audit` answers 404, not 403, when the role is too low, exists with RBAC off and takes `limit`;
  the login takes `totp_code`; one response was listed twice. New mark `x-rbac-only: true` for operations that exist
  only with RBAC on. The new gate test `services/ws3-indexer/test_route_contract.py` compares contract and code in both
  directions, in memory, and plants 16 differences to show that it reports each one. It does not compare bodies,
  parameters, status codes or roles; its docstring names the routes it cannot see. No route changed.
