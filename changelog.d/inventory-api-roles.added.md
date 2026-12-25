- WS-6 inventory API: the console's login now counts there too, with the user's role and customer. With
  `FENGARDE_SESSION_BACKEND=redis` and `FENGARDE_SESSION_SECRET` set (Compose passes both to WS-3 and WS-6, and
  the first one to the console), every role reads the devices of its own customer, only `admin` writes or reaches
  another customer. A logout, a disabled account or a new role ends the session in both services; without Redis
  there is no access by session. API keys work as before. The session store also works with Redis Sentinel.
  Proven by `services/ws6-inventory/test_session_roles.py`, `tools/test_shared_login.py` and
  `services/ws7-dashboard/live_nginx_check.py`. Guide: `docs/guides/secure-defaults.md`.
- `tools/check_open_surfaces.py`: new line `inventory-user-scope`, OPEN when users exist but the inventory API does
  not tell them apart.
