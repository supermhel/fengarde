- WS-6 inventory API: the console's login now counts there too, with the user's role and customer. Once WS-3 has users
  (RBAC on), every role reads the devices of its own customer, and only `admin` writes or reaches another customer. WS-6
  asks WS-3 (`GET /auth/me`) on every request, holds no session secret, and answers 503 when WS-3 does not say who is
  asking; a blocked account is refused on its next request, and a write is checked again when its body has arrived. API keys work as before. ADR-014.
- `tools/test_bus_only_coupling.py`: the gate now checks that services talk only through the bus and names the two
  direct calls that exist.
- `tools/check_open_surfaces.py`: new line `inventory-user-scope`.
