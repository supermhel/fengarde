- `ws6-inventory`: a bus consumer that hangs (blocked in a call that never returns) is now detected.
  Before, `/health` stayed 200 and nothing was consumed. Now `/health` is 503 after
  `INVENTORY_BUS_STALL_S` seconds without progress (default 120, `0` = off), and after twice that the
  process exits so the container is restarted (never with `INVENTORY_BUS_MAX_RESTARTS=0`). Proven on the
  memory bus (`test_bus_stall.py`); not run against Redis or on a live stack. A Redis that accepts and never answers is not seen as a
  hang (its calls time out; `/health` alternates between 200 and 503).
