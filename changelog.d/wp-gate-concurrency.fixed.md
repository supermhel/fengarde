- `run_all_tests.sh`: two gate runs on one machine no longer collide on a test port. `services/shared/test_runner.py`
  counted health ports up from 8099, so a second run's `/metrics` request reached the first run's server (reproduced:
  two copies at once, one failed with "/metrics did not report 1 acked"). It now binds port 0 and reads the real port
  back through the new `shared.runner.serve(on_health_bound=...)`; the ws1 health and daemon tests do the same, the
  daemon's ports read from its own log lines (`services/ws1-collectors/testkit_daemon.py`) instead of a
  probe-then-bind port. `eval/twin/plc_sim.py`'s Modbus server takes `port=0` and announces the port (default 15020
  unchanged); `eval/twin/test_plc_server.py` (eval-twin tier) exercises it over loopback for the first time.
  `tools/test_gate_concurrency.py` (fast tier) runs two copies of each port-binding suite at once and needs both to
  pass, with a negative control showing a real fixed-port collision fails. The shared `~/.fengarde-gate.lock` is now
  optional for correctness (CPU load only); CONTRIBUTING.md "Running the gate locally" says to run the fast tier
  locally and leave the eval tiers to CI.
