- `services/shared/test_ack_daemon_path.py`: a second test of acknowledgement on the daemon path. It runs `serve()`
  and reads the pending list back, after a whole batch, a failing handler, a stop in mid-batch and a `handle_batch`
  that raises or returns too few results. Planted faults turn it red on the memory bus. On Redis it runs in the `redis-integration` job; it has not been seen red there.
