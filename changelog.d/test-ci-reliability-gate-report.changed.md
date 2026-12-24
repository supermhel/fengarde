- `tools/test_gate_concurrency.py`: a suite copy that fails is now reported with the lines that name its failing
  checks, then the last lines of its output, both bounded. Before, only the last 25 lines were printed, which
  often did not name the check. A new check (c) proves it with a suite that fails on purpose.
