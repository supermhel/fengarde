- `infra/preflight.sh` (`make preflight`): a busy port is now found on Windows with Git Bash. The TCP check looked
  for the word "listen", which a Windows that is not set to English translates, and the UDP check missed netstat's
  indented lines, so busy ports 9200 and 5514 passed. Listening TCP lines are now also known by their foreign address.
- `infra/preflight.sh` is faster: one port listing per protocol instead of one per port, and one `docker info`
  instead of two (on a busy Windows laptop 20-26 s before, 5-9 s after, three alternating runs each). A port
  listing tool that fails is now a FAIL, not "ports are free". Test: `tools/test_preflight_ports.py` (fake
  netstat, ss and lsof). Not run on a real Linux or macOS machine.
