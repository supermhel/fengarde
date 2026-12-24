- `lab/network/compose.yml`: the recorder leaves out IGMP. The host's own bridge reports its multicast group when the lab
  network comes up, and the strict packet reader refuses a file with such a packet, so a whole recording could have been
  lost. Seen on a real packet file before the first trial.
- `lab/network/start.py`: the test suite wrote its made-up capture into the operator's real `runs/attempts.log`, once per
  run. A log from before this fix may name captures that have no run folder; nobody started those.
