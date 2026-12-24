- `lab/network/`: the recipe for the real network recording (isolated Docker network, two BIND processes, clients on the
  fixed plan, offline Zeek and Suricata, completeness check, removal) and `pcap_truth.py`, a strict standard-library
  reader that writes `network-truth.json` from the packets alone. Proven on made-up packet files only
  (`lab/network/test_network_lab.py`); the recipe has not run.
