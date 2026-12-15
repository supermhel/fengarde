"""atheris fuzz harness: services/ws2-normalization/parsers/ruggedcom_ros.py.

Run:  python tools/fuzz/fuzz_ruggedcom_ros.py -atheris_runs=200000
      python tools/fuzz/fuzz_ruggedcom_ros.py -max_total_time=600   # nightly CI (10 min)
Corpus (optional, speeds convergence): pass a directory as the last arg.
"""
from __future__ import annotations

from _common import run
from parsers.ruggedcom_ros import RuggedcomRosParser

if __name__ == "__main__":
    run(RuggedcomRosParser(), "ruggedcom_ros")
