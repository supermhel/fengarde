"""Judge the recorded HA recovery rounds again: python docs/reports/data/ha-recovery-2026-12-24/judge.py

Checks the archive's sha256, reads every round from it without unpacking to disk, and runs the verdict of
tools/ha_recovery_live.py on it. Needs Python only: no Docker, no package. Exits 1 if the archive is not the recorded one.
"""
import hashlib
import json
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SHA256 = "e985d43ae10882fd6c0614a41680ac9250b145afaba87f88617ac84aa2216094"

sys.path.insert(0, str(HERE.parents[3] / "tools"))
from ha_recovery_live import verdict  # noqa: E402

archive = HERE / "rounds.tar.xz"
found = hashlib.sha256(archive.read_bytes()).hexdigest()
if found != SHA256:
    sys.exit(f"{archive.name}: sha256 {found}, expected {SHA256}")
with tarfile.open(archive) as tar:
    for member in tar:
        problems, numbers = verdict(json.load(tar.extractfile(member)))
        print(f"{member.name}: {len(problems)} problems, {numbers['bus_events_lost']} events gone from the bus, "
              f"{numbers['intervals_lost']} address intervals missing")
