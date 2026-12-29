#!/usr/bin/env bash
# mem.py under the homelab profile's 256 MB limit, before and after the fix. Images ws10:before and ws10:after: services/ws10-sealer/Dockerfile
# of bfc475b7 and of the fix 9c2a51ba. usage: limit.sh <repo> <output dir> <before|after> <leaves per second> <leaves>
f=$2/limit-256m-$4-leaves-per-s-$3.txt
docker run --rm --memory 256m --memory-swap 256m --cpus 1 --user 0 -e PYTHONPATH=/app:/app/ws10-sealer -v "$1/benchmark/raw/sealer-memory-2026-12-25/mem.py:/mem.py:ro" \
  --entrypoint python "ws10:$3" /mem.py /repo "$5" --rate "$4" --split > "$f" 2>&1
echo "exit $? (137 = killed)" >> "$f"
