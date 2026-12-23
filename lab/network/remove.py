#!/usr/bin/env python3
"""Remove the containers and the network of the capture lab, and nothing else. Images and ``runs/`` stay.

    python lab/network/remove.py

``docker compose down -v`` for the project ``fengarde-fblab-net`` only: no prune, no image removal. ``compose.yml``
declares no named volume, so ``-v`` can remove only the unnamed volumes of this project's own containers.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import start  # noqa: E402

if __name__ == "__main__":
    unused = {k: "unused" for k in start.IMAGE_KEYS}
    sys.exit(start.compose(unused, "down", "-v", "--remove-orphans", check=False).returncode)
