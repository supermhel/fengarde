"""One line per watched start (cold*/warm* and final-*): seconds from `docker compose up -d`."""
import glob
import json
import os
os.chdir(os.path.dirname(os.path.abspath(__file__)))
for f in sorted(glob.glob("*.json")):
    d = json.load(open(f, encoding="utf-8"))
    m, c = d["marks"], {}
    for e in d["console"]:
        c.setdefault(e.get("ev"), e)
    print(f"{f:18} {d['t0_utc']}  up returned {m['up-returned']['s']}  OpenSearch {m['alert-in-opensearch']['s']}  "
          f"visible {c.get('opened-alarm-row', {}).get('s')}  page left open since {c.get('console-answers', {}).get('s')}: "
          f"{c.get('left-open-alarm-row', {}).get('s', 'never')}")
