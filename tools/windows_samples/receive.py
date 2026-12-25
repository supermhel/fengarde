"""Helper of .github/workflows/windows-samples.yml (runs on a GitHub-hosted Windows machine).

    python receive.py serve <out.ndjson> <stopfile>   # ws1's HTTP ingest on 192.0.2.10:8554, every raw.events payload to a file
    python receive.py post <file.ndjson> <shipper>    # send shipper output lines to that listener (Winlogbeat has no HTTP output)
    python receive.py map <payloads.ndjson> <out.csv> # the real adapters and parsers: how many of each EventID become events

Standard library and this repository only. `map` stops after the parser: OCSF validation and enrichment need PyYAML and
run where the samples are tested (tools/test_shipping_recipes.py).
"""
from __future__ import annotations

import collections
import csv
import json
import os
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
for part in ("services", "services/ws2-normalization", "services/ws1-collectors"):
    sys.path.insert(0, str(ROOT / part))

HOST, PORT = "192.0.2.10", 8554  # the placeholder address in docs/guides/shipping/configs, given to the loopback adapter


def serve(out: str, stop: str) -> None:
    from collectors.http_json_collector import HttpJsonCollector
    from shared.bus import Bus

    bus = Bus()
    listener = HttpJsonCollector(bus, ingest_token=os.environ["FENGARDE_INGEST_TOKEN"], host=HOST, port=PORT)
    listener.start()
    print("listening", flush=True)
    with open(out, "a", encoding="utf-8") as handle:
        stopping = False
        while True:
            for message in bus.consume("raw.events", group="capture"):
                handle.write(json.dumps(message.payload, ensure_ascii=False) + "\n")
                bus.ack(message, "capture")
            handle.flush()
            if stopping:
                break
            stopping = Path(stop).exists()  # one more pass after the stop file appears
            time.sleep(1)
    print(json.dumps(listener.metrics()))
    listener.stop()


def post(path: str, shipper: str) -> None:
    lines = [line for line in Path(path).read_bytes().splitlines() if line.strip()]
    for start in range(0, len(lines), 100):
        request = urllib.request.Request(
            f"http://{HOST}:{PORT}/v1/ingest?source_type=windows_eventlog&format=ndjson",
            data=b"\n".join(lines[start:start + 100]) + b"\n",
            headers={"Authorization": "Bearer " + os.environ["FENGARDE_INGEST_TOKEN"],
                     "X-Fengarde-Shipper": shipper, "Content-Type": "application/x-ndjson"})
        with urllib.request.urlopen(request, timeout=30) as response:
            print(shipper, response.status, len(lines[start:start + 100]))


def map_payloads(payloads: str, out: str) -> None:
    from adapters import adapt_record
    from parsers import resolve

    counts: collections.Counter = collections.Counter()
    with open(payloads, encoding="utf-8") as handle:
        for line in handle:
            payload = json.loads(line)
            raw = payload.get("raw") or {}
            winlog = raw.get("winlog") or {}
            channel = winlog.get("channel") or raw.get("Channel")
            event_id = winlog.get("event_id") or raw.get("EventID")
            shipper = (payload.get("meta") or {}).get("shipper")
            adapted = adapt_record(payload)
            parser = resolve(adapted)
            event = parser.parse(adapted) if parser else None
            counts[(shipper, channel, str(event_id), adapted.get("source_type"),
                    "event" if event else "no event")] += 1
    with open(out, "w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle, lineterminator="\n")
        writer.writerow(["shipper", "channel", "event_id", "parser", "result", "count"])
        for key, count in sorted(counts.items(), key=lambda item: [str(v) for v in item[0]]):
            writer.writerow([*key, count])


if __name__ == "__main__":
    {"serve": serve, "post": post, "map": map_payloads}[sys.argv[1]](*sys.argv[2:])
