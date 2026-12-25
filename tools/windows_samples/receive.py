"""Helper of .github/workflows/windows-samples.yml (runs on a GitHub-hosted Windows machine).

    python receive.py serve <out.ndjson> <stopfile>   # ws1's HTTP ingest on 192.0.2.10:8554, every raw.events payload to a file
    python receive.py post <file.ndjson> <shipper>    # send shipper output lines to that listener (Winlogbeat has no HTTP output)
    python receive.py map <payloads.ndjson> <out.csv> # the real adapters and parsers: how many of each EventID become events
    python receive.py samples <payloads.ndjson> <dir> # one scrubbed Sysmon record per EventID, to samples.json and as notices

Standard library and this repository only. `map` stops after the parser: OCSF validation and enrichment need PyYAML and
run where the samples are tested (tools/test_shipping_recipes.py).
"""
from __future__ import annotations

import base64
import collections
import csv
import gzip
import ipaddress
import json
import os
import re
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


SYSMON = "Microsoft-Windows-Sysmon/Operational"
SAMPLE_GUID = "5e2f1a7c"  # Sysmon starts every process and logon GUID with four bytes of the machine's own GUID


def scrub(record: dict, computer: str, user: str) -> dict:
    """The record without the runner's name and network, its administrator account, machine SID, the machine part of
    Sysmon's GUIDs and the workflow step's file name."""
    data = record.get("EventData") or {}
    swaps = [(re.escape(computer) + r"(\.[\w-]+)*\.cloudapp\.net", "WIN-RUNNER01"), (re.escape(computer), "WIN-RUNNER01"),
             (r"_temp\\[0-9a-f-]{36}", r"_temp\00000000-0000-0000-0000-000000000000"),
             (re.escape(user), "sampleadmin"), (r"RUNNER~1", "SAMPLE~1"),
             (r"S-1-5-21-\d+-\d+-\d+", "S-1-5-21-1000000000-2000000000-3000000000")]
    for key in ("ProcessGuid", "SourceProcessGUID", "ParentProcessGuid", "LogonGuid"):
        machine = str(data.get(key) or "").strip("{}")[:8]
        if re.fullmatch(r"[0-9A-Fa-f]{8}", machine) and machine.strip("0"):
            swaps.append((machine + "-", SAMPLE_GUID + "-"))

    for key in ("SourceIp", "DestinationIp"):
        try:
            address = ipaddress.ip_address(str(data.get(key)))
        except ValueError:
            continue
        if address.is_private and not address.is_loopback and str(address) != HOST:
            swaps.append((r"(?<![\w.:])" + re.escape(str(address)) + r"(?![\w.:])", "10.0.0.4" if address.version == 4 else "fd00::4"))

    def walk(value):
        if isinstance(value, dict):
            return {k: walk(v) for k, v in value.items()}
        if isinstance(value, list):
            return [walk(v) for v in value]
        if isinstance(value, str):
            for pattern, new in swaps:
                value = re.sub(pattern, lambda _m, new=new: new, value, flags=re.I)
        return value
    return walk(record)


def samples(payloads: str, folder: str) -> None:
    """The first Sysmon record of each EventID (for 1 the service created by the run), scrubbed, with the run's counts.

    They also go out as notices, gzip and base64 in pieces: those stay readable when the artifact is gone.
    """
    found: dict = {}
    with open(payloads, encoding="utf-8") as handle:
        for line in handle:
            raw = json.loads(line).get("raw") or {}
            if raw.get("Channel") != SYSMON:
                continue
            eid, command = str(raw.get("EventID")), str((raw.get("EventData") or {}).get("CommandLine"))
            if eid not in found or (eid == "1" and "create fgsample" in command):
                found[eid] = scrub(raw, os.environ["COMPUTERNAME"], os.environ["USERNAME"])
    text = json.dumps({"info": json.loads(Path(folder, "info.json").read_text(encoding="utf-8")),
                       "aggregate": Path(folder, "aggregate.csv").read_text(encoding="utf-8"),
                       "sysmon": {k: found[k] for k in ("1", "3", "5", "11") if k in found}, "sysmon_eids": sorted(found)})
    Path(folder, "samples.json").write_text(text, encoding="utf-8")
    packed = base64.b64encode(gzip.compress(text.encode("utf-8"), 9)).decode()
    parts = [packed[i:i + 3900] for i in range(0, len(packed), 3900)]  # GitHub keeps 10 notices a step, 4,096 characters each
    for n, part in enumerate(parts, 1):
        print(f"::notice title=samples.json.gz {n} of {len(parts)}::{part}")


if __name__ == "__main__":
    {"serve": serve, "post": post, "map": map_payloads, "samples": samples}[sys.argv[1]](*sys.argv[2:])
