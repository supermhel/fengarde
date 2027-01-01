"""Helper of .github/workflows/windows-samples.yml (runs on a GitHub-hosted Windows machine).

    python receive.py serve <out.ndjson> <stopfile>   # ws1's HTTP ingest on 192.0.2.10:8554, every raw.events payload to a file
    python receive.py post <file.ndjson> <shipper>    # send shipper output lines to that listener (Winlogbeat has no HTTP output)
    python receive.py map <payloads.ndjson> <out.csv> # the real adapters and parsers: how many of each EventID become events
    python receive.py publish <results> <work>        # compare, scrub, and write results/public plus notices; nothing else leaves

Standard library and this repository only. `map` stops after the parser: OCSF validation and enrichment need PyYAML and
run where the samples are tested (tools/test_shipping_recipes.py).
"""
from __future__ import annotations

import base64
import collections
import csv
import gzip
import io
import ipaddress
import json
import os
import re
import sys
import time
import urllib.request
from datetime import datetime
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


def read_lines(path: Path) -> list:
    """The JSON records of a file; a line cut off when its writer was stopped is left out."""
    records = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines() if path.exists() else []:
        try:
            records.append(json.loads(line))
        except ValueError:
            continue
    return [r for r in records if isinstance(r, dict)]


def to_event(raw: dict):
    """(TimeCreated as the adapter hands it on, in ms or None, event or None) of a Fluent Bit record."""
    from adapters import adapt_record
    from parsers import resolve
    from parsers.timeutil import to_epoch_ms

    adapted = adapt_record({"source_type": "windows_eventlog", "raw": raw,
                            "meta": {"shipper": "fluentbit-winevtlog", "received_at": 1, "ingest_id": "x"}})
    parser = resolve(adapted)
    return to_epoch_ms(adapted["raw"].get("TimeCreated")), parser.parse(adapted) if parser else None


def whole_seconds(event):
    """An event without its random ids and with its times cut to seconds: Fluent Bit prints local time without a fraction."""
    if event is None:
        return None
    event = json.loads(json.dumps(event))
    event["time"] //= 1000
    siem = event.get("siem") or {}
    siem.pop("ingest_id", None)
    siem.pop("trace_id", None)
    if "lineage" in siem:
        siem["lineage"]["ts_ms"] //= 1000
    return event


def key(raw: dict) -> tuple:
    return str(raw.get("Channel")), str(raw.get("EventRecordID"))


def compare(received: list, work: Path) -> dict:
    """The same events with the recipe as it is and as it was: which fields and events differ, and what a record weighs."""
    def size(raw: dict) -> int:
        return len(json.dumps(raw, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    utc = {key(r): r for r in received}
    local = {key(r): r for r in read_lines(work / "same-local.ndjson")}
    xml = {}
    for raw in read_lines(work / "same-xml.ndjson"):
        found = re.search(r"<EventRecordID>(\d+)<.*?<Channel>([^<]*)<", str(raw.get("System")), re.S)
        if found:
            xml[(found[2], found[1])] = raw
    both = sorted(utc.keys() & local.keys())
    fields: collections.Counter = collections.Counter()
    events = {"same": 0, "differ": 0, "none in both": 0}
    differing: collections.Counter = collections.Counter()
    for k in both:
        fields.update(f for f in utc[k].keys() | local[k].keys() if utc[k].get(f) != local[k].get(f))
        new, old = (whole_seconds(to_event(side[k])[1]) for side in (utc, local))
        events["none in both" if new is None and old is None else "same" if new == old else "differ"] += 1
        if new != old:
            differing[f"{k[0]} {utc[k].get('EventID')}: " + ",".join(sorted(
                f for f in (new or {}).keys() | (old or {}).keys() if (new or {}).get(f) != (old or {}).get(f)))] += 1
    three = sorted(set(both) & xml.keys())
    return {"records": {"utc": len(utc), "local": len(local), "xml": len(xml), "in utc and local": len(both), "in all": len(three)},
            "fields_that_differ": dict(fields), "events": events, "events_that_differ": dict(differing.most_common(8)),
            "mean_bytes": {name: round(sum(size(side[k]) for k in three) / len(three)) if three else None
                           for name, side in (("local", local), ("utc", utc), ("xml", xml))}}


def clock(work: Path) -> tuple:
    """Every record dated around the switch against the time Windows returns for it: counts, and the stamps of the marked events."""
    with open(work / "dst-true-utc.csv", encoding="utf-8-sig", newline="") as handle:
        truth = {(r["channel"], r["record_id"]): r for r in csv.DictReader(handle)}
    counts: collections.Counter = collections.Counter()
    stamps = []
    for path in sorted(work.glob("dst-*-*-*.ndjson")):
        _, version, kind, read = path.stem.split("-")
        for raw in {key(r): r for r in read_lines(path)}.values():
            row = truth.get(key(raw))
            if row is None:
                counts[(version, kind, read, "-", raw.get("Channel"), "not in the truth list")] += 1
                continue
            true = datetime.fromisoformat(row["true_utc"][:23] + "+00:00")
            true_ms = round(true.timestamp() * 1000)
            for zone in ("", "Europe/Berlin"):
                os.environ["FENGARDE_WINEVTLOG_TZ"] = zone
                got = to_event(raw)[0]
                off = None if got is None else got - true_ms if kind == "utc" else got // 1000 - true_ms // 1000
                counts[(version, kind, read, zone or "unset", key(raw)[0],
                        "no time" if off is None else "exact" if off == 0 else f"off by {off} {'ms' if kind == 'utc' else 's'}")] += 1
            if row["step"]:
                stamps.append([version, kind, read, row["record_id"], raw.get("TimeCreated"), row["true_utc"], row["step"]])
    del os.environ["FENGARDE_WINEVTLOG_TZ"]
    for channel, _ in truth:
        counts[("truth", "-", "-", "-", channel, "records")] += 1
    return counts, stamps


def table(header: list, rows) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\n")
    writer.writerow(header)
    writer.writerows(rows)
    return out.getvalue()


def refuse_private(text: str, private: list) -> None:
    """Stop before anything is printed or uploaded that names the machine. Says how many such words, never which."""
    words = {w.lower() for w in private if len(w) > 3} | {"cloudapp.net", "runnervm"}
    found = sum(w in text.lower() for w in words)
    if found:
        sys.exit(f"refusing to publish: {found} private word(s) of this machine left in the result")


def publish(results: str, work: str) -> None:
    """results/public and the notices: the only things that leave the machine."""
    folder = Path(results)
    private = [w.strip() for w in Path(work, "private.txt").read_text(encoding="utf-8-sig").splitlines() if w.strip()]
    received = [p["raw"] for p in read_lines(folder / "ws1-received.ndjson")
                if (p.get("meta") or {}).get("shipper") == "fluentbit-winevtlog" and isinstance(p.get("raw"), dict)]
    found: dict = {}
    for raw in received:
        channel, eid, command = raw.get("Channel"), raw.get("EventID"), str((raw.get("EventData") or {}).get("CommandLine"))
        name = f"{'sysmon-' if channel == SYSMON else ''}{eid}"
        if (channel == SYSMON or eid in (4624, 4625, 4688, 7045)) and (name not in found or "create fgsample" in command):
            found[name] = scrub(raw, os.environ["COMPUTERNAME"], os.environ["USERNAME"])
    counts, stamps = clock(Path(work))
    files = {"clock-counts.csv": table(["fluent_bit", "recipe", "read", "zone_setting", "channel", "result", "count"],
                                       ([*k, n] for k, n in sorted(counts.items()))),
             "clock-stamps.csv": table(["fluent_bit", "recipe", "read", "event_record_id", "printed_time", "true_utc", "step"],
                                       stamps),
             "compare.json": json.dumps(compare(received, Path(work)), indent=1),
             "info.json": (folder / "info.json").read_text(encoding="utf-8"),
             "aggregate.csv": (folder / "aggregate.csv").read_text(encoding="utf-8"),
             "samples.json": json.dumps(found, ensure_ascii=False, indent=1)}
    text = json.dumps(files, ensure_ascii=False)
    refuse_private(text, private)
    for name, content in files.items():
        (folder / "public" / name).write_text(content, encoding="utf-8")
        if name in ("clock-counts.csv", "clock-stamps.csv", "compare.json", "info.json"):
            print(f"== {name}\n{content}")
    packed = base64.b64encode(gzip.compress(text.encode("utf-8"), 9)).decode()
    parts = [packed[i:i + 3900] for i in range(0, len(packed), 3900)]  # GitHub keeps 10 notices a step, 4,096 characters each
    for n, part in enumerate(parts, 1):
        print(f"::notice title=results.json.gz {n} of {len(parts)}::{part}")


if __name__ == "__main__":
    {"serve": serve, "post": post, "map": map_payloads, "publish": publish}[sys.argv[1]](*sys.argv[2:])
