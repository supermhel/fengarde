"""WP-1.4 shipping-recipe checks (zero-infra).

Every sample in docs/guides/shipping/samples/ is run through the real WS-2 path
(adapt_record -> parsers.resolve -> parse -> OCSF validate, via normalize_one)
exactly as ws1 would hand it over, and must resolve to the parser the recipe
claims. Also checks that each recipe doc names that parser, the README table
lists every recipe, every named source_type is registered, adapter-fixture
samples equal the adapter module's constant, fenced config blocks stay
byte-identical to docs/guides/shipping/configs/, every config sits in a labelled fence
of its owning doc, and HTTP configs carry the source_type / X-Fengarde-Shipper
the samples claim while syslog configs target TCP 5515 (drift fails).

NOT proven here: that Vector / Fluent Bit / rsyslog / syslog-ng accept the
configs or emit the sample shapes (this test runs none of them). They were linted and run live once by hand
(2026-11-05, container images; pihole-v6.dnsmasq.txt is a capture from the pihole/pihole image);
see the Verification log in docs/guides/shipping/README.md.

Run: python tools/test_shipping_recipes.py
"""
from __future__ import annotations

import csv
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "docs" / "guides" / "shipping"
SERVICES = ROOT / "services"
WS2 = SERVICES / "ws2-normalization"
sys.path.insert(0, str(SERVICES))
sys.path.insert(0, str(WS2))
sys.path.append(str(SERVICES / "ws4-detection"))  # appended: ws2's `main`/`parsers` must win name lookups

import md_tables  # noqa: E402  (tools/)
from engine import load_rules  # noqa: E402  (ws4 detection engine: evaluates a rule on a normalized event)
from adapters import ADAPTERS, adapt_record, docker_json, fluentbit_journald, fluentbit_winevtlog, winlogbeat  # noqa: E402
from main import normalize_one  # noqa: E402
from parsers import known_sources, resolve  # noqa: E402

SAMPLES = HERE / "samples"
PIHOLE_CAPTURE = "pihole-v6.dnsmasq.txt"
WIN_CAPTURE = "windows-application.fluentbit.json"  # real: Fluent Bit 4.2.8, Windows 11, Application channel

# (sample file, recipe doc, declared source_type, shipper label or None,
#  parser expected after resolve(), OCSF class_uid, adapter constant it must equal or None)
CASES = [
    ("windows-sysmon.fluentbit.json", "windows.md", "windows_eventlog",
     "fluentbit-winevtlog", "sysmon", 1002, fluentbit_winevtlog.FIXTURE),
    ("windows-sysmon-eventdata.fluentbit.json", "windows.md", "windows_eventlog",
     "fluentbit-winevtlog", "sysmon", 1002, None),
    ("windows-security.fluentbit.json", "windows.md", "windows_eventlog",
     "fluentbit-winevtlog", "windows_eventlog", 3002, fluentbit_winevtlog.SECURITY_FIXTURE),
    ("windows-4625.fluentbit.json", "windows.md", "windows_eventlog",
     "fluentbit-winevtlog", "active_directory", 3002, None),
    ("windows-4688.winlogbeat.json", "windows.md", "windows_eventlog", "winlogbeat", "windows_eventlog", 1002, winlogbeat.FIXTURE),
    ("windows-4624.winlogbeat.json", "windows.md", "windows_eventlog",
     "winlogbeat", "windows_eventlog", 3002, winlogbeat.SECURITY_LOGON_FIXTURE),
    *[(f"windows-{eid}.{shipper}-capture.json", "windows.md", "windows_eventlog", label, parser, cls, None)
      for shipper, label in (("fluentbit", "fluentbit-winevtlog"), ("winlogbeat", "winlogbeat"))
      for eid, parser, cls in (("4624", "windows_eventlog", 3002), ("4625", "active_directory", 3002),
                               ("4688", "windows_eventlog", 1002))],
    *[(f"windows-sysmon-{eid}.fluentbit-capture.json", "windows.md", "windows_eventlog", "fluentbit-winevtlog", "sysmon", cls, None)
      for eid, cls in ((1, 1002), (3, 4001), (5, 1002), (11, 1001))],
    *[(f"{name}.fluentbit-utc-capture.json", "windows.md", "windows_eventlog", "fluentbit-winevtlog", parser, cls, None)
      for name, parser, cls in (("windows-4688", "windows_eventlog", 1002), ("windows-4625", "active_directory", 3002),
                                ("windows-sysmon-1", "sysmon", 1002))],
    ("windows-7045.fluentbit-capture.json", "windows.md", "windows_eventlog",
     "fluentbit-winevtlog", "windows_eventlog", 1002, None),
    ("linux-sshd.fluentbit-journald.json", "linux-auth.md", "generic_syslog",
     "fluentbit-journald", "linux_ssh", 3002, fluentbit_journald.FIXTURE),
    ("linux-sshd-session.journald.json", "linux-auth.md", "generic_syslog",
     "fluentbit-journald", "linux_ssh", 3002, None),
    ("linux-sshd.vector.syslog.txt", "linux-auth.md", "generic_syslog", None, "linux_ssh", 3002, None),
    ("docker-n8n.fluentbit.json", "docker.md", "generic_syslog", "docker-json", "generic_syslog", 1002, docker_json.FIXTURE),
    ("docker-sshd.fluentbit.json", "docker.md", "generic_syslog", "docker-json", "linux_ssh", 3002, docker_json.SSH_FIXTURE),
    ("docker-sshd-stderr.fluentbit.json", "docker.md", "generic_syslog", "docker-json", "generic_syslog", 1002, None),
    ("docker-app.fluentbit-capture.json", "docker.md", "generic_syslog", "docker-json", "generic_syslog", 1002, None),
    ("docker-sshd.fluentbit-capture.json", "docker.md", "generic_syslog", "docker-json", "linux_ssh", 3002, None),
    ("docker-n8n.vector.syslog.txt", "docker.md", "generic_syslog", None, "generic_syslog", 1002, None),
    ("dnsmasq.syslog.txt", "dnsmasq-pihole.md", "generic_syslog", None, "dns_query", 4002, None),
    ("dnsmasq.fluentbit-wrapped.syslog.txt", "dnsmasq-pihole.md", "generic_syslog", None, "dns_query", 4002, None),
    ("n8n-audit.json", "n8n.md", "n8n_audit", None, "n8n_audit", 6003, None),
    ("proxmox-sshd.syslog.txt", "network-gear.md", "generic_syslog", None, "linux_ssh", 3002, None),
    ("opnsense-sshd.syslog.txt", "network-gear.md", "generic_syslog", None, "linux_ssh", 3002, None),
    ("pfsense-filterlog.syslog.txt", "network-gear.md", "generic_syslog", None, "generic_syslog", 1002, None),
]


def _docker_host_is_name(line: str) -> str:
    """The Vector remap puts the container NAME in the host slot; the adapter puts the 12-hex id there."""
    m = re.match(r"^(<\d+>.{15}) (\S+) (\S+): ", line)
    return line.replace(f" {m.group(2)} {m.group(3)}: ", f" {m.group(3)} {m.group(3)}: ", 1) if m else line


# Vector-remap samples: adapter output line -> transformed into what the config's remap actually emits
# (journald remap prepends a hardcoded <38>; docker remap puts the name in the host slot).
ADAPTER_OUTPUT = {
    "linux-sshd.vector.syslog.txt": ("fluentbit-journald", fluentbit_journald.FIXTURE, lambda s: "<38>" + s),
    "docker-n8n.vector.syslog.txt": ("docker-json", docker_json.FIXTURE, _docker_host_is_name),
}

# config file -> (owning recipe doc, CASES sample whose source_type/shipper it must carry; None for syslog-socket configs)
CONFIGS = {
    "fluent-bit-windows.conf": ("windows.md", "windows-sysmon.fluentbit.json"),
    "fluent-bit-journald.conf": ("linux-auth.md", "linux-sshd.fluentbit-journald.json"),
    "fluent-bit-docker.conf": ("docker.md", "docker-n8n.fluentbit.json"),
    "fluent-bit-n8n.conf": ("n8n.md", "n8n-audit.json"),
    "vector-n8n.toml": ("n8n.md", "n8n-audit.json"),
    "vector-journald.toml": ("linux-auth.md", None),
    "vector-docker.toml": ("docker.md", None),
    "vector-dnsmasq.toml": ("dnsmasq-pihole.md", None),
    "fluent-bit-dnsmasq.conf": ("dnsmasq-pihole.md", None),
    "rsyslog-forward.conf": ("network-gear.md", None),
    "rsyslog-relay.conf": ("network-gear.md", None),
    "syslog-ng-forward.conf": ("network-gear.md", None),
    "syslog-ng-relay.conf": ("network-gear.md", None),
}
# supporting files that are not shipper configs themselves
SUPPORT = {"docker_ids.lua": "docker.md", "windows_utc.lua": "windows.md",
           "fluent-bit-docker-parsers.conf": "docker.md", "fluent-bit-n8n-parsers.conf": "n8n.md"}

FAILS: list[str] = []


def check(cond, label):
    if not cond:
        FAILS.append(label)


#: Closed set of sample provenance classes. Every sample must be listed here AND its README row must open with that class.
#: Only "captured" may be called a capture / real record anywhere in the docs.
PROVENANCE = {
    "windows-sysmon.fluentbit.json": "hand-transcribed",
    "windows-sysmon-eventdata.fluentbit.json": "template-derived",
    "windows-application.fluentbit.json": "captured",
    "windows-4624.fluentbit-capture.json": "captured",
    "windows-4625.fluentbit-capture.json": "captured",
    "windows-4688.fluentbit-capture.json": "captured",
    "windows-7045.fluentbit-capture.json": "captured",
    "windows-sysmon-1.fluentbit-capture.json": "captured",
    "windows-sysmon-3.fluentbit-capture.json": "captured",
    "windows-sysmon-5.fluentbit-capture.json": "captured",
    "windows-sysmon-11.fluentbit-capture.json": "captured",
    "windows-4688.fluentbit-utc-capture.json": "captured",
    "windows-4625.fluentbit-utc-capture.json": "captured",
    "windows-sysmon-1.fluentbit-utc-capture.json": "captured",
    "windows-4624.winlogbeat-capture.json": "captured",
    "windows-4625.winlogbeat-capture.json": "captured",
    "windows-4688.winlogbeat-capture.json": "captured",
    "windows-security.fluentbit.json": "template-derived",
    "windows-4625.fluentbit.json": "template-derived",
    "windows-4688.winlogbeat.json": "template-derived",
    "windows-4624.winlogbeat.json": "template-derived",
    "linux-sshd.fluentbit-journald.json": "schema-derived",
    "linux-sshd-session.journald.json": "captured",
    "linux-sshd.vector.syslog.txt": "adapter-output",
    "docker-n8n.fluentbit.json": "documented",
    "docker-sshd.fluentbit.json": "documented",
    "docker-sshd-stderr.fluentbit.json": "captured",
    "docker-app.fluentbit-capture.json": "captured",
    "docker-sshd.fluentbit-capture.json": "captured",
    "docker-n8n.vector.syslog.txt": "adapter-output",
    "dnsmasq.syslog.txt": "documented",
    "dnsmasq.fluentbit-wrapped.syslog.txt": "template-derived",
    "pihole-v6.dnsmasq.txt": "captured",
    "n8n-audit.json": "documented",
    "proxmox-sshd.syslog.txt": "illustrative",
    "opnsense-sshd.syslog.txt": "illustrative",
    "pfsense-filterlog.syslog.txt": "illustrative",
}
#: README provenance cell must open with one of these phrases for its class
PROV_OPENING = {
    "captured": r"captured?\b", "hand-transcribed": r"hand transcription", "template-derived": r"template-derived",
    "schema-derived": r"schema-derived", "adapter-output": r"adapter output", "documented": r"documented",
    "illustrative": r"illustrative",
}


def check_provenance(readme: str, docs: dict[str, str], sample_names: set[str]) -> list[str]:
    """Drift errors: one provenance class per sample (closed set), README row and class table agree, nothing but a capture
    is called one."""
    errs: list[str] = []
    for n in sorted(sample_names - set(PROVENANCE)):
        errs.append(f"sample {n}: no provenance class in PROVENANCE")
    for n in sorted(set(PROVENANCE) - sample_names):
        errs.append(f"PROVENANCE lists {n}, which is not a sample file")
    for n, cls in PROVENANCE.items():
        if cls not in PROV_OPENING:
            errs.append(f"{n}: provenance {cls!r} is not in the closed set")
    seen: set[str] = set()
    for row in readme.splitlines():
        if not row.startswith("|"):
            continue
        cells = [c.strip() for c in row.strip().strip("|").split("|")]
        files = re.findall(r"\(samples/([^)]+)\)", row)
        if len(files) != 1:
            if files:
                errs.append(f"README row carries {len(files)} samples, needs exactly one: {files}")
            continue
        n = files[0]
        seen.add(n)
        pcls = PROVENANCE.get(n)
        if pcls in PROV_OPENING and not re.match(PROV_OPENING[pcls], cells[-1], re.I):
            errs.append(f"README provenance for {n} must open as {pcls!r}, says {cells[-1][:50]!r}")
    for n in sorted(sample_names - seen):
        errs.append(f"README table has no row for {n}")
    # the class table under "Sample provenance" says it the other way round: class -> samples
    said = [(r[0], set(re.findall(r"`([\w.-]+\.(?:json|txt))`", r[-1])))
            for t in md_tables.tables(readme) if t.header[:1] == ["Class"] for r in t.rows]
    for cls in sorted(set(PROV_OPENING) ^ {c for c, _ in said}):
        errs.append(f"README class table and PROV_OPENING disagree on class {cls!r}")
    for cls, names in said:
        want = {n for n, c in PROVENANCE.items() if c == cls}
        if names != want:
            errs.append(f"README class table, {cls!r}: wrongly listed {sorted(names - want)}, missing {sorted(want - names)}")
    if len({c for c, _ in said}) != len(said):
        errs.append("README class table names a class twice")
    captured = {n for n, c in PROVENANCE.items() if c == "captured"}
    for dn, dt in docs.items():
        for m in re.finditer(r"\[([^\]]*)\]\(samples/([^)]+)\)", dt):
            if m.group(2) in captured:
                continue
            txt = re.sub(r"\bnot an? (?:\w+ )?capture\b", "", m.group(1), flags=re.I)
            if re.search(r"\breal\b|captur", txt, re.I):
                errs.append(f"{dn}: link text calls non-captured sample {m.group(2)} real/captured: {m.group(1)[:60]!r}")
        for ln in dt.splitlines():
            if re.search(r"\breal (?:capture|record)\b", ln, re.I) and not any(c in ln for c in captured) and not re.search(r"\bnot an? (?:\w+ )?capture\b", ln, re.I):  # noqa: E501
                errs.append(f"{dn}: 'real capture/record' on a line naming no captured sample: {ln.strip()[:80]!r}")
        for ln in dt.splitlines():
            if re.search(r"samples are still adapter fixtures / templates, not captures|not captures;", ln):
                errs.append(f"{dn}: blanket 'not captures' contradicts the captured samples: {ln.strip()[:80]!r}")
    return errs


def check_parser_column(readme: str, want: dict[str, str]) -> list[str]:
    """Drift errors: the Parser cell of each sample's README row names the parser the sample resolves to."""
    table = next(t for t in md_tables.tables(readme) if t.header[:1] == ["Source / shipper"])
    col, sample = next(i for i, h in enumerate(table.header) if h.startswith("Parser")), table.header.index("Sample checked")
    got = {}
    for r in table.rows:
        name = re.search(r"samples/([\w.-]+)", r[sample])
        first = re.match(r"`(\w+)`", r[col])
        got[name[1] if name else r[sample]] = first[1] if first else r[col]
    return [f"README table, {n}: Parser cell says {got.get(n)!r}, the sample resolves to {want.get(n)!r}"
            for n in sorted(got.keys() | want.keys()) if got.get(n) != want.get(n)]


def check_adapter_table(page: str, want: dict[str, set[str]]) -> list[str]:
    """Drift errors: docs/guides/input-adapters.md names, per shipper id, every parser that shipper's samples reach."""
    table = next(t for t in md_tables.tables(page) if t.header[:1] == ["`shipper` id"])
    cells = {r[0].strip("`"): set(re.findall(r"`(\w+)`", r[table.header.index("target parser")])) for r in table.rows}
    errs = [] if set(cells) == set(ADAPTERS) else [f"input-adapters.md lists {sorted(cells)}, registered are {sorted(ADAPTERS)}"]
    return errs + [f"input-adapters.md, {label}: samples reach {sorted(names - cells.get(label, set()))}, the cell does not say so"
                   for label, names in want.items() if names - cells.get(label, set())]


RUNS = ("windows-runner-2026-12-25-aggregate.csv", "windows-runner-sysmon-2026-12-25-aggregate.csv",
        "windows-runner-utc-2026-12-25-aggregate.csv")
CHANNEL_PROVIDER = {"Security": "Microsoft-Windows-Security-Auditing", "System": "Service Control Manager",
                    "Application": "Some-Application", "Microsoft-Windows-Sysmon/Operational": "Microsoft-Windows-Sysmon"}


def check_windows_channels(page: str, rows: list[dict[str, str]]) -> list[str]:
    """Drift errors between windows.md's channel table, the counts of the runner runs and today's code.

    Per counted EventID: the parser it reaches today, and whether that parser maps it in that channel, are what the run saw.
    Per channel: the table names every parser Fluent Bit's records reached, and what the cell says about EventIDs is true
    (check_channel_cell).
    """
    from parsers import active_directory, sysmon, windows_eventlog  # noqa: PLC0415
    maps = {m.__name__.rsplit(".", 1)[-1]: m._EVENT_MAP for m in (active_directory, sysmon, windows_eventlog)}
    table = next(t for t in md_tables.tables(page) if t.header[:1] == ["Channel"])
    cells = {re.match(r"`([^`]+)`", r[0])[1]: r[3] for r in table.rows}  # type: ignore[index]
    errs: list[str] = []
    reached: dict = {}
    for row in rows:
        channel, eid, where = row["channel"], int(row["event_id"]), f"{row['shipper']} {row['channel']} {row['event_id']}"
        rec = {"Channel": channel, "EventID": eid, "ProviderName": CHANNEL_PROVIDER[channel], "Computer": "c",
               "TimeCreated": "2026-12-25 06:34:04 +0000"}
        if row["shipper"] == "winlogbeat":
            rec = {"winlog": {"channel": channel, "event_id": str(eid), "provider_name": rec["ProviderName"], "computer_name": "c"},
                   "@timestamp": "2026-12-25T06:34:04.000Z"}
        got = resolve(adapt_record({"source_type": "windows_eventlog", "raw": rec, "meta": {"shipper": row["shipper"]}})).SOURCE_TYPE
        if got != row["parser"]:
            errs.append(f"{where}: reaches {got} today, {row['parser']} in the run")
        mapped = eid in maps[got] and not (got == "windows_eventlog" and windows_eventlog._out_of_scope(eid, {"Channel": channel}))
        if mapped != (row["result"] == "event"):
            errs.append(f"{where}: mapped today: {mapped}, in the run: {row['result']}")
        if row["shipper"] == "fluentbit-winevtlog":
            reached.setdefault(channel, set()).add(row["parser"])
    if set(cells) != set(reached):
        errs.append(f"windows.md lists the channels {sorted(cells)}, the runs saw {sorted(reached)}")
    for channel, parsers in reached.items():
        errs += [f"windows.md, {channel}: the cell does not name {p}" for p in sorted(parsers)
                 if f"`{p}`" not in cells.get(channel, "")]
    for channel, cell in cells.items():
        errs += check_channel_cell(channel, cell, maps)
    return errs


def check_channel_cell(channel: str, cell: str, maps: dict[str, dict]) -> list[str]:
    """Errors in one cell of the channel table. Every number in it is read: an EventID, which the parser named last before it
    must map in this channel, or after "->" the class that EventID becomes. Where the cell gives a full list (Sysmon, System,
    and what only active_directory maps), the list is the one in the code."""
    from adapters import fluentbit_winevtlog  # noqa: PLC0415
    from parsers import windows_eventlog  # noqa: PLC0415
    errs: list[str] = []
    named: dict[str, set[int]] = {}
    parser = ""
    text = re.sub(r"\[[^\]]*\]\([^)]*\)", "", cell)  # a link's text and target hold dates, not EventIDs
    for name, eid_, cls in re.findall(r"`(\w+)`|\b(\d+)\b(?:\s*->\s*(\d+))?", text):
        if name:
            parser = name
            continue
        eid, where = int(eid_), f"windows.md, {channel}: EventID {eid_}"
        named.setdefault(parser, set()).add(eid)
        if eid not in maps.get(parser, {}) or (
                parser == "windows_eventlog" and windows_eventlog._out_of_scope(eid, {"Channel": channel})):
            errs.append(f"{where} is not mapped by {parser or 'a named parser'} in this channel")
        elif cls and (parser != "windows_eventlog" or maps[parser][eid][0] != int(cls)):
            errs.append(f"{where} does not become class {cls}")
    full = {
        "Microsoft-Windows-Sysmon/Operational": ("sysmon", set(fluentbit_winevtlog._SYSMON_EVENTIDS)),
        "System": ("windows_eventlog", {e for e, (channels, _) in windows_eventlog._SCOPED.items() if "system" in channels}),
        "Security": ("active_directory", set(fluentbit_winevtlog.AD_ONLY_EVENTIDS))}
    if channel in full:
        parser, want = full[channel]
        if named.get(parser, set()) != want:
            errs.append(f"windows.md, {channel}: lists {sorted(named.get(parser, set()))} for {parser}, the code {sorted(want)}")
    return errs


#: What ran on the Windows runner on 2026-12-25 (run 51746301630), without comments and blank lines. The gate cannot run Fluent Bit:
#: after a change here, let .github/workflows/windows-samples.yml run again and commit its results before changing these.
RAN_ON_WINDOWS = {"fluent-bit-windows.conf": "8b3a9a2a193403ec18f4f9c9dde120e17c0347d572315e1944713a14717cb196",
                  "windows_utc.lua": "74b3e23a8b0c3f603f37f4e4810cf34bf24b356fa071679b859f137c8670ece0"}
#: The counts and stamps as they came from the runs (SHA-256, LF line ends): nothing else would notice a changed count.
MEASURED = {
    "windows-dst-2026-12-25.csv": "56ed6cf095e29b4d159560d86f44a8b9797816f5a3111f59a42ece273e30683e",
    "windows-runner-2026-12-25-aggregate.csv": "2a3832f1de07db47bdd9235f970b29bcab4d21717becfffad5a54cbcc205ca81",
    "windows-runner-sysmon-2026-12-25-aggregate.csv": "b5355891abf11f296dc478d6e064099cd31428c9cc7a156d0122618a178ff094",
    "windows-runner-utc-2026-12-25-aggregate.csv": "438db7f3c128030c674fa6b23403be9f29243715913588cca7873abd3456bcdb",
    "windows-utc-clock-counts-2026-12-25.csv": "4081d434d1754af121fb71f06e255229a045cd16078aaa25a7f2d84a102aef7b",
    "windows-utc-clock-stamps-2026-12-25.csv": "d517e4f351fd3c5e77e92687279a492507bd1179a0ef5f2da0470f8e9d35a14d",
}
UTC_COUNTS = "windows-utc-clock-counts-2026-12-25.csv"


def check_windows_utc(conf: str, lua: str, counts: list[dict[str, str]], page: str) -> list[str]:
    """Errors: the recipe takes the time from the event's XML, is the one that ran, and the page's table says what was counted."""
    errs = []
    inputs = [body for name, body in _sections(conf) if name.upper() == "INPUT"]
    filters = [body for name, body in _sections(conf) if name.upper() == "FILTER"]
    if not all(re.search(r"(?mi)^\s*Render_Event_As_XML\s+true\s*$", b) for b in inputs):
        errs.append("fluent-bit-windows.conf: no Render_Event_As_XML, the time comes as local time with today's offset")
    if not (filters and re.search(r"(?m)^\s*script\s+windows_utc\.lua\s*$", filters[0]) and "to_utc" in filters[0]):
        errs.append("fluent-bit-windows.conf: windows_utc.lua is not the first filter, later ones and ws2 need its fields")
    for name, text in (("fluent-bit-windows.conf", conf), ("windows_utc.lua", lua)):
        code = "\n".join(ln.rstrip() for ln in text.splitlines() if ln.strip() and not ln.lstrip().startswith(("#", "--")))
        if hashlib.sha256(code.encode("utf-8")).hexdigest() != RAN_ON_WINDOWS[name]:
            errs.append(f"{name}: not the text that ran on Windows")
    total: dict[tuple[str, ...], int] = {}
    for r in counts:
        k = (r["fluent_bit"], r["recipe"], r["read"], r["zone_setting"], r["result"])
        total[k] = total.get(k, 0) + int(r["count"])
    table = next((t for t in md_tables.tables(page) if t.header[:2] == ["Recipe", "Read"]), None)
    cells = {(r[0], r[1]): r[2:] for r in table.rows} if table else {}
    words = {"exact": "exact", "off by 3600 s": "an hour late", "off by -3600 s": "an hour early"}
    for recipe, label in (("utc", "as below"), ("local", "before 2026-12-25")):
        for read, how in (("live", "live"), ("after", "afterwards")):
            for col, zone in enumerate(("unset", "Europe/Berlin")):
                for version in "45":
                    seen = {k[4]: n for k, n in total.items() if k[:4] == (version, recipe, read, zone)}
                    said = ", ".join(f"{seen[k]} {words.get(k, k)}" for k in sorted(seen))
                    if cells.get((label, how), ["", ""])[col] != said:
                        errs.append(f"windows.md, {label}, {how}, zone {zone}: counted for Fluent Bit {version}: {said}")
                    everyone = sum(seen.values()) == total[("truth", "-", "-", "-", "records")]
                    if not everyone or (recipe == "utc" and set(seen) != {"exact"}):
                        errs.append(f"{UTC_COUNTS}: Fluent Bit {version}, {recipe}, {read}, zone {zone}: {seen}")
    return errs


def _sections(text: str) -> list[tuple[str, str]]:
    """(header, body) of every [section] with comment lines dropped (Fluent Bit ini and Vector toml)."""
    out: list[tuple[str, list[str]]] = []
    for ln in text.splitlines():
        if ln.lstrip().startswith("#"):
            continue
        h = re.match(r"^\s*\[([^\]]+)\]\s*$", ln)
        if h:
            out.append((h.group(1).strip(), []))
        elif out:
            out[-1][1].append(ln)
    return [(h, "\n".join(b)) for h, b in out]


def output_construct(name: str, text: str) -> str:
    """The part of a config that IS the output (comments dropped): Fluent Bit [OUTPUT], Vector [sinks.*], rsyslog omfwd action,
    syslog-ng destination. Anything outside it (comments, inputs, other sections) must not satisfy a port/URI/auth check."""
    code = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    if name.startswith("fluent-bit"):
        return "\n".join(b for h, b in _sections(text) if h.upper() == "OUTPUT")
    if name.endswith(".toml"):
        return "\n".join(b for h, b in _sections(text) if h.startswith("sinks."))
    if name.startswith("rsyslog"):
        return "\n".join(re.findall(r'action\(type="omfwd".*?\)', code, re.S))
    if name.startswith("syslog-ng"):
        return "\n".join(re.findall(r"destination\s+\w+\s*\{.*?\};", code, re.S))
    return ""


def check_config(name: str, text: str, doc_text: str, sample: str | None) -> list[str]:
    """Drift errors for one config: HTTP configs must carry the CASES source_type/shipper; syslog configs TCP 5515.

    Port, transport, URI and Authorization are read from the OUTPUT construct only (not from comments or inputs); the cleartext
    WARNING must be a comment line in the first 5 lines.
    """
    errs: list[str] = []
    if name.startswith("fluent-bit"):  # Fluent Bit refuses to start on a tail option in a [FILTER] (docker recipe, until 2026-12-25)
        for section, body in _sections(text):
            for opt in re.findall(r"(?mi)^\s*(DB|storage\.type)\s", body):
                if section.upper() != "INPUT":
                    errs.append(f"{name}: {opt} stands in [{section}], it is an [INPUT] option")
    out = output_construct(name, text)
    if not out:
        return [f"{name}: no output section/sink/action found"]
    m = re.search(r"^\s*URI\s+(\S+)", out, re.M) or re.search(r'^\s*uri\s*=\s*"([^"]+)"', out, re.M)
    pm = re.search(r'(?i)\bport\s*[=( ]\s*"?(\d+)', out) or re.search(r':(\d{2,5})(?:["/]|$)', out, re.M)
    port = pm.group(1) if pm else None
    if m:  # HTTP ingest config
        want = next(c for c in CASES if c[0] == sample)
        uri = urlsplit(m.group(1))
        st = parse_qs(uri.query).get("source_type", [None])[0]
        if uri.path != "/v1/ingest":
            errs.append(f"{name}: path {uri.path!r} is not /v1/ingest")
        if st != want[2]:
            errs.append(f"{name}: URI source_type {st!r} != CASES {want[2]!r}")
        sm = (re.search(r"^\s*Header\s+X-Fengarde-Shipper\s+(\S+)", out, re.M)
              or re.search(r'"X-Fengarde-Shipper"\s*=\s*"([^"]+)"', out))
        ship = sm.group(1) if sm else None
        if want[3] is not None and ship != want[3]:
            errs.append(f"{name}: X-Fengarde-Shipper {ship!r} != CASES {want[3]!r}")
        if want[3] is None and ship in ADAPTERS:
            errs.append(f"{name}: label {ship!r} would select a WS-2 adapter the recipe does not claim")
        if port != "8554":
            errs.append(f"{name}: output section port {port!r}, recipe claims HTTP ingest 8554")
        if re.search(r"(?i)authorization|auth\.token", out) and not any(
                ln.lstrip().startswith("#") and "WARNING" in ln for ln in text.splitlines()[:5]):
            errs.append(f"{name}: sends a bearer token without the cleartext WARNING comment in its first 5 lines")
    else:  # syslog TCP config
        tm = re.search(r'(?i)\b(?:protocol|transport|mode)\s*[=( ]\s*"?(tcp|udp)', out)
        if port != "5515":
            errs.append(f"{name}: output section port {port!r}; recipe claims TCP 5515")
        if not tm or tm.group(1).lower() != "tcp":
            errs.append(f"{name}: output transport {tm and tm.group(1)!r}, recipe claims TCP 5515")
        if "5515" not in doc_text:
            errs.append(f"{name}: owning doc does not state port 5515")
    return errs


def load(name: str):
    text = (SAMPLES / name).read_text(encoding="utf-8")
    return json.loads(text) if name.endswith(".json") else text.rstrip("\n")


def main() -> int:
    registered = set(known_sources())
    readme = (HERE / "README.md").read_text(encoding="utf-8")
    for sample, doc, st, shipper, want_parser, want_class, const in CASES:
        label = sample
        raw = load(sample)
        meta: dict[str, object] = {"received_at": 1673963483}
        if shipper:
            meta["shipper"] = shipper
        payload = {"source_type": st, "raw": raw, "meta": meta}
        check(st in registered, f"{label}: declared source_type {st!r} not registered")
        adapted = adapt_record(payload)
        parser = resolve(adapted)
        got = parser.SOURCE_TYPE if parser else None
        check(got == want_parser, f"{label}: resolved parser {got!r}, recipe claims {want_parser!r}")
        check(want_parser in registered, f"{label}: parser {want_parser!r} not in registry")
        event, errors = normalize_one(adapted)
        check(event is not None and not errors, f"{label}: no valid OCSF ({errors[:1]})")
        if event:
            check(event.get("class_uid") == want_class,
                  f"{label}: class_uid {event.get('class_uid')} != {want_class}")
        if const is not None:
            check(raw == const, f"{label}: sample differs from the adapter fixture constant")
        if sample in ADAPTER_OUTPUT:
            ship, rec, remap = ADAPTER_OUTPUT[sample]
            out = adapt_record({"source_type": "generic_syslog", "raw": rec,
                                "meta": {"shipper": ship, "received_at": 1}})["raw"]
            check(remap(out.rstrip("\n")) == raw, f"{label}: differs from the adapter output line as the remap would emit it")
        doc_text = (HERE / doc).read_text(encoding="utf-8")
        check(sample in doc_text, f"{label}: not referenced in {doc}")
        check(f"`{want_parser}`" in doc_text, f"{label}: {doc} does not name parser `{want_parser}`")
        check(sample in readme, f"{label}: missing from README table")

    # the Parser column of the README table, first name in each cell, against what the samples really resolve to
    want_cells = {c[0]: c[4] for c in CASES} | {PIHOLE_CAPTURE: "dns_query", WIN_CAPTURE: "windows_eventlog"}
    for e in check_parser_column(readme, want_cells):
        check(False, e)
    wrong = readme.replace("| `n8n_audit` |", "| `generic_syslog` |")
    check(any("n8n-audit.json" in e for e in check_parser_column(wrong, want_cells)),
          "self-test: a wrong Parser cell not detected")

    # real capture (pihole/pihole 2026.10.1, scrubbed): every line through the Vector path (<30> prefix) and the Fluent Bit
    # path (header as observed); `query[...]` lines must become dns_query 4002 naming the queried host, nothing else may
    lines = (SAMPLES / PIHOLE_CAPTURE).read_text(encoding="utf-8").splitlines()
    n_q = 0
    for ln in lines:
        is_q = bool(re.search(r"dnsmasq\[\d+\]: query\[", ln))
        n_q += is_q
        for tag, raw in (("vector", "<30>" + ln), ("fluentbit", "<14>Nov  5 09:17:30 pihole01 fluent-bit: " + ln)):
            adapted = adapt_record({"source_type": "generic_syslog", "raw": raw, "meta": {"received_at": 1673963483}})
            p_ = resolve(adapted)
            got = p_.SOURCE_TYPE if p_ else None
            check((got == "dns_query") == is_q, f"{PIHOLE_CAPTURE} [{tag}]: {ln!r} resolved to {got!r}")
            if is_q:
                ev, errs = normalize_one(adapted)
                host = ln.split("] ", 1)[1].split()[0]
                check(ev is not None and not errs and ev.get("class_uid") == 4002
                      and ev["dst_endpoint"]["hostname"] == host, f"{PIHOLE_CAPTURE} [{tag}]: {ln!r} -> {errs[:1]}")
    check(n_q == 25 and len(lines) == 81, f"{PIHOLE_CAPTURE}: expected 81 lines / 25 queries, got {len(lines)} / {n_q}")
    check(not re.search(r"\b172\.(1[6-9]|2\d|3[01])\.", "\n".join(lines)), f"{PIHOLE_CAPTURE}: unscrubbed host address")
    check(PIHOLE_CAPTURE in (HERE / "dnsmasq-pihole.md").read_text(encoding="utf-8"),
          f"{PIHOLE_CAPTURE}: not referenced in dnsmasq-pihole.md")
    check(PIHOLE_CAPTURE in readme, f"{PIHOLE_CAPTURE}: missing from README table")

    # real capture (Fluent Bit 4.2.8 on Windows 11, Application channel, scrubbed): nested EventData must be flattened and the
    # record must reach the windows_eventlog parser; WER 1001 has no EventID mapping so it must yield NO event (not a mis-parse)
    wraw = load(WIN_CAPTURE)
    check(wraw == fluentbit_winevtlog.CAPTURED_WIN11_APPLICATION, f"{WIN_CAPTURE}: differs from CAPTURED_WIN11_APPLICATION")
    check(wraw.get("Computer") == "WIN11-LAB" and "DESKTOP-" not in json.dumps(wraw), f"{WIN_CAPTURE}: unscrubbed host name")
    wad = adapt_record({"source_type": "windows_eventlog", "raw": wraw,
                        "meta": {"received_at": 1673963483, "shipper": "fluentbit-winevtlog"}})
    wp = resolve(wad)
    check(wp is not None and wp.SOURCE_TYPE == "windows_eventlog", f"{WIN_CAPTURE}: resolved {getattr(wp, 'SOURCE_TYPE', None)!r}")
    check("EventData" not in wad["raw"] and wad["raw"].get("EventName") == "crashpad_log", f"{WIN_CAPTURE}: EventData not flattened")
    wev, werrs = normalize_one(wad)
    check(wev is None and werrs, f"{WIN_CAPTURE}: expected an unmapped (no event) result, got {wev and wev.get('class_uid')}")
    check(WIN_CAPTURE in (HERE / "windows.md").read_text(encoding="utf-8"), f"{WIN_CAPTURE}: not referenced in windows.md")
    check(WIN_CAPTURE in readme, f"{WIN_CAPTURE}: missing from README table")

    # Sysmon field mapping (the parser-name/class check above proves nothing about fields). The 2023 hand transcription predates
    # Event_Data_As_Map, so it resolves to `sysmon` but maps NOTHING: assert that known limitation explicitly. The template-derived
    # sample in the real nested-EventData shape must yield image, command line, user, parent image and pid.
    meta_ = {"received_at": 1673963483, "shipper": "fluentbit-winevtlog"}
    old_ev, _ = normalize_one(adapt_record({"source_type": "windows_eventlog",
                                            "raw": load("windows-sysmon.fluentbit.json"), "meta": dict(meta_)}))
    check(old_ev is not None and old_ev["message"] == "Process created: ? (by ?)" and "actor" not in old_ev
          and old_ev["unmapped"]["process_launch"] == {"suspicious": False},
          f"windows-sysmon.fluentbit.json: known no-field-mapping limitation changed: {old_ev and old_ev.get('message')!r}")
    new_ev, _ = normalize_one(adapt_record({"source_type": "windows_eventlog",
                                            "raw": load("windows-sysmon-eventdata.fluentbit.json"), "meta": dict(meta_)}))
    pl = (new_ev or {}).get("unmapped", {}).get("process_launch", {})
    act = (new_ev or {}).get("actor", {})
    # ADR-012 WP 3: the sample's (INVENTED, template-derived) ProcessGuid / ParentProcessGuid now reach actor.process.uid /
    # parent_process, canonicalised, with the host scope. This proves the parser handles the ASSUMED flattened shape only.
    check(new_ev is not None and act.get("process") == {
              "name": r"C:\Windows\System32\cmd.exe", "pid": 8844, "uid": "5e2f1a7c-3b9d-6a2f-9c01-000000001d00",
              "parent_process": {"uid": "5e2f1a7c-3a14-6a2f-e500-000000001d00", "pid": 7210,
                                 "name": r"C:\Windows\explorer.exe"}}
          and new_ev["siem"].get("key_scope") == {"host": "WIN11-LAB", "sensor": "sysmon"}
          and act.get("user") == {"name": r"WIN11-LAB\labuser"} and pl.get("image") == r"C:\Windows\System32\cmd.exe"
          and pl.get("command_line") == "cmd.exe /c whoami" and pl.get("parent") == r"C:\Windows\explorer.exe"
          and "?" not in new_ev["message"], f"windows-sysmon-eventdata.fluentbit.json: field mapping wrong: {new_ev}")

    # System 7045 in the REAL Fluent Bit shape (envelope as in WIN_CAPTURE: no EventData map, StringInserts only; values invented)
    # must fire win_service_installed_suspicious_path through the ws4 engine, and a System32 service must not
    def svc_event(path: str, named: dict | None = None):
        rec = {k: v for k, v in load(WIN_CAPTURE).items() if k not in ("EventData", "Message")}
        rec.update(ProviderName="Service Control Manager", Channel="System", EventID=7045, Computer="WIN11-LAB",
                   StringInserts=["Updater", path, "user mode service", "auto start", "LocalSystem"])
        if named:
            rec["EventData"] = named  # the adapter flattens it to the top level, as for a real nested map
        ev_, errs_ = normalize_one(adapt_record({"source_type": "windows_eventlog", "raw": rec, "meta": dict(meta_)}))
        check(ev_ is not None and not errs_, f"System 7045 ({path}, named={named}): no valid OCSF {errs_[:1]}")
        return ev_
    svc_rule = next(r for r in load_rules(ROOT / "contracts" / "rules") if r.title == "Service installed from a suspicious path")
    bad_svc, good_svc = svc_event(r"C:\Users\labuser\AppData\Local\Temp\u.exe"), svc_event(r"C:\Windows\System32\spoolsv.exe")
    check(bad_svc is not None and "Updater -> C:" in bad_svc["message"] and svc_rule.evaluate(bad_svc),
          "System 7045 (StringInserts only) in a Temp path must fire win_service_installed_suspicious_path")
    check(good_svc is not None and not svc_rule.evaluate(good_svc), "System 7045 in System32 must not fire the rule")
    # MIXED named + positional: the named field wins PER FIELD. Name named, path positional (Temp) -> named name, positional path, fires;  # noqa: E501
    # path named (System32), name+path positional (Temp) -> named path wins, positional name used, must not fire
    tmp_path, sys_path = r"C:\Users\labuser\AppData\Local\Temp\u.exe", r"C:\Windows\System32\spoolsv.exe"
    mix_a = svc_event(tmp_path, {"ServiceName": "NamedSvc"})
    check(mix_a is not None and mix_a["message"].startswith("Service installed: NamedSvc -> C:\\Users") and svc_rule.evaluate(mix_a),
          f"System 7045 mixed (named name, positional Temp path) wrong: {mix_a and mix_a['message']!r}")
    mix_b = svc_event(tmp_path, {"ImagePath": sys_path})
    check(mix_b is not None and "Updater -> C:\\Windows\\System32" in mix_b["message"] and not svc_rule.evaluate(mix_b),
          f"System 7045 mixed (named System32 path beats positional Temp path) wrong: {mix_b and mix_b['message']!r}")

    # Security 4625 (failed logon) is owned by the active_directory parser, which windows_eventlog does not map: with
    # source_type=windows_eventlog it used to dead-letter ('parser returned None'), and a flat-keys-only AD parse gave actor None.
    # Both adapters must flatten and re-route it (like Sysmon) and keep the windows_eventlog mappings. The AD-only set is derived
    # from the two parsers' own maps so a new AD EventID cannot drift away from the adapters.
    from parsers import active_directory as _ad, windows_eventlog as _wel  # noqa: E402
    ad_only = set(_ad._EVENT_MAP) - set(_wel._EVENT_MAP)
    check(ad_only == {4625, 4768, 4771}, f"AD-only EventIDs changed: {sorted(ad_only)}")
    check(fluentbit_winevtlog.AD_ONLY_EVENTIDS == ad_only and winlogbeat.AD_ONLY_EVENTIDS == ad_only,
          "adapter AD_ONLY_EVENTIDS drifted from active_directory minus windows_eventlog")
    fraw = load("windows-4625.fluentbit.json")
    ed = fraw["EventData"]
    wlb = {"winlog": {"event_id": "4625", "channel": "Security", "computer_name": fraw["Computer"],
                      "provider_name": fraw["ProviderName"], "time_created": "2026-11-13T09:15:30.000Z", "event_data": ed}}
    brute_titles = ("Authentication brute-force from single source",
                    "Authentication brute-force against one account (any number of sources)")
    # (the third common rule, ..._sourceless, counts DISTINCT usernames per host for events with no source IP: not this event)
    for tag, shipper_, rec in (("fluentbit", "fluentbit-winevtlog", fraw), ("winlogbeat", "winlogbeat", wlb)):
        ev4625, errs4625 = normalize_one(adapt_record({"source_type": "windows_eventlog", "raw": rec,
                                                      "meta": {"received_at": 1673963483, "shipper": shipper_}}))
        ok = ev4625 is not None and not errs4625
        check(ok, f"4625 [{tag}]: no valid OCSF ({errs4625[:1]})")
        if ev4625:
            check(ev4625.get("class_uid") == 3002 and ev4625.get("type_uid") == 300204 and ev4625.get("status") == "Failure"
                  and ev4625.get("actor", {}).get("user", {}).get("name") == "labuser"
                  and ev4625.get("src_endpoint", {}).get("ip") == "203.0.113.45"
                  and "labuser" in ev4625.get("message", ""), f"4625 [{tag}]: field mapping wrong: {ev4625}")
            # the rules are stateful (threshold 10 / 60 s): ten 4625s (distinct ingest_id) one second apart must trip both
            fired = []
            brute = [r for r in load_rules(ROOT / "contracts" / "rules") if r.title in brute_titles]  # fresh: windows are stateful
            check(len(brute) == 2, f"4625 [{tag}]: brute-force rules not found: {[r.title for r in brute]}")
            for r in brute:
                hits = [r.evaluate(dict(ev4625, time=ev4625["time"] + i * 1000, siem={"ingest_id": f"{tag}-{i}"})) for i in range(10)]
                fired.append(hits[-1] and not any(hits[:-1]))
            check(all(fired), f"4625 [{tag}]: burst of 10 must trip the per-IP and per-account rules exactly at threshold: {fired}")
    # Records captured on a GitHub-hosted Windows runner (Fluent Bit 4.2.8 and Winlogbeat 8.19.3, the same events), scrubbed:
    # both shippers must give the fields the fixtures assert, and the event time must be the record's own.
    for shipper_, label in (("fluentbit", "fluentbit-winevtlog"), ("winlogbeat", "winlogbeat")):
        for eid_ in ("4624", "4625", "4688"):
            name = f"windows-{eid_}.{shipper_}-capture.json"
            rec_ = load(name)
            ev_, errs_ = normalize_one(adapt_record({"source_type": "windows_eventlog", "raw": rec_,
                                                     "meta": {"received_at": 1673963483, "shipper": label}}))
            if ev_ is None:
                check(False, f"{name}: no event {errs_[:1]}")
                continue
            stamp = rec_["@timestamp"] if shipper_ == "winlogbeat" else rec_["TimeCreated"].replace(" +0000", "+00:00")
            want_ms = int(datetime.fromisoformat(stamp.replace("Z", "+00:00")).timestamp() * 1000)
            check(ev_["time"] == want_ms, f"{name}: time {ev_['time']} != the record's {want_ms}")
            user = ev_.get("actor", {}).get("user", {}).get("name")
            if eid_ == "4688":
                check(user == "sampleadmin" and ev_["type_uid"] == 100201 and "auditpol.exe" in ev_["message"],
                      f"{name}: field mapping wrong: {ev_}")
            else:
                check(user == "fgtest" and ev_.get("src_endpoint") == {"ip": "127.0.0.1", "hostname": "WIN-RUNNER01"}
                      and ev_.get("dst_endpoint") == {"hostname": "WIN-RUNNER01"}
                      and ev_["type_uid"] == (300201 if eid_ == "4624" else 300204)
                      and ev_["status"] == ("Success" if eid_ == "4624" else "Failure"), f"{name}: field mapping wrong: {ev_}")
        if shipper_ == "winlogbeat":
            check("time_created" not in load("windows-4624.winlogbeat-capture.json")["winlog"],
                  "Winlogbeat capture: 8.19.3 printed no winlog.time_created")
    # Docker lines read by a real Fluent Bit 5.1.5 with the committed config: the fields the adapter fixtures assert.
    app_raw, ssh_raw = load("docker-app.fluentbit-capture.json"), load("docker-sshd.fluentbit-capture.json")
    for name, rec_ in (("app", app_raw), ("sshd", ssh_raw)):
        check(set(rec_) == {"log", "stream", "time", "path", "docker_id", "docker_name"}
              and rec_["docker_name"] == rec_["docker_id"][:12], f"docker-{name} capture: keys {sorted(rec_)}")
        line = adapt_record({"source_type": "generic_syslog", "raw": rec_,
                             "meta": {"received_at": 1798180162, "shipper": "docker-json"}})
        when = datetime.fromisoformat(rec_["time"][:19] + "+00:00")
        pri, cid = {"stdout": 14, "stderr": 11}[rec_["stream"]], rec_["docker_id"][:12]
        check(line["raw"] == f"<{pri}>{when:%b} {when.day:>2} {when:%H:%M:%S} {cid} {cid}: {rec_['log']}",
              f"docker-{name} capture: syslog line {line['raw']!r}")
    ssh_ev, _ = normalize_one(adapt_record({"source_type": "generic_syslog", "raw": ssh_raw,
                                            "meta": {"received_at": 1798180162, "shipper": "docker-json"}}))
    check(ssh_ev is not None and ssh_ev["status"] == "Failure" and ssh_ev["src_endpoint"]["ip"] == "198.51.100.23"
          and ssh_ev["actor"]["user"]["name"] == "root", f"docker-sshd capture: field mapping wrong: {ssh_ev}")
    # Sysmon as shipped with Windows Server 2025, read by Fluent Bit with the committed config: fields and join keys arrive.
    sys_ev: dict = {}
    for num in (1, 3, 5, 11):
        raw_ = load(f"windows-sysmon-{num}.fluentbit-capture.json")
        ev_, _ = normalize_one(adapt_record({"source_type": "windows_eventlog", "raw": raw_,
                                             "meta": {"received_at": 1798180162, "shipper": "fluentbit-winevtlog"}}))
        sys_ev[num] = ev_ or {}
    proc = sys_ev[1].get("actor", {}).get("process", {})
    check(proc.get("name", "").endswith("sc.exe") and proc.get("uid", "").startswith("5e2f1a7c-")
          and proc.get("parent_process", {}).get("name", "").endswith("powershell.exe")
          and "create fgsample" in sys_ev[1]["unmapped"]["process_launch"]["command_line"]
          and sys_ev[1]["actor"]["user"]["name"] == r"WIN-RUNNER01\sampleadmin", f"captured Sysmon 1: {sys_ev[1]}")
    check(sys_ev[3].get("dst_endpoint") == {"ip": "168.63.129.16", "port": 53}
          and sys_ev[3].get("src_endpoint", {}).get("hostname") == "WIN-RUNNER01", f"captured Sysmon 3: {sys_ev[3]}")
    check(sys_ev[5].get("type_uid") == 100203 and sys_ev[11].get("unmapped", {}).get("target_filename", "").endswith("UDD7AB7.tmp"),
          f"captured Sysmon 5 / 11: {sys_ev[5]} {sys_ev[11]}")
    # The counts of both runner runs against today's code and the channel table
    win_page = (HERE / "windows.md").read_text(encoding="utf-8")
    counted = [r for f in RUNS for r in csv.DictReader((HERE / "verification" / f).read_text(encoding="utf-8").splitlines())]
    for e in check_windows_channels(win_page, counted):
        check(False, e)
    for f, digest in MEASURED.items():
        body = (HERE / "verification" / f).read_text(encoding="utf-8")
        check(hashlib.sha256(body.encode("utf-8")).hexdigest() == digest, f"verification/{f}: not the file the run produced")
    check(MEASURED.keys() == {p.name for p in (HERE / "verification").glob("windows-*.csv")}, "a windows-*.csv has no digest")
    for a, b in (("(7045 service installed", "(7036 service state, 7045 service installed"), ("(7045 service", "(10, 7045 service"),
                 ("EventIDs 1, 3, 5, 11", "EventIDs 1, 3, 5, 10, 11"), ("EventIDs 1, 3, 5, 11", "EventIDs 1, 3, 5"),
                 ("4624 -> 3002", "4624 -> 3001"), ("4688 -> 1002", "4689 -> 3002"), ("4720 -> 3003", "4738 -> 3003"),
                 ("4768, 4771)", "4768, 4771, 4776)"), ("4768, 4771)", "4771)"), (", 104 log cleared", "")):
        check(a in win_page and bool(check_windows_channels(win_page.replace(a, b), counted)),
              f"self-test: channel table with {b!r} for {a!r} not detected")
    check(check_windows_channels(win_page.replace("7045", "7046"), counted)
          and check_windows_channels(win_page.replace("| `sysmon` (adapter", "| `windows_eventlog` (adapter"), counted)
          and check_windows_channels(win_page, [dict(counted[0], result="event")] + counted[1:]),
          "self-test: a wrong channel table or count not detected")
    # The time in UTC: the recipe is the one that ran on Windows, and its table says what was counted there
    conf_, lua_ = ((HERE / "configs" / n).read_text(encoding="utf-8") for n in RAN_ON_WINDOWS)
    clock = list(csv.DictReader((HERE / "verification" / UTC_COUNTS).read_text(encoding="utf-8").splitlines()))
    for e in check_windows_utc(conf_, lua_, clock, win_page):
        check(False, e)
    broken = [(conf_.replace("Render_Event_As_XML  true", "Render_Event_As_XML  false"), lua_, clock, win_page),
              (conf_.replace("windows_utc.lua\n    call", "other.lua\n    call"), lua_, clock, win_page),
              (conf_, lua_.replace('"Z"', '""'), clock, win_page),
              (conf_, lua_, clock, win_page.replace("| 221 exact |", "| 220 exact |")),
              (conf_, lua_, [dict(r, result="off by 1 ms") if r["recipe"] == "utc" else r for r in clock], win_page)]
    for n, args in enumerate(broken):
        check(args != (conf_, lua_, clock, win_page) and bool(check_windows_utc(*args)),
              f"self-test: broken UTC recipe {n} not detected")
    # The adapter table names every parser a labelled sample reaches; a cell that forgets one is reported.
    page = (ROOT / "docs" / "guides" / "input-adapters.md").read_text(encoding="utf-8")
    reached: dict = {}
    for c in CASES:
        if c[3] in ADAPTERS:
            reached.setdefault(c[3], set()).add(c[4])
    for e in check_adapter_table(page, reached):
        check(False, e)
    check(len(check_adapter_table(page.replace("or `active_directory` (4625, 4768, 4771)", ""), reached)) == 2,
          "self-test: an adapter table without active_directory not detected")
    svc_ev, _ = normalize_one(adapt_record({"source_type": "windows_eventlog",
                                            "raw": load("windows-7045.fluentbit-capture.json"),
                                            "meta": {"received_at": 1673963483, "shipper": "fluentbit-winevtlog"}}))
    check(svc_ev is not None and svc_ev["message"].startswith("Service installed: fgsample -> C:\\Windows\\System32\\cmd.exe"),
          f"captured System 7045: {svc_ev and svc_ev['message']!r}")

    # the windows_eventlog-owned logon/process/account mappings must be untouched by the re-route
    for num, cls_ in ((4624, 3002), (4688, 1002), (4720, 3003)):
        rec_ = dict(fraw, EventID=num)
        p_ = resolve(adapt_record({"source_type": "windows_eventlog", "raw": rec_, "meta": {"shipper": "fluentbit-winevtlog"}}))
        check(p_ is not None and p_.SOURCE_TYPE == "windows_eventlog",
              f"{num} must stay on windows_eventlog, got {p_ and p_.SOURCE_TYPE}")

    # every sample file is used, every recipe doc is indexed in the README
    used = {c[0] for c in CASES} | {PIHOLE_CAPTURE, WIN_CAPTURE}
    for p in SAMPLES.iterdir():
        check(p.name in used, f"unused sample file {p.name}")
    for doc in sorted({c[1] for c in CASES}):
        check(doc in readme, f"README does not link {doc}")

    # provenance: one closed-set class per sample, README rows agree, only captures are called captures/real
    docs_text = {d.name: d.read_text(encoding="utf-8") for d in HERE.glob("*.md")}
    sample_names = {p.name for p in SAMPLES.iterdir()}
    for e in check_provenance(readme, docs_text, sample_names):
        check(False, e)
    # negative self-tests: each drift below MUST be reported
    bad_docs = dict(docs_text, **{"windows.md": docs_text["windows.md"] + "\n[real record](samples/windows-4624.winlogbeat.json)\n"})
    check(check_provenance(readme, bad_docs, sample_names), "self-test: a non-captured sample called a real record not detected")
    bad_line = dict(docs_text, **{"docker.md": docs_text["docker.md"] + "\nThis is a real capture of n8n.\n"})
    check(check_provenance(readme, bad_line, sample_names), "self-test: 'real capture' on a line naming no captured sample not detected")  # noqa: E501
    row = next(ln for ln in readme.splitlines() if "windows-security.fluentbit.json" in ln)
    check(check_provenance(readme.replace(row, row.rsplit("| template-derived", 1)[0] + "| captured on a laptop |"), docs_text, sample_names),  # noqa: E501
          "self-test: README class disagreeing with PROVENANCE not detected")
    first = "| `windows-application.fluentbit.json` (Fluent Bit"  # the "captured" row of the class table
    moved = readme.replace("`proxmox-sshd.syslog.txt`, ", "").replace(first, "| `proxmox-sshd.syslog.txt`, " + first[2:])
    check(any("'captured': wrongly listed ['proxmox-sshd.syslog.txt']" in e
              for e in check_provenance(moved, docs_text, sample_names)),
          "self-test: an illustrative sample in the 'captured' row of the class table not detected")
    check(check_provenance(readme.replace(row, ""), docs_text, sample_names), "self-test: sample missing from the README table not detected")  # noqa: E501
    check(check_provenance(readme, docs_text, sample_names | {"new-unclassified.json"}), "self-test: unclassified sample not detected")

    # config blocks: ```<lang> <filename> ... ``` must equal docs/guides/shipping/configs/<filename>
    n_blocks = 0
    for md in sorted(HERE.glob("*.md")):
        for m in re.finditer(r"^```\w+ (\S+)\n(.*?)^```$", md.read_text(encoding="utf-8"), re.S | re.M):
            n_blocks += 1
            cfg = HERE / "configs" / m.group(1)
            check(cfg.is_file(), f"{md.name}: block names missing config {m.group(1)}")
            if cfg.is_file():
                check(cfg.read_text(encoding="utf-8") == m.group(2),
                      f"{md.name}: block {m.group(1)} differs from configs/{m.group(1)}")
    check(n_blocks > 0, "no config blocks found")

    # each config must sit in a LABELLED fence of its owning recipe doc (prose mentions do not count), carry the
    # claimed source_type/shipper/port, and no config-looking fence may be unlabelled
    fenced = {d.name: {m.group(1) for m in re.finditer(r"^```\w+ (\S+)\n", d.read_text(encoding="utf-8"), re.M)}
              for d in HERE.glob("*.md")}
    for cfg in sorted((HERE / "configs").iterdir()):
        if cfg.name in SUPPORT:
            check(cfg.name in fenced.get(SUPPORT[cfg.name], ()), f"{cfg.name}: no labelled fence in {SUPPORT[cfg.name]}")
            continue
        check(cfg.name in CONFIGS, f"config {cfg.name} has no CONFIGS entry (test cannot check it)")
        if cfg.name not in CONFIGS:
            continue
        owner_doc, cfg_sample = CONFIGS[cfg.name]
        check(cfg.name in fenced.get(owner_doc, ()), f"{cfg.name}: no labelled code fence in {owner_doc}")
        doc_text = (HERE / owner_doc).read_text(encoding="utf-8")
        text = cfg.read_text(encoding="utf-8")
        for e in check_config(cfg.name, text, doc_text, cfg_sample):
            check(False, e)
        # negative self-tests: each mutation MUST be reported (and a decoy elsewhere in the file must not satisfy the check)
        muts: list[tuple[str, str]] = []
        if cfg.name == "vector-n8n.toml":
            muts = [("source_type bogus", text.replace("source_type=n8n_audit", "source_type=bogus")),
                    ("port moved, old port left in a comment", "# decoy 8554\n" + text.replace(":8554/", ":9999/")),
                    ("WARNING comment moved out of the first 5 lines", "\n".join(ln for ln in text.splitlines() if "WARNING" not in ln) + "\n# WARNING: late\n"),  # noqa: E501
                    ("WARNING only in a non-comment line", text.replace("# WARNING:", "WARNING:"))]
        if cfg.name == "fluent-bit-docker.conf":
            muts = [("Port moved, decoy in an [INPUT]-side comment", text.replace("Port             8554", "Port             9999").replace("[SERVICE]", "# Port 8554\n[SERVICE]", 1)),  # noqa: E501
                    ("WARNING comment removed", "\n".join(ln for ln in text.splitlines() if "WARNING" not in ln) + "\n"),
                    ("tail options in the Lua filter", re.sub(r"(?m)^ +(DB|storage\.type) .*\n", "", text).replace(
                        "    call      add_ids\n", "    call      add_ids\n    DB  /x.db\n    storage.type  filesystem\n"))]
        if cfg.name == "rsyslog-forward.conf":
            muts = [("syslog port", text.replace("5515", "5514")),
                    ("port moved, decoy in a comment", text.replace('Port="5515"', 'Port="5514"') + '\n# omfwd Port="5515" Protocol="tcp"\n'),  # noqa: E501
                    ("transport udp", text.replace('Protocol="tcp"', 'Protocol="udp"'))]
        if cfg.name == "syslog-ng-forward.conf":
            muts = [("transport udp", text.replace('transport("tcp")', 'transport("udp")')),
                    ("port moved, decoy in a comment", text.replace("port(5515)", "port(5514)") + "# network(port(5515) transport(\"tcp\"))\n")]  # noqa: E501
        if cfg.name == "vector-journald.toml":
            muts = [("address port moved, decoy in a comment", text.replace(":5515", ":5514") + "# address = 192.0.2.10:5515\n")]
        for label, mutated in muts:
            check(mutated != text and check_config(cfg.name, mutated, doc_text, cfg_sample),
                  f"self-test: {cfg.name} mutation ({label}) not detected")
    for d in HERE.glob("*.md"):
        for m in re.finditer(r"^```(ini|toml|lua|conf)[ \t]*$", d.read_text(encoding="utf-8"), re.M):
            check(False, f"{d.name}: unlabelled config-looking code fence ({m.group(1)})")

    if FAILS:
        print("FAIL")
        for f in FAILS:
            print("  -", f)
        return 1
    print(f"[OK] {len(CASES)} shipping samples -> real WS-2 path -> valid OCSF with the claimed parser; "
          f"{n_blocks} config blocks match configs/ (shipper configs are not executed by this test)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
