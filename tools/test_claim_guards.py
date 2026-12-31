"""Zero-infra checks behind register rows that used to have no automated evidence (roadmap H1).

Each case names the docs/claims.yml row it backs. A case fails when the repository stops matching what the
row's claim says, so the public text and the register have to change in the same PR.

    python tools/test_claim_guards.py

  callout-opensearch  every compose file stores in OpenSearch; no Elasticsearch image, no Elastic client
  notdone-parsers     no SNMP, NetFlow, custom-JSON or proxy parser is registered; SNMP/NetFlow read mock files
  notdone-s7          no S7/PROFINET parser is registered; siemens_netsyslog covers the network components
  cap-static-demo     the committed demo bundle (docs/console) labels its data as recorded, EN and DE
  upgrade-persistence  which stores persist on the shipped compose (docs/guides/upgrade.md)
  console-views       the guide's table of console views is the console's navigation, and what it names in brackets
                      is still used in the source of that view
  intro-limits        every throughput section of benchmark/loadtest.md is classified as laptop, CI runner or
                      shared cloud machine, none as server hardware
  why-honest          PASS exactly when no row runs outside gate and CI
  try-make-demo       the demo times in the public sentences are the recorded ones, and so are the limits of its exit
  notdone-kafka       Bus() gives the memory bus or a Redis one for every backend name, also for Kafka names

Zero infra; pyyaml only (already the gate's one dependency).
"""
from __future__ import annotations

import ast
import json
import os
import re
import statistics
import sys
import types
from pathlib import Path
from typing import Callable

import yaml

import md_tables

ROOT = Path(__file__).resolve().parents[1]
CASES: list[Callable[[], None]] = []


def case(fn: Callable[[], None]) -> Callable[[], None]:
    CASES.append(fn)
    return fn


def _compose_files() -> list[Path]:
    return sorted((ROOT / "infra").glob("docker-compose*.yml"))


class _ComposeLoader(yaml.SafeLoader):
    """SafeLoader that reads Compose's merge tags (!override, !reset) as the plain node under them."""


def _untagged(loader, _suffix, node):
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node)
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node)
    return loader.construct_scalar(node)


_ComposeLoader.add_multi_constructor("!", _untagged)


def _images() -> dict[str, list[str]]:
    """compose file name -> every service image it names."""
    out: dict[str, list[str]] = {}
    for f in _compose_files():
        doc = yaml.load(f.read_text(encoding="utf-8"), Loader=_ComposeLoader) or {}  # noqa: S506 (SafeLoader subclass)
        out[f.name] = [str(s["image"]) for s in (doc.get("services") or {}).values()
                       if isinstance(s, dict) and s.get("image")]
    return out


@case
def opensearch_is_the_only_storage_engine():
    """callout-opensearch: OpenSearch, not Elasticsearch, in every compose file and in WS-3's storage code."""
    images = _images()
    assert "docker-compose.yml" in images, "infra/docker-compose.yml not found"
    elastic = [(f, i) for f, imgs in images.items() for i in imgs
               if "elastic" in i.lower() and "opensearch" not in i.lower()]
    assert not elastic, f"an Elastic image is in a compose file: {elastic}"
    base = images["docker-compose.yml"]
    assert any(i.startswith("opensearchproject/opensearch:") for i in base), \
        f"the base stack has no opensearchproject/opensearch image: {base}"
    # Every search-engine image anywhere is OpenSearch's own (base, HA, hardened overlays).
    for f, imgs in images.items():
        for i in imgs:
            if "search" in i.lower():
                assert i.startswith("opensearchproject/"), f"{f}: storage image is not OpenSearch's: {i}"
    # WS-3's storage code talks to OpenSearch or memory only; no Elasticsearch client is imported.
    for py in sorted((ROOT / "services" / "ws3-indexer" / "storage").glob("*.py")):
        tree = ast.parse(py.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module:
                mods = [node.module]
            bad = [m for m in mods if m.split(".")[0] in ("elasticsearch", "elasticsearch_dsl", "elastic_transport")]
            assert not bad, f"{py.relative_to(ROOT)} imports an Elastic client: {bad}"
    main = (ROOT / "services" / "ws3-indexer" / "main.py").read_text(encoding="utf-8")
    assert 'os.getenv("STORAGE_BACKEND", "memory").lower() == "opensearch"' in main, \
        "WS-3's STORAGE_BACKEND switch changed: re-check row callout-opensearch"


def _registered_source_types() -> set[str]:
    """Built-in WS-2 source types, read from the registry module without importing the service."""
    text = (ROOT / "services" / "ws2-normalization" / "parsers" / "__init__.py").read_text(encoding="utf-8")
    m = re.search(r"_REGISTRY: dict\[str, Parser\] = \{(.*?)\n\}", text, re.S)
    assert m, "parser registry literal not found in parsers/__init__.py"
    classes = set(re.findall(r"\b([A-Z][A-Za-z0-9]+Parser)\(\)", m.group(1)))
    types = set()
    for py in (ROOT / "services" / "ws2-normalization" / "parsers").glob("*.py"):
        src = py.read_text(encoding="utf-8")
        for cls in classes:
            cm = re.search(rf"class {cls}\b.*?\n\s+SOURCE_TYPE\s*=\s*['\"]([^'\"]+)['\"]", src, re.S)
            if cm:
                types.add(cm.group(1))
    assert len(types) == len(classes), f"could not read SOURCE_TYPE for every registered parser: {sorted(types)}"
    return types


def _parser_modules() -> set[str]:
    return {p.stem for p in (ROOT / "services" / "ws2-normalization" / "parsers").glob("*.py")}


@case
def planned_parsers_are_not_registered_and_snmp_netflow_read_mocks():
    """notdone-parsers: the capability table's 'Planned' row stays true while none of the four parsers exists."""
    planned = re.compile(r"snmp|netflow|ipfix|sflow|custom[_-]?json|json[_-]?custom|proxy|squid", re.I)
    hits = sorted(t for t in _registered_source_types() | _parser_modules() if planned.search(t))
    assert not hits, (f"a planned parser now exists ({hits}): move the capability table's 'Not done' row and register row "
                      "notdone-parsers to what it does, with its contract test")
    ws1 = ROOT / "services" / "ws1-collectors"
    for name in ("snmp_collector.py", "netflow_collector.py"):
        src = (ws1 / "collectors" / name).read_text(encoding="utf-8")
        assert not re.search(r"^\s*(import socket|from socket\b|import pysnmp|from pysnmp)", src, re.M), \
            f"{name} opens a socket or SNMP session now: the capability table's 'read mock files today' is stale"
    main = (ws1 / "main.py").read_text(encoding="utf-8")
    assert 'SnmpCollector(devices_file=str(MOCKS / "sample_snmp.json"))' in main, "ws1 SNMP is no longer the mock file"
    assert 'NetflowCollector(flows_file=str(MOCKS / "sample_netflow.json"))' in main, \
        "ws1 NetFlow is no longer the mock file"
    for mock in ("sample_snmp.json", "sample_netflow.json"):
        assert (ws1 / "mocks" / mock).is_file(), f"mock file missing: {mock}"


@case
def s7_profinet_parser_is_deferred_and_netsyslog_covers_siemens_network_gear():
    """notdone-s7: no S7/PROFINET parser; the Siemens network components go to siemens_netsyslog and ruggedcom_ros."""
    types = _registered_source_types()
    hits = sorted(t for t in types | _parser_modules() if re.search(r"(^|_)s7(_|$)|s7comm|profinet", t, re.I))
    assert not hits, f"an S7/PROFINET parser exists now ({hits}): move the capability table row and row notdone-s7"
    assert "siemens_netsyslog" in types, "siemens_netsyslog is no longer registered: capability table row S7/PROFINET is stale"
    assert "ruggedcom_ros" in types, "ruggedcom_ros is no longer registered: capability table row S7/PROFINET is stale"


@case
def static_demo_bundle_labels_recorded_data():
    """cap-static-demo: docs/console is a built console whose demo bar says the data is recorded (EN and DE)."""
    console = ROOT / "docs" / "console"
    assert (console / "index.html").is_file(), "docs/console/index.html missing: the static demo is not built"
    bundle = "".join(p.read_text(encoding="utf-8") for p in sorted((console / "assets").glob("*.js")))
    for label in ("recorded lab data", "Recorded from a local lab run", "aufgezeichnete Labordaten",
                  "Aufzeichnung eines lokalen Laborlaufs"):
        assert label in bundle, f"the built demo no longer says {label!r}: the 'labelled as recorded data' claim breaks"
    src = (ROOT / "services" / "ws7-dashboard" / "app" / "src" / "demo" / "DemoBar.tsx").read_text(encoding="utf-8")
    assert "recorded lab data" in src and "aufgezeichnete Labordaten" in src, "DemoBar.tsx dropped the recorded label"


@case
def upgrade_table_says_what_the_compose_persists():
    """upgrade-persistence: per store, is its setting set, passed but empty, or not passed by image and base compose?"""
    doc = yaml.load((ROOT / "infra" / "docker-compose.yml").read_text(encoding="utf-8"), Loader=_ComposeLoader)  # noqa: S506
    stores = {  # first words of the table row: (service, the settings its store needs, the mount the file goes into)
        "WS-3 audit log": ("ws3-indexer", ["FENGARDE_AUDIT_LOG"], "ws3-indexer-data:/app/ws3-indexer/data"),
        "WS-10 sealing log": ("ws10-sealer", ["SEAL_STORE_DIR"], "seal-log:/var/lib/fengarde/seal"),
        "WS-10 signing key": ("ws10-sealer", ["SEAL_KEY_FILE"], "seal-key:/run/fengarde/seal-key:ro"),
        "RBAC users DB": ("ws3-indexer", ["FENGARDE_RBAC_DB"], "ws3-indexer-data:/app/ws3-indexer/data"),
        "WS-6 inventory": ("ws6-inventory", ["INVENTORY_DB", "INVENTORY_KEYSTORE_DB"], "inventory-data:/data"),
        "WS-1 HTTP ingest spool": ("ws1-collectors", ["INGEST_HTTP_SPOOL_PATH"], "ws1-spool:/var/lib/fengarde/spool"),
        "WS-1 syslog spool": ("ws1-collectors", ["SYSLOG_SPOOL_PATH", "SYSLOG_TCP_SPOOL_PATH"],
                              "ws1-spool:/var/lib/fengarde/spool")}
    page = (ROOT / "docs" / "guides" / "upgrade.md").read_text(encoding="utf-8")
    rows = [r for t in md_tables.tables(page) if t.header[0] == "store" for r in t.rows]
    assert len(rows) == len(stores), f"upgrade.md: {len(rows)} stores in the table, {len(stores)} here"
    for store, setting, default in rows:
        name = next((s for s in stores if store.startswith(s)), "")
        assert name, f"upgrade.md: store {store!r} is not checked here"
        service, variables, mount = stores[name]
        env = dict(str(e).partition("=")[::2] for e in doc["services"][service]["environment"])
        # what an operator gets who sets nothing: ${VAR:-x} is x
        image = (ROOT / "services" / service / "Dockerfile").read_text(encoding="utf-8")
        env = dict(re.findall(r"^ENV (\w+)=(\S+)$", image, re.M)) | env
        shipped = {v: re.sub(r"\$\{\w+:-([^}]*)\}", r"\1", env[v]) for v in variables if v in env}
        state = "not passed" if not shipped else "set" if any(shipped.values()) else "off"
        assert default.startswith(f"**{state}**"), f"upgrade.md, {store}: the compose says {state!r} ({shipped}): {default!r}"
        path = mount.split(":")[1]
        assert mount in doc["services"][service]["volumes"], f"{service} does not mount {mount}"
        # the sealer's two are not the operator's to set: their rows name the volume
        named = [f"`{mount.split(':')[0]}`"] if service == "ws10-sealer" else [variables[0], path]
        assert all(n in setting for n in named), f"upgrade.md, {store}: {setting!r} does not name {named}"
        for value in filter(None, shipped.values()):
            assert (value + "/").startswith(path + "/"), f"{service}: {value} is outside the volume {mount}"
    app = (ROOT / "services" / "ws6-inventory" / "app.py").read_text(encoding="utf-8")
    assert 'os.getenv("INVENTORY_DB", ":memory:")' in app and 'os.getenv("INVENTORY_KEYSTORE_DB", _INVENTORY_DB)' in app, \
        "WS-6 without INVENTORY_DB no longer runs in memory: upgrade.md says it does"


# benchmark/loadtest.md: every numbered measurement section and the host it ran on. A new section must be
# classified here; a section on server hardware means the README's "not yet on server hardware" (row intro-limits)
# has to change in the same PR.
LOADTEST_HOSTS = {1: "laptop", 2: "laptop", 3: "laptop", 4: "laptop", 5: "laptop", 6: "laptop", 7: "laptop",
                  8: "ci-runner", 9: "laptop", 10: "cloud-vm", 11: "cloud-vm"}


@case
def loadtest_sections_are_not_server_hardware():
    """intro-limits: every throughput number comes from the one laptop, a GitHub-hosted runner or a shared cloud VM."""
    text = (ROOT / "benchmark" / "loadtest.md").read_text(encoding="utf-8")
    sections = [int(n) for n in re.findall(r"^## (\d+)\. ", text, re.M)]
    assert sections, "no numbered sections found in benchmark/loadtest.md"
    unknown = sorted(set(sections) - set(LOADTEST_HOSTS))
    assert not unknown, (f"benchmark/loadtest.md has new section(s) {unknown}: classify the host in LOADTEST_HOSTS; "
                         "server hardware changes README 'not yet on server hardware' and row intro-limits")
    gone = sorted(set(LOADTEST_HOSTS) - set(sections))
    assert not gone, f"LOADTEST_HOSTS lists sections no longer in loadtest.md: {gone}"
    assert "Intel Core i5-8365U" in text.split("## 1.")[0], "the Machine table no longer names the laptop"
    sec8 = text.split("## 8.")[1].split("\n## ")[0]
    assert "GitHub-hosted" in sec8, "section 8 no longer says it ran on a GitHub-hosted runner"
    for n in (10, 11):
        sec = " ".join(text.split(f"## {n}.")[1].split("\n## ")[0].split())
        assert "shared cloud virtual machine, not a server" in sec, f"section {n} no longer says it ran on a shared cloud VM"
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "not yet on server hardware" in re.sub(r"\s+", " ", readme), "README dropped 'not yet on server hardware'"


# What the table names in brackets behind a view -> what the view's source must still use for it.
VIEW_FEATURES = {
    "Alarms": {"triage": "api.setTriage(", "AI verdict": "<dt>{t.aiTriage}</dt>", '"why it fired"': "{t.why} ·",
               "NIS2 draft": "runReport(true)"},
    "Incidents": {"entity graph with event-time evidence": "<h2>{t.graph}</h2>", "evidence package": "{t.evidence}",
                  "incident report": "{t.incidentReport}"},
    "Events": {"query bar": "e_.query", "facets": "{facets.map(", "histogram": "label={e_.histogram}",
               "raw/OCSF": "{t.raw}</button>"},
    "Coverage": {"MITRE heatmap": "`tac${heat(n)}`", "all rules": "t.allRules",
                 "per-tenant switch for admins": "{isAdmin && <td><button"},
    "Sources": {"connect a device": "s.connect", "wait for its first event": "s.waiting("},
    "Inventory": {"live asset record": "t.liveRecord", "add a device as admin": "{isAdmin && ("},
    "Operations": {"service health": "t.healthy", "dead letters": "t.deadLettered", "Prometheus panel": "api.promTargets()"},
    "Settings": {"users and notification channels": "{s.users} · {s.channels}", "admin only": "if (!isAdmin) return"},
}


@case
def console_views_are_the_ones_the_guide_lists():
    """console-views: groups, order and names of docs/guides/running-the-stack.md against App.tsx; the brackets by use."""
    src = ROOT / "services" / "ws7-dashboard" / "app" / "src"
    app = (src / "App.tsx").read_text(encoding="utf-8")
    nav = app.split("const operate: Item[]", 1)[1].split("return (", 1)[0]
    in_nav = {g: re.findall(r'\["(\w+)", t\.\1', nav.split(f"[t.{g}, [", 1)[1].split("\n", 1)[0]) for g in ("detect", "investigate")}
    in_nav["operate"] = re.findall(r'\["(\w+)", t\.\1', nav.split("const groups", 1)[0])
    guide = (ROOT / "docs" / "guides" / "running-the-stack.md").read_text(encoding="utf-8")
    rows = {r[0].strip("*").lower(): r[1] for t in md_tables.tables(guide) if t.header == ["Group", "Views"] for r in t.rows}
    listed = {g: [m.group(1).lower() for m in re.finditer(r"([A-Z]\w+)(?: \([^)]*\))?(?:, |$)", cell)]
              for g, cell in rows.items() if g != "account"}
    assert listed == in_nav, f"the guide lists {listed}, the navigation has {in_nav}"
    assert "account" in rows and (src / "views" / "Account.tsx").is_file(), "the Account view or its row is gone"
    assert sum(map(len, in_nav.values())) == 10 and "Eleven views (ten in the sidebar plus Account)" in guide
    for name, brackets in re.findall(r"([A-Z]\w+) \(([^)]*)\)", " ".join(rows.values())):
        assert brackets.split(", ") == list(VIEW_FEATURES[name]), f"{name}: the guide names {brackets!r}; add it to VIEW_FEATURES"
        code = (src / "views" / f"{name}.tsx").read_text(encoding="utf-8")
        gone = [f for f, use in VIEW_FEATURES[name].items() if use not in code]
        assert not gone, f"{name}.tsx no longer shows {gone}, which the guide names"


@case
def sealer_verify_times_are_the_committed_ones():
    """sealer-verify-time-linux: every range in the Linux table of docs/guides/sizing.md is the smallest and largest
    value in the committed raw output, and the cold-cache figure below it, the claim and the older, slower series are too."""
    def series(name: str) -> dict[str, list[tuple[float, float]]]:
        raw = (ROOT / "benchmark" / "raw" / name).read_text(encoding="utf-8")
        assert "\nend: " in raw, "the raw output is cut off"
        out: dict[str, list[tuple[float, float]]] = {}
        for args, line in re.findall(r"(?m)^\$ python3 \S+ --bench-docs (.*)\n(\[bench-docs\].*)$", raw):
            cpu = [float(x) for x in re.findall(r"(?:verify ok|full open) \(cpu ([\d.]+) s", line)]
            assert len(cpu) == 2, line
            out.setdefault(args, []).append((cpu[0], cpu[1]))
        return out
    runs = series("cloud-2026-12-30-after-429-430-432/verify_affe4f26.txt")

    def span(values: list[float]) -> str:
        nd = 2 if max(values) < 1 else 1
        lo, hi = f"{min(values):.{nd}f}", f"{max(values):.{nd}f}"
        return f"{lo} s" if lo == hi else f"{lo} to {hi} s"
    guide = (ROOT / "docs" / "guides" / "sizing.md").read_text(encoding="utf-8")
    table = next(t for t in md_tables.tables(guide) if "Full open, CPU time" in t.header)
    args_of = {("1,000", "10,000", "1"): "1000", ("10,000", "10,000", "1"): "10000", ("100,000", "10,000", "1"): "100000",
               ("100,000", "1,200", "2"): "100000 --per 1200 --versions 2", ("100,000", "1,000", "1"): "100000 --per 1000",
               ("1,000,000", "10,000", "1"): "1000000"}
    assert [tuple(r[:3]) for r in table.rows] == list(args_of), "the table's rows changed; adapt args_of"
    for row in table.rows:
        got = runs[args_of[(row[0], row[1], row[2])]]
        want = [span([v for v, _ in got]), span([o for _, o in got])]
        shown = [c.replace(" (one run)", "") for c in row[3:5]]
        assert shown == want, f"{row[:3]}: the table says {shown}, the raw output {want}"
        assert (" (one run)" in row[3]) == (len(got) == 1), f"{row[:3]}: {len(got)} run(s)"
        leaves, per = int(row[0].replace(",", "")), [float(x) for x in re.findall(r"[\d.]+", row[5])]
        for shown_per, cpu_s in zip((per[0], per[-1]), (min(v for v, _ in got), max(v for v, _ in got))):
            assert abs(shown_per - cpu_s * 1e6 / leaves) <= 0.51, f"{row[:3]}: per million {row[5]}, measured {cpu_s * 1e6 / leaves}"
    cold = runs["100000 --cold"]
    assert f"With the files read from disk: {span([v for v, _ in cold])}" in " ".join(guide.split()), span([v for v, _ in cold])

    def at_100k(of: dict[str, list[tuple[float, float]]]) -> str:
        return span([v for a, got in of.items() if a.split()[0] == "100000" and "--cold" not in a for v, _ in got])
    older = series("sealer-verify-2026-12-24-cloud.txt")
    slowest, million = at_100k(older).split(" to ")[1].split()[0], span([older["1000000"][0][0]])
    assert f"needed {at_100k(older)} at 100,000 leaves and {million} at a million" in " ".join(guide.split()), at_100k(older)
    rows = yaml.safe_load((ROOT / "docs/claims.yml").read_text(encoding="utf-8"))["claims"]
    said = next(r["claim"] for r in rows if r["id"] == "sealer-verify-time-linux")
    for want in (f"{span([v for v, _ in runs['1000']])} at 1,000 leaves, {at_100k(runs)} at 100,000",
                 f"{span([runs['1000000'][0][0]])} at a million", f"took up to {slowest} and {million}"):
        assert want in said, f"the claim does not say {want!r}"


@case
def honest_status_waits_for_the_last_row_outside_ci():
    # Row why-honest: PASS exactly when every row's evidence runs in the gate or a CI job.
    rows = yaml.safe_load((ROOT / "docs/claims.yml").read_text(encoding="utf-8"))["claims"]
    outside = [r["id"] for r in rows if r["runs_in"] not in ("gate", "live-ci")]
    status = next(r["status"] for r in rows if r["id"] == "why-honest")
    assert (status == "PASS") == (not outside), f"why-honest is {status}, rows outside gate and CI: {outside}"


def demo_times() -> dict[str, list[tuple[float, float]]]:
    """Per machine, for each recorded start: seconds to the alarm row on a page opened then, and on a page left open."""
    cloud = ROOT / "benchmark/raw/cloud-2026-12-24-d5206c32"
    pre = {ln.split()[0]: float(re.findall(r"preflight_s=([\d.]+)", ln)[0])
           for ln in (cloud / "preflight.txt").read_text(encoding="utf-8").splitlines()}
    times: dict[str, list[tuple[float, float]]] = {"laptop": [], "cloud": []}
    for name, before in sorted(pre.items()):
        seen = {e.get("ev"): e["s"] for e in json.loads((cloud / f"{name}.json").read_text(encoding="utf-8"))["console"]}
        times["cloud"].append((before + seen["opened-alarm-row"], before + seen["left-open-alarm-row"]))
    raw = (ROOT / "benchmark/raw/pc-2026-12-25-demo/series-20261225T054201.jsonl").read_text(encoding="utf-8")
    for run in map(json.loads, raw.splitlines()):
        times["laptop"].append(tuple(run["preflight_s"] + run[f"console_page_{k}_s"] for k in ("opened_on_alert", "left_open")))
    return times


@case
def demo_times_are_the_recorded_ones():
    """try-make-demo, testing-paths: the ranges in the public sentences are the smallest and largest recorded start, the
    limits in the row's exit follow from the recorded median, and a start over its limit is named."""
    def full(x: float) -> int:  # 60.5 is written as 61
        return int(round(x, 1) + 0.5)
    times = demo_times()
    assert (len(times["laptop"]), len(times["cloud"])) == (5, 18), {k: len(v) for k, v in times.items()}
    limits, spans, slow = {}, {}, []
    for machine, runs in times.items():
        limit = 1.5 * statistics.median(a for a, _ in runs)
        limits[machine] = (full(limit), full(limit + 10))
        slow += [(machine, full(a), len(runs)) for a, b in runs if a > limit or b > limit + 10]
        usual = [r for r in runs if r[0] <= limit and r[1] <= limit + 10]
        spans[machine] = [(full(min(x)), full(max(x))) for x in zip(*usual)]
    assert slow == [("cloud", 51, 18)], f"starts over their limit: {slow}"
    (l0, l1), (c0, c1) = spans["laptop"], spans["cloud"]
    rows = {r["id"]: r for r in yaml.safe_load((ROOT / "docs/claims.yml").read_text(encoding="utf-8"))["claims"]}
    for text in (rows["try-make-demo"]["quote"], rows["testing-paths"]["quote"]):
        for want in (f"{l0[0]} to {l0[1]} seconds", f"{c0[0]} to {c0[1]} seconds", "page opened once it exist",
                     f"already open {'it took ' if 'it took' in text else ''}{l1[0]} to {l1[1]} and {c1[0]} to {c1[1]} seconds",
                     "ne of 18 starts on the cloud machine"):
            assert want in text, f"{want!r} is not in: {text}"
        assert re.search(r"18 starts on the cloud machine(?: took|:) 51 seconds", text), text
    banner = (ROOT / "Makefile").read_text(encoding="utf-8")
    for a, b in (l0, l1, c0, c1):
        assert f"{a}-{b} s" in banner, f"the make demo banner lacks {a}-{b} s"
    ending = rows["try-make-demo"]["exit"]
    (la, lb), (ca, cb) = limits["laptop"], limits["cloud"]
    assert f"{la} s on the laptop" in ending and f"{ca} s on the cloud machine" in ending and f"so {lb} s and {cb} s" in ending, limits
    poll = (ROOT / "services/ws7-dashboard/app/src/store.tsx").read_text(encoding="utf-8")
    assert "POLL_MS = DEMO ? 3_000 : 10_000" in poll, "the console no longer asks every 10 s; the texts say so"


KAFKA_NAMES = ("kafka", "KAFKA", "kafka-cluster", "kafka-sasl", "kafka://broker:9092", "kafka3", "apache-kafka",
               "confluent-kafka", "aiokafka", "my-kafka-bus", "redpanda")


def bus_backend_problems(source: str) -> list[str]:
    """What ``Bus()`` of this source of services/shared/bus.py makes of each backend name, where it is not what row
    notdone-kafka says. No server is asked: the two Redis classes are replaced by empty ones first."""
    module = types.ModuleType("shared._bus_under_test")
    sys.modules[module.__name__] = module  # dataclasses look their module up there
    before = os.environ.get("BUS_BACKEND")
    try:
        exec(compile(source, "bus.py", "exec"), module.__dict__)  # noqa: S102 - this repository's own file
        redis = {n: type(n, (), {"__init__": lambda self, *a, **k: None}) for n in ("_RedisBus", "_RedisSentinelBus")}
        module.__dict__.update(redis)
        out = []
        for name, want in (("memory", "_MemoryBus"), ("redis", "_RedisBus"), ("redis-sentinel", "_RedisSentinelBus"),
                           *((n, "_MemoryBus") for n in KAFKA_NAMES)):
            os.environ["BUS_BACKEND"] = name
            try:
                got = type(module.Bus()).__name__
            except Exception as e:  # a Kafka client that is not installed, or no broker: that is a backend, too
                got = f"{type(e).__name__}: {e}"
            if got != want:
                out.append(f"BUS_BACKEND={name}: {got}, not {want}")
    finally:
        sys.modules.pop(module.__name__, None)
        os.environ.pop("BUS_BACKEND", None)
        if before is not None:
            os.environ["BUS_BACKEND"] = before
    # A branch that gives up quietly (`except ImportError`) ends in the memory bus here and would not show above.
    tree = ast.parse(source)
    bus = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "Bus")
    tests = {ast.unparse(n.test) for n in ast.walk(bus) if isinstance(n, (ast.If, ast.IfExp, ast.While))}
    if tests != {"backend == 'redis'", "backend == 'redis-sentinel'"} or any(isinstance(n, ast.Match) for n in ast.walk(bus)):
        out.append(f"Bus() decides on {sorted(tests)}")
    kinds = {n for n, c in vars(module).items() if isinstance(c, type) and hasattr(c, "produce") and hasattr(c, "consume")}
    if kinds - {"_MemoryBus"}:
        out.append(f"another bus class: {sorted(kinds - {'_MemoryBus'})}")
    return out


@case
def kafka_is_no_bus_backend():
    """notdone-kafka: Bus() is asked for each backend name. A Kafka name gets the memory bus, as any unknown name does."""
    if str(ROOT / "services") not in sys.path:
        sys.path.insert(0, str(ROOT / "services"))
    source = (ROOT / "services/shared/bus.py").read_text(encoding="utf-8")
    problems = bus_backend_problems(source)
    assert not problems, problems
    # The same check has to see a Kafka backend, however it is asked for.
    last = "    return _MemoryBus()\n"
    assert source.endswith(last), "Bus() no longer ends in the memory bus; adapt the planted backends"
    head, kafka = source[:-len(last)], "class _KafkaBus(_MemoryBus):\n    pass\n\n\ndef Bus():"
    for planted in (
            '    if "kafka" in backend:\n        return _KafkaBus()\n',
            '    if backend.startswith("kafka"):\n        return _KafkaBus()\n',
            '    if backend == "kafka":\n        return _KafkaBus()\n',
            '    if "kafka" in backend:\n        import confluent_kafka_not_here\n        return confluent_kafka_not_here\n',
            '    if "kafka" in backend:\n        try:\n            import confluent_kafka_not_here\n'
            '            return confluent_kafka_not_here\n        except ImportError:\n            pass\n',
            '    return {"kafka": _KafkaBus}.get(backend, _MemoryBus)()\n'):
        changed = head.replace("def Bus():", kafka) + planted + last
        assert bus_backend_problems(changed), f"a planted Kafka backend is not noticed:\n{planted}"


def main() -> int:
    failed = 0
    for fn in CASES:
        try:
            fn()
            print(f"  ok   {fn.__name__}")
        except Exception as e:  # an unreadable input fails its case, it does not crash the others
            failed += 1
            print(f"  FAIL {fn.__name__}: {type(e).__name__}: {e}")
    print(f"[{'FAIL' if failed else 'OK'}] claim guards: {len(CASES) - failed}/{len(CASES)} passed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
