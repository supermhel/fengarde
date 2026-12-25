"""FENGARDE one-minute path (roadmap R2): raw log lines to a verified incident and a NIS2 draft.

    pip install -e .        # from a fresh clone; installs PyYAML, the only dependency
    fengarde-demo           # or: python tools/fengarde_demo.py
    fengarde-demo --evidence-out pkg.json && fengarde-verify pkg.json   # export + offline check (R3)

No Docker, Redis, OpenSearch or model: the real service code runs on the in-memory
bus and the in-memory store, and AI triage is the deterministic offline stub.

    32 raw lines (SYNTHETIC: written by this script, no real network)
      20 Cisco ASA "Deny tcp" from 203.0.113.5 to 20 ports, 12 sshd "Failed password" from the same IP
      -> WS-2 normalize   real parsers -> OCSF (Network Activity 4001, Authentication 3002)
      -> WS-4 detect      real rules: common_port_scan (TA0007) + common_bruteforce (TA0006)
      -> WS-5 triage      offline stub verdict (no model ran)
      -> WS-8 correlate   two tactics on one IP -> incident + typed graph
      -> WS-3 index       alerts, events, incident, graph into the store the API reads
      -> evidence         built by WS-3's own route helper, then verify_evidence_package()
      -> NIS2 draft       German and English incident drafts from the verified package

Every stage is checked by its OUTPUT, not by a flag: `check()` fails naming the stage
when its output is missing or wrong, and tools/test_fengarde_demo.py proves that
skipping any one stage, or tampering with the package before verification, fails.
"""
from __future__ import annotations

import argparse
import importlib
import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace


def _repo_root() -> Path:
    """The checkout this runs from. Works for `python tools/fengarde_demo.py`, an
    editable install, and a plain install run from inside a clone (cwd)."""
    for cand in (Path(__file__).resolve().parents[1], Path.cwd()):
        if (cand / "services" / "shared" / "bus.py").is_file():
            return cand
    sys.exit("fengarde-demo: run it from a FENGARDE checkout (services/ not found)")


ROOT = _repo_root()
SERVICES = ROOT / "services"
os.environ["BUS_BACKEND"] = "memory"
os.environ.setdefault("STORAGE_BACKEND", "memory")
os.environ.pop("OLLAMA_URL", None)  # the demo never calls a model, even if one is configured
os.environ.setdefault("FENGARDE_LOG_LEVEL", "error")  # service JSON logs would bury the summary
if str(SERVICES) not in sys.path:
    sys.path.insert(0, str(SERVICES))

STAGES = ("normalize", "detect", "triage", "correlate", "index", "evidence_build", "evidence_verify", "nis2")
ATTACKER_IP = "203.0.113.5"
BASE_S = 1750000000   # fixed epoch seconds: same output on every run
SCAN_PORTS = 20       # common_port_scan threshold is 15 distinct ports in 60 s
SSH_FAILS = 12        # common_bruteforce threshold is 10 failures in 60 s


def raw_lines() -> list[dict]:
    """The synthetic input: what WS-1 would put on raw.events."""
    scan = [{"source_type": "cisco_asa",
             "raw": (f"%ASA-4-106023: Deny tcp src outside:{ATTACKER_IP}/{40000 + i} "
                     f"dst inside:10.0.0.10/{20 + i * 7} by access-group acl_out"),
             "meta": {"received_at": BASE_S + i, "ingest_id": f"demo-scan-{i}"}}
            for i in range(SCAN_PORTS)]
    brute = [{"source_type": "linux_ssh",
              "raw": (f"Jun 10 13:55:{30 + i:02d} db01 sshd[{2000 + i}]: "
                      f"Failed password for deploy from {ATTACKER_IP} port {51000 + i} ssh2"),
              "meta": {"received_at": BASE_S + 30 + i, "ingest_id": f"demo-ssh-{i}"}}
             for i in range(SSH_FAILS)]
    return scan + brute


def _service(ws_dir: str, mod: str = "main", fresh: tuple[str, ...] = ()):
    """Import a service module with its own dir first on sys.path (services share
    module names like `main`; same approach as tools/demo_e2e.py)."""
    for m in ("main",) + fresh:
        sys.modules.pop(m, None)
    p = str(SERVICES / ws_dir)
    while p in sys.path:
        sys.path.remove(p)
    sys.path.insert(0, p)
    return importlib.import_module(mod)


def _docs(store, prefix: str) -> list[dict]:
    return [d for idx in store.indices() if idx.startswith(prefix) for d in store.all_docs(idx)]


def run_chain(skip: frozenset[str] | set[str] = frozenset(), tamper: bool = False) -> dict:
    """Run every stage not in `skip`. `tamper` flips one byte of evidence between
    build and verify (test hook: verification must then fail)."""
    unknown = set(skip) - set(STAGES)
    if unknown:
        raise ValueError(f"unknown stage(s) {sorted(unknown)}; stages are {STAGES}")
    from shared.bus import Bus

    res: dict = {"skipped": sorted(skip), "raw": raw_lines()}
    bus = Bus()
    for ev in res["raw"]:
        bus.produce("raw.events", key=ATTACKER_IP, payload=ev)

    if "normalize" not in skip:
        res["ws2"] = _service("ws2-normalization", fresh=("parsers",)).run(bus)
    if "detect" not in skip:
        ws4 = _service("ws4-detection", fresh=("engine", "scoring"))
        res["ws4"] = ws4.run(bus, ws4.Detector())
    if "triage" not in skip:
        ws5 = _service("ws5-ai", fresh=("classifier", "llm_adapter"))
        res["ws5"] = ws5.run(bus, ws5.AiWorker())
    if "correlate" not in skip:
        ws8 = _service("ws8-correlation", fresh=("correlator", "timeline", "campaigns", "track_state"))
        handler = ws8.make_handler(bus, ws8.make_correlator())
        seen = 0
        for msg in bus.consume("alerts", group="cg-correlate"):
            handler(msg.payload)
            seen += 1
        res["ws8_alerts_seen"] = seen
    store = None
    if "index" not in skip:
        ws3 = _service("ws3-indexer", fresh=("router",))
        store = ws3.make_store()
        res["ws3"] = ws3.run(bus, store)
        res["alerts"] = _docs(store, "alerts-")
        res["incidents"] = [d for d in _docs(store, "incidents-") if d.get("entity_value") == ATTACKER_IP]

    incident = (res.get("incidents") or [None])[0]
    pkg = None
    if "evidence_build" not in skip and store is not None and incident is not None:
        _service("ws3-indexer", mod="triage_api", fresh=("router", "evidence_package", "nis2_template"))
        triage_api = sys.modules["triage_api"]
        # WS-3's own helper behind GET /incidents/{id}/evidence: gathers member
        # alerts, their events and the graph from the store and builds the package.
        pkg, _route_failures = triage_api._build_incident_evidence(
            SimpleNamespace(deps=SimpleNamespace(store=store)), incident)
        res["package"] = pkg
    if pkg is not None and tamper:
        alert_block = next(b for b in pkg["blocks"] if b.get("type") == "alert")
        alert_block["content"]["score"] = (alert_block["content"].get("score") or 0) + 1
    if "evidence_verify" not in skip and pkg is not None:
        import evidence_package
        res["verify_failures"] = evidence_package.verify_evidence_package(pkg)
        res["verified"] = res["verify_failures"] == []
    if "nis2" not in skip and pkg is not None and res.get("verified") is True:
        # Same discipline as POST /incidents/{id}/report: never render from an unverified package.
        import nis2_template
        res["nis2"] = {lang: nis2_template.build_incident_report(pkg, chain_intact=True, lang=lang,
                                                                requested_at=BASE_S + 3600)
                       for lang in ("de", "en")}
    return res


def check(res: dict) -> list[str]:
    """One message per stage whose output is missing or wrong, prefixed `[stage]`."""
    errs: list[str] = []
    n_raw = len(res["raw"])
    ws2 = res.get("ws2") or {}
    if ws2.get("normalized") != n_raw:
        errs.append(f"[normalize] {ws2.get('normalized')} of {n_raw} raw lines normalized")
    ws4 = res.get("ws4") or {}
    if not ws4.get("alerts"):
        errs.append("[detect] WS-4 raised no alert")
    ws5 = res.get("ws5") or {}
    if not ws5.get("analyzed") or ws5["analyzed"] < ws4.get("ai_enqueued", 0):
        errs.append(f"[triage] WS-5 analyzed {ws5.get('analyzed')} of {ws4.get('ai_enqueued')} ai.requests")
    if not res.get("ws8_alerts_seen"):
        errs.append("[correlate] WS-8 consumed no alert")
    tactics = {(a.get("mitre") or {}).get("tactic") for a in res.get("alerts") or []}
    if "ws3" not in res:
        errs.append("[index] WS-3 did not run; nothing reached the store")
    elif not {"TA0006", "TA0007"} <= tactics:
        errs.append(f"[detect] indexed alert tactics {sorted(t for t in tactics if t)}, expected TA0006 and TA0007")
    if "ws3" in res and not res.get("incidents"):
        errs.append(f"[correlate] no incident for {ATTACKER_IP} in the store")
    for inc in res.get("incidents") or []:
        if not {"TA0006", "TA0007"} <= set(inc.get("tactics") or []):
            errs.append(f"[correlate] incident tactics {inc.get('tactics')}, expected TA0006 and TA0007")
    pkg = res.get("package")
    if not pkg or not (pkg.get("chain") or {}).get("block_count"):
        errs.append("[evidence_build] no evidence package")
    elif not any(b.get("type") == "alert" for b in pkg.get("blocks") or []):
        errs.append("[evidence_build] package has no alert blocks")
    if res.get("verified") is not True:
        errs.append(f"[evidence_verify] package not verified: {res.get('verify_failures', 'verify did not run')}")
    drafts = res.get("nis2") or {}
    for lang, marker, chain in (("de", "Meldung", "Hash-Kette: intakt"), ("en", "notification", "Hash chain: intact")):
        body = (drafts.get(lang) or {}).get("body") or ""
        if marker.lower() not in body.lower() or ATTACKER_IP not in body or chain not in body:
            errs.append(f"[nis2] no verified {lang.upper()} incident draft for {ATTACKER_IP}")
    return errs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="fengarde-demo", description="FENGARDE one-minute path (synthetic input, stub AI).")
    parser.add_argument("--evidence-out", type=Path, metavar="FILE",
                        help="also write the incident's evidence package as JSON, for `fengarde-verify FILE`")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # the drafts contain arrows and umlauts
    t0 = time.perf_counter()
    res = run_chain()
    elapsed = time.perf_counter() - t0
    errs = check(res)
    alerts = sorted({(a.get("rule_title"), (a.get("mitre") or {}).get("tactic"), a.get("score"))
                     for a in res.get("alerts") or [] if a.get("rule_id")}, key=str)
    inc = (res.get("incidents") or [{}])[0]
    pkg = res.get("package") or {}
    rule = "=" * 78
    print(rule)
    print("FENGARDE one-minute path  |  INPUT: SYNTHETIC log lines written by this script")
    print("                          |  AI: offline STUB verdicts, no model ran  |  no Docker")
    print(rule)
    print(f"raw          {len(res['raw'])} lines: {SCAN_PORTS} Cisco ASA denies + {SSH_FAILS} sshd failures from {ATTACKER_IP}")
    print(f"  e.g.       {res['raw'][0]['raw']}")
    print(f"  e.g.       {res['raw'][-1]['raw']}")
    print(f"WS-2         normalized {res.get('ws2', {}).get('normalized')} to OCSF, dropped {res.get('ws2', {}).get('dropped')}")
    firings = res.get("ws4", {}).get("alerts")
    print(f"WS-4         {firings} rule firings, deduplicated by deterministic alert_id to {len(alerts)} alerts:")
    for a in alerts:
        print(f"               {a}")
    print(f"WS-5         {res.get('ws5', {}).get('analyzed')} stub triage verdict(s)")
    print(f"WS-8         incident {inc.get('incident_id')} on {inc.get('entity_type')} {inc.get('entity_value')}, "
          f"tactics {inc.get('tactics')}, {inc.get('member_count')} member alerts")
    print(f"evidence     package {pkg.get('package_id')}, {(pkg.get('chain') or {}).get('block_count')} hash-chained blocks, "
          f"verify_evidence_package(): {'PASS (0 failures)' if res.get('verified') else res.get('verify_failures')}")
    for lang in ("de", "en"):
        draft = (res.get("nis2") or {}).get(lang)
        if draft:
            print(rule)
            print(f"NIS2 incident draft ({lang.upper()}), report_id {draft['report_id']}  [DRAFT, synthetic input]")
            print(rule)
            print(draft["body"])
    print(rule)
    if args.evidence_out is not None and res.get("package"):
        args.evidence_out.write_text(json.dumps(res["package"], indent=2, sort_keys=True, ensure_ascii=False) + "\n",
                                     encoding="utf-8")
        print(f"evidence package written to {args.evidence_out}; check it offline with: fengarde-verify {args.evidence_out}")
    if errs:
        print("[FAIL] one-minute path:", *errs, sep="\n  - ")
        return 1
    print(f"[OK] raw lines -> OCSF -> 2 tactics -> incident -> evidence package built and hash-verified -> NIS2 draft DE+EN "
          f"in {elapsed:.1f} s. Synthetic input, stub AI, zero infra.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
