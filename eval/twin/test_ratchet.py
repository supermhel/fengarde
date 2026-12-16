"""Phase 6 ratchet acceptance tests; executable without pytest."""
from __future__ import annotations

import copy
import json
import os
import shutil
import tempfile
import hashlib
from pathlib import Path
import sys

import ratchet
import ratchet_measure
from fingerprint import system_fingerprint


ROOT = Path(__file__).resolve().parents[2]


def _check(label: str, condition: bool, detail: str = "") -> None:
    if not condition:
        raise AssertionError(f"{label}: {detail}")
    print(f"[OK] {label}")


def _report(result):
    return {"status": result.status, "failures": result.failures}


def test_atom_direction_and_masking() -> None:
    base = {
        "scn/demo/mut/volume/a": "fail",
        "scn/demo/mut/volume/b": "pass",
        "scn/demo/base/tpr": 1.0,
        "scn/demo/base/mttd_seconds": 10.0,
        "scn/demo/base/fired_alerts": 5,
    }
    current = copy.deepcopy(base)
    current["scn/demo/mut/volume/a"] = "pass"
    current["scn/demo/mut/volume/b"] = "fail"
    current["scn/demo/base/tpr"] = 0.9
    current["scn/demo/base/mttd_seconds"] = 11.0
    current["scn/demo/base/fired_alerts"] = 3
    out = ratchet.compare(base, current, {"waivers": []}, today="2026-10-14")
    ids = {x.atom for x in out.failures}
    _check("atom masking catches the newly failed variant", "scn/demo/mut/volume/b" in ids)
    _check("higher-is-better regression is named", "scn/demo/base/tpr" in ids)
    _check("lower-is-better regression is named", "scn/demo/base/mttd_seconds" in ids)
    _check("pinned change is named", "scn/demo/base/fired_alerts" in ids)


def test_null_and_improvement() -> None:
    base = {"scn/demo/base/tpr": 1.0, "scn/demo/base/incident_membership_ok": False}
    current = {"scn/demo/base/tpr": None, "scn/demo/base/incident_membership_ok": True}
    out = ratchet.compare(base, current, {"waivers": []}, today="2026-10-14")
    _check("numeric to null is regression", any(x.atom.endswith("/tpr") for x in out.failures))
    _check("improvement is unrecorded", any(x.kind == "IMPROVED-UNRECORDED" for x in out.failures))


def test_waiver_validation() -> None:
    base = {"scn/demo/base/tpr": 1.0}
    current = {"scn/demo/base/tpr": 0.9}
    valid = {"waivers": [{
        "id": "w1", "scope": "scn/demo/base/tpr", "floor": 0.9,
        "opened": "2026-10-01", "expires": "2026-10-30", "owner": "owner",
        "reason": "temporary approved detector migration evidence",
        "evidence": "https://github.com/supermhel/fengarde/issues/1",
    }]}
    out = ratchet.compare(base, current, valid, today="2026-10-14")
    _check("valid waiver clears regression", not out.failures and out.waived == ["scn/demo/base/tpr"])
    expired = copy.deepcopy(valid)
    expired["waivers"][0]["expires"] = "2026-10-13"
    _check("expired waiver fails", bool(ratchet.compare(base, current, expired, today="2026-10-14").failures))


def test_fingerprint_is_stable_and_sensitive() -> None:
    first = system_fingerprint(ROOT)
    second = system_fingerprint(ROOT)
    _check("fingerprint is deterministic", first == second)
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td) / "repo"
        shutil.copytree(ROOT, tmp, ignore=shutil.ignore_patterns(".git", "__pycache__", ".venv"))
        # the ratchet's own code produces no artifact: editing it must NOT go stale
        own = tmp / "eval" / "twin" / "ratchet.py"
        own.write_bytes(own.read_bytes() + b"\n# touched\n")
        _check("ratchet code edit leaves fingerprint unchanged", first == system_fingerprint(tmp))
        # a storyline builder moves every scenario atom (it was outside the first glob list)
        story = tmp / "eval" / "twin" / "storyline_phishing_bec.py"
        story.write_bytes(story.read_bytes() + b"\n# touched\n")
        after_story = system_fingerprint(tmp)
        _check("storyline builder edit changes fingerprint", first != after_story)
        target = tmp / "contracts" / "rules" / "dc_mass_vm_delete.yml"
        target.write_bytes(target.read_bytes() + b"\n")
        _check("rule edit changes fingerprint", after_story != system_fingerprint(tmp))


def test_direction_table_completeness() -> None:
    atoms = {
        "scn/demo/base/tpr": 1.0,
        "scn/demo/mut/volume/a": "pass",
        "lane_a/base/chain_fidelity": 0.6,
        "tech/attack:T1485/cell/demo/step/base": "detected",
        "quality/macro_f1": 0.875,
    }
    _check("all synthetic committed families have explicit directions",
           not ratchet.unmatched_direction_atoms(atoms))
    _check("unknown families default to pinned",
           ratchet.direction_for("future/family/atom") == "pinned")


def _causal_section(verdict: str = "pass", gradable: int = 61, precision: float = 1.0) -> dict:
    """A minimal ``scenario_matrix`` ``causal_links`` section (the shape ``report.causal_links_pooled`` emits)."""
    return {
        "scenarios": {"s_keyed": {"status": "graded", "baseline": {
            "n_gradable": gradable, "precision": {"value": precision}, "recall": {"value": 1.0}}},
            "s_plain": {"status": "no_keys"}},
        "pooled": {
            "gate": {"verdict": verdict, "max_storyline_share": 0.13, "pooled": {
                "n_gradable": gradable, "precision": {"value": precision}, "recall": {"value": 1.0},
                "direction_accuracy": {"value": 1.0},
                "per_basis": {"process_tree": {"gradable": 40}, "network_flow": {"gradable": 21}},
                "per_storyline_gradable": {"s_keyed": gradable, "s_zero": 0}},
                "key_shuffle": {"metrics": {"precision": {"shuffled": 0.125}, "recall": {"shuffled": 0.0984}}}},
            "key_shuffle_sweep": {"collapsed": 19, "worst_precision": 0.2745, "worst_recall": 0.2295},
            "controls": {"key_drop_ok": True, "key_collide_ok": True}}}


def test_causal_observed_atoms() -> None:
    """ADR-012 W3c: the ``observed``-scope pass is ratcheted under ``causal/observed/`` next to the asserted one."""
    sec = _causal_section()
    sec["pooled"]["trust"] = {"scope_verified": True}
    obs = _causal_section()
    obs["pooled"]["trust"] = {"scope_verified": True}
    obs["pooled"]["controls"]["key_forge_ok"] = True
    sec["observed"] = {**obs, "negative_controls": {"ok": True}}
    atoms = ratchet_measure.atoms_from_causal_links(sec)
    _check("observed atoms sit beside, not instead of, the asserted ones",
           atoms["causal/gate_pass"] is True and atoms["causal/observed/gate_pass"] is True
           and atoms["causal/observed/gradable"] == 61 and atoms["causal/observed/scn/s_keyed/gradable"] == 61)
    _check("observed-only atoms: key_forge_ok, negatives_ok and scope_verified exist at observed scope",
           atoms["causal/observed/controls/key_forge_ok"] is True and atoms["causal/observed/negatives_ok"] is True
           and atoms["causal/observed/scope_verified"] is True and "causal/controls/key_forge_ok" not in atoms)
    _check("every observed atom has an explicit direction", not ratchet.unmatched_direction_atoms(atoms),
           str(ratchet.unmatched_direction_atoms(atoms)))
    bad = copy.deepcopy(sec)
    bad["observed"]["pooled"]["trust"]["scope_verified"] = False
    bad["observed"]["pooled"]["controls"]["key_forge_ok"] = False
    bad["observed"]["negative_controls"]["ok"] = False
    out = ratchet.compare(atoms, ratchet_measure.atoms_from_causal_links(bad), {"waivers": []}, today="2026-11-30")
    ids = {f.atom for f in out.failures if f.kind == "REGRESSED"}
    _check("an observed scope that stops being verified, a failing key_forge and failing negatives are regressions",
           {"causal/observed/scope_verified", "causal/observed/controls/key_forge_ok",
            "causal/observed/negatives_ok"} <= ids, str(sorted(ids)))


def test_causal_links_atoms() -> None:
    """ADR-012 W3b: the pooled causal-link gate is ratcheted (directions explicit, regressions named)."""
    atoms = ratchet_measure.atoms_from_causal_links(_causal_section())
    _check("causal atoms: every atom has an explicit direction (no silent pinning)",
           atoms and not ratchet.unmatched_direction_atoms(atoms), str(ratchet.unmatched_direction_atoms(atoms)))
    _check("causal atoms: gate_pass is True only for the verdict pass",
           atoms["causal/gate_pass"] is True
           and ratchet_measure.atoms_from_causal_links(_causal_section("insufficient_n"))["causal/gate_pass"] is False
           and ratchet_measure.atoms_from_causal_links(_causal_section("fail"))["causal/gate_pass"] is False)
    _check("causal atoms: only contributing storylines count, no_keys storylines carry no scn atom",
           atoms["causal/storylines_contributing"] == 1 and "causal/scn/s_plain/gradable" not in atoms
           and atoms["causal/basis/process_tree/gradable"] == 40)
    for atom, want in (("causal/gate_pass", "higher"), ("causal/gradable", "higher"),
                       ("causal/max_storyline_share", "lower"), ("causal/key_shuffle/precision", "lower"),
                       ("causal/key_shuffle_sweep/collapsed_n", "higher"),
                       ("causal/key_shuffle_sweep/worst_precision", "lower"),
                       ("causal/controls/key_drop_ok", "higher")):
        _check(f"causal direction {atom} is {want}", ratchet.direction_for(atom) == want)
    worse = ratchet_measure.atoms_from_causal_links(_causal_section("insufficient_n", gradable=39, precision=0.9))
    out = ratchet.compare(atoms, worse, {"waivers": []}, today="2026-11-26")
    ids = {f.atom for f in out.failures if f.kind == "REGRESSED"}
    _check("a gate that stops passing, fewer gradable links and lower precision are all named regressions",
           {"causal/gate_pass", "causal/gradable", "causal/precision"} <= ids, str(sorted(ids)))
    _check("an unchanged section is green", ratchet.compare(atoms, dict(atoms), {"waivers": []},
                                                            today="2026-11-26").status == "GREEN")


def test_causal_order_atoms() -> None:
    """B3: the ADR-012 s.3 order controls are ratcheted; a control that stops collapsing is a named regression."""
    sec = _causal_section()
    sec["pooled"]["controls"].update({"mirror_ok": True, "swap_ok": True, "shift_1h_ok": True})
    sec["pooled"]["order_controls"] = {
        "direction_accuracy": {"baseline": {"value": 1.0}, "mirror": {"value": 0.0}, "swap": {"value": 0.7368},
                               "shift_1h": {"value": 1.0}},
        "conflict": {"baseline": 0, "mirror": 40, "swap": 11, "shift_1h": 0}}
    atoms = ratchet_measure.atoms_from_causal_links(sec)
    _check("order atoms exist with explicit directions",
           atoms["causal/controls/mirror_ok"] is True and atoms["causal/order/mirror/direction_accuracy"] == 0.0
           and atoms["causal/order/swap/conflict"] == 11 and not ratchet.unmatched_direction_atoms(atoms),
           str(ratchet.unmatched_direction_atoms(atoms)))
    _check("a section without order controls carries no order atoms (old artifacts stay measurable)",
           not any("/order/" in a or a.endswith(("mirror_ok", "swap_ok", "shift_1h_ok"))
                   for a in ratchet_measure.atoms_from_causal_links(_causal_section())))
    weak = copy.deepcopy(sec)  # what a ws8 that stopped reading time would produce
    weak["pooled"]["controls"].update({"mirror_ok": False, "swap_ok": False})
    weak["pooled"]["order_controls"]["direction_accuracy"]["mirror"]["value"] = 0.6557
    weak["pooled"]["order_controls"]["conflict"].update({"mirror": 0, "swap": 0})
    out = ratchet.compare(atoms, ratchet_measure.atoms_from_causal_links(weak), {"waivers": []}, today="2026-12-01")
    ids = {f.atom for f in out.failures if f.kind == "REGRESSED"}
    _check("a mirror that no longer collapses direction and conflicts that no longer appear are regressions",
           {"causal/controls/mirror_ok", "causal/controls/swap_ok", "causal/order/mirror/direction_accuracy",
            "causal/order/mirror/conflict", "causal/order/swap/conflict"} <= ids, str(sorted(ids)))
    moved = copy.deepcopy(sec)
    moved["pooled"]["order_controls"]["direction_accuracy"]["shift_1h"]["value"] = 0.9
    ids2 = {f.atom for f in ratchet.compare(atoms, ratchet_measure.atoms_from_causal_links(moved), {"waivers": []},
                                            today="2026-12-01").failures if f.kind == "REGRESSED"}
    _check("a shift_1h that moves direction accuracy is a regression", "causal/order/shift_1h/direction_accuracy" in ids2,
           str(sorted(ids2)))


def test_technique_mapping_controls() -> None:
    oracle = {"detection_points": {
        "step": {"expected_rules": [{"rule_id": "r1"}, {"rule_id": "r2"}]},
        "gap": {"expected_rules": [], "gap": {"no_rule_exists": True, "attack_technique": "T9999"}},
    }}
    rows = [{"axis": "volume", "variant": "thin", "applicable": True,
             "steps_lost": [], "tactic_lost": [], "expected_rule_lost_steps": [],
             "fired_pairs": [["step", "r1"], ["step", "r2"]]},
            {"axis": "loss", "variant": "drop_step", "applicable": True,
             "steps_lost": ["step"], "tactic_lost": ["step"],
             "expected_rule_lost_steps": ["step"], "fired_pairs": []}]
    catalogue = {"r1": {"framework": "attack", "technique": "T1", "stem": "r1"},
                 "r2": {"framework": "attack", "technique": "T2", "stem": "r2"}}
    cells = ratchet_measure.technique_cells("demo", oracle, {"tpr": 1.0,
        "tactic_covered_steps": ["step"], "fired_pairs": [["step", "r1"], ["step", "r2"]]}, rows, catalogue)
    _check("multi-rule step credits both techniques", all(
        cells[f"tech/attack:T{n}/cell/demo/step/base/expected_rule_fired"] is True for n in (1, 2)))
    _check("drop own step is excluded", not any("drop_step" in k for k in cells))
    _check("gap creates a gap cell", cells["tech/attack:T9999/cell/demo/gap/base"] == "gap")


def test_refresh_lower_accepts_a_reviewed_regression() -> None:
    """--lower is the reviewed way to accept a drop (2026-10-14: it covered pinned atoms only, so a
    ranked regression such as a longer mttd could not be recorded at all); it must equal the
    measurement, so it can never pre-approve a further drop."""
    import argparse
    import tempfile
    saved = (ratchet.BASELINE_PATH, ratchet.HISTORY_PATH, ratchet.WAIVERS_PATH, ratchet._measure)
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        ratchet.BASELINE_PATH = tmp / "baseline.json"
        ratchet.HISTORY_PATH = tmp / "history.jsonl"
        ratchet.WAIVERS_PATH = tmp / "waivers.json"
        ratchet._write_json(ratchet.BASELINE_PATH, ratchet._baseline_doc({"scn/demo/base/mttd_seconds": 60.0}, "fp"))
        ratchet._measure = lambda: ({"scn/demo/base/mttd_seconds": 90.0}, [], {"system_fingerprint": "fp"})
        evidence = "eval/twin/test_ratchet.py"   # repo-relative, as --evidence requires
        try:
            def refresh(lower):
                return ratchet.cmd_refresh(argparse.Namespace(
                    reason="reviewed drop recorded by the control test", init=False, scope=None,
                    retire=None, lower=lower, evidence=evidence))
            _check("a ranked regression without --lower is refused", refresh(None) == 1)
            _check("--lower below the measurement is refused", refresh(["scn/demo/base/mttd_seconds=120"]) == 1)
            _check("--lower at the measurement records the regression",
                   refresh(["scn/demo/base/mttd_seconds=90.0"]) == 0
                   and ratchet._load_json(ratchet.BASELINE_PATH)["atoms"]["scn/demo/base/mttd_seconds"] == 90.0)
        finally:
            ratchet.BASELINE_PATH, ratchet.HISTORY_PATH, ratchet.WAIVERS_PATH, ratchet._measure = saved


def test_trend_is_advisory() -> None:
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "trend.jsonl"
        path.write_text("# seed\n" + json.dumps({"_schema": "layer-c-trend-v1", "producer": "stub",
            "comparable": True, "system_fingerprint": "x", "ratchet_snapshot": {"pooled": 1}}) + "\n" +
            json.dumps({"_schema": "layer-c-trend-v1", "producer": "stub", "comparable": True,
            "system_fingerprint": "x", "ratchet_snapshot": {"pooled": 0}}) + "\n", encoding="utf-8")
        rc = ratchet.trend_diff(path, summary_path=None)
        _check("trend diff remains advisory", rc == 0)


def test_guard_controls() -> None:
    base = {"schema": "fengarde-scenario-ratchet-v1", "seed": 7,
            "atoms": {"scn/demo/base/tpr": 1.0}, "retired": []}
    lowered = {**base, "atoms": {"scn/demo/base/tpr": 0.9}}
    _check("guard rejects an unexplained lower", bool(ratchet.guard_compare(
        base, lowered, [], [], {"waivers": []}, today="2026-10-14")))
    waiver = {"waivers": [{
        "id": "w1", "scope": "scn/demo/base/tpr", "floor": 0.9,
        "opened": "2026-10-01", "expires": "2026-10-30", "owner": "owner",
        "reason": "temporary approved detector migration evidence",
        "evidence": "https://github.com/supermhel/fengarde/issues/1",
    }]}
    _check("guard accepts an unexpired waiver", not ratchet.guard_compare(
        base, lowered, [], [], waiver, today="2026-10-14"))
    history = [{"kind": "refresh", "lowered": [{"atom": "scn/demo/base/tpr",
        "reason": "documented change with evidence for review", "evidence": "https://github.com/supermhel/fengarde/issues/2"}]}]
    _check("guard accepts an evidenced lowered entry", not ratchet.guard_compare(
        base, lowered, [], history, {"waivers": []}, today="2026-10-14"))
    _check("guard rejects a truncated history", any("history" in item for item in ratchet.guard_compare(
        base, base, [{"kind": "old"}], [], {"waivers": []}, today="2026-10-14")))
    _check("guard rejects a deleted baseline atom", bool(ratchet.guard_compare(
        base, {**base, "atoms": {}}, [], [], {"waivers": []}, today="2026-10-14")))
    _check("guard accepts an introducing baseline", not ratchet.guard_compare(
        None, lowered, [], [], {"waivers": []}, today="2026-10-14"))


def test_weakened_rule_mutation_proof() -> None:
    """The stock slice is the proof baseline; the temp tree must turn RED."""
    # These imports are deliberately inside the live proof: the stdlib ratchet
    # guard remains usable without importing the production detector cascade.
    sys.path[:0] = [str(ROOT / "eval" / "adversarial"), str(ROOT / "services")]
    import layer_a
    import mutate_generic
    import report
    import scenario_registry as registry

    rules = ROOT / "contracts" / "rules"
    def tree_hash(path: Path) -> str:
        h = hashlib.sha256()
        for item in sorted(path.glob("*.yml")):
            h.update(item.name.encode())
            h.update(item.read_bytes())
        return h.hexdigest()

    before = tree_hash(rules)
    sdef = registry.get("infra_takeover")
    payloads = sdef.build(7)[0]
    mutated, changed = mutate_generic.apply(payloads, "volume", "thin_25pct", seed=7, sdef=sdef)
    def source(_seed):
        return mutated, {}, {}, None

    stock_base = registry.grade(sdef, 7)
    stock_mut = registry.grade(sdef, 7, payload_source=source, strict=False)
    stock_base["fired_pairs"] = [[a.get("step"), a.get("rule_id")] for a in stock_base.get("fired", [])]
    stock_row = layer_a.cmp_result("volume", "thin_25pct", stock_base, stock_mut)
    stock_row["applicable"] = True
    _check("stock mutation proof control is applicable", changed > 0 and stock_row["pass"] is True)

    with tempfile.TemporaryDirectory() as td:
        temp_rules = Path(td) / "rules"
        shutil.copytree(rules, temp_rules)
        for filename in ("dc_mass_vm_delete.yml", "dc_mass_vm_delete_by_source.yml"):
            path = temp_rules / filename
            path.write_text(path.read_text(encoding="utf-8").replace("threshold: 5", "threshold: 7"), encoding="utf-8")
        original_rules_dir = report._WS4_MOD.RULES_DIR
        report._WS4_MOD.RULES_DIR = temp_rules
        try:
            weak_base = registry.grade(sdef, 7)
            weak_mut = registry.grade(sdef, 7, payload_source=source, strict=False)
            weak_base["fired_pairs"] = [[a.get("step"), a.get("rule_id")] for a in weak_base.get("fired", [])]
            weak_row = layer_a.cmp_result("volume", "thin_25pct", weak_base, weak_mut)
            weak_row["applicable"] = True
            oracle = registry.load_oracle(sdef)
            catalogue = ratchet_measure._rule_catalogue()
            base_cells = ratchet_measure.technique_cells(
                sdef.name, oracle, stock_base, [stock_row], catalogue)
            weak_cells = ratchet_measure.technique_cells(
                sdef.name, oracle, weak_base, [weak_row], catalogue)
            named = "scn/infra_takeover/mut/volume/thin_25pct"
            tech = "tech/attack:T1485/cell/infra_takeover/mass_vm_delete/volume/thin_25pct"
            _check("weakened base TPR remains 1.0", weak_base.get("tpr") == 1.0)
            _check("weakened base pinned fired_alerts changes explicitly",
                   stock_base.get("fired_alerts") == 5 and weak_base.get("fired_alerts") == 3)
            _check("weakened mutation is RED", weak_row["pass"] is False and "mass_vm_delete" in weak_row["steps_lost"])
            _check("named scenario atom is represented", named.endswith("thin_25pct"))
            weakened_atoms = ratchet.compare(
                {named: "pass", tech: "retained"},
                {named: "fail", tech: "lost"}, {"waivers": []}, today="2026-10-14")
            _check("ratchet names weakened scenario and technique atoms",
                   {named, tech} <= {finding.atom for finding in weakened_atoms.failures})
            _check("named technique atom detects the weakened rule",
                   base_cells.get(tech) == "retained" and weak_cells.get(tech) == "lost")
        finally:
            report._WS4_MOD.RULES_DIR = original_rules_dir
    _check("weakened-rule proof leaves contracts/rules unchanged", before == tree_hash(rules))


def test_input_manifest_matches_the_fingerprint_inputs() -> None:
    from fingerprint import fingerprint_files, input_digests
    digests = input_digests(ROOT)
    _check("manifest covers exactly the fingerprinted files",
           sorted(digests) == [p.relative_to(ROOT).as_posix() for p in fingerprint_files(ROOT)])
    _check("manifest is deterministic", digests == input_digests(ROOT))


def test_stamp_status_names_what_changed() -> None:
    block = {"system_fingerprint": "old", "refreshed_at": "2026-12-03", "refreshed_on": "abc",
             "inputs": {"a.py": "1", "b.py": "2", "gone.py": "3"}}
    st = ratchet.stamp_status(block, "new", {"a.py": "1", "b.py": "9", "c.py": "4"})
    _check("PLANTED stale stamp is detected", st["status"] == "stale", str(st))
    _check("stale stamp names modified, added and removed inputs",
           st["changed"] == {"added": ["c.py"], "removed": ["gone.py"], "modified": ["b.py"]}, str(st["changed"]))
    _check("a matching stamp is current", ratchet.stamp_status(block, "old", {})["status"] == "current")
    legacy = ratchet.stamp_status({"system_fingerprint": "old"}, "new", {"a.py": "1"})
    _check("PLANTED stale legacy stamp (no manifest) is detected, files unknown",
           legacy["status"] == "stale" and legacy["changed"] is None, str(legacy))
    _check("a baseline with no stamp at all is stale", ratchet.stamp_status(None, "new", {})["status"] == "stale")


def _with_tmp_ratchet(fn) -> None:
    """Run fn(tmp) with the ratchet's files, measurement, manifest and git redirected to a temp dir."""
    names = ("BASELINE_PATH", "HISTORY_PATH", "WAIVERS_PATH", "REPORT_PATH", "_measure", "_input_digests",
             "_git_out", "stamp_status")
    saved = {n: getattr(ratchet, n) for n in names}
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        ratchet.BASELINE_PATH = tmp / "baseline.json"
        ratchet.HISTORY_PATH = tmp / "history.jsonl"
        ratchet.WAIVERS_PATH = tmp / "waivers.json"
        ratchet.REPORT_PATH = tmp / "report.json"
        ratchet._git_out = lambda *a: None
        try:
            fn(tmp)
        finally:
            for n, v in saved.items():
                setattr(ratchet, n, v)


def _run(argv: list[str]) -> tuple[int, str]:
    import contextlib
    import io
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        rc = ratchet.main(argv)
    return rc, buf.getvalue()


def test_check_never_hides_a_stale_stamp() -> None:
    atoms = {"scn/demo/base/tpr": 1.0}

    def body(tmp: Path) -> None:
        ratchet._input_digests = lambda: {"a.py": "1", "b.py": "2"}
        old_stamp = {"refreshed_at": "2026-12-03", "refreshed_on": "abc", "inputs": {"a.py": "1", "b.py": "1"}}
        ratchet._write_json(ratchet.BASELINE_PATH, ratchet._baseline_doc(atoms, "fp-old", stamp=old_stamp))
        ratchet._measure = lambda: (dict(atoms), [], {"system_fingerprint": "fp-new"})
        rc, out = _run(["check"])
        _check("PLANTED stale stamp: check prints [STALE-STAMP] and names the changed input",
               "[STALE-STAMP]" in out and "b.py" in out and "::warning title=Ratchet stamp stale::" in out, out)
        _check("a stale stamp alone keeps check green (equal atoms decide)", rc == 0, out)
        report = ratchet._load_json(ratchet.REPORT_PATH)
        _check("report records the stale stamp and the changed files",
               report["stamp"]["status"] == "stale" and report["stamp"]["changed"]["modified"] == ["b.py"],
               str(report.get("stamp")))
        ratchet._git_out = lambda *a: "1a2b3c4 feat: change b" if a[0] == "log" else None
        rc, out = _run(["check"])
        _check("with git history, check names the commit the stamp went stale at",
               "stale since 1a2b3c4 feat: change b" in out, out)
        ratchet._git_out = lambda *a: None
        ratchet._measure = lambda: (dict(atoms), [], {"system_fingerprint": "fp-old"})
        rc, out = _run(["check"])
        _check("a current stamp prints [OK] ratchet stamp current, no STALE line",
               rc == 0 and "[OK] ratchet stamp current" in out and "STALE" not in out, out)
        # the mutant this test exists for: a check that skips the stamp comparison stays silent
        ratchet._measure = lambda: (dict(atoms), [], {"system_fingerprint": "fp-new"})
        real = ratchet.stamp_status
        ratchet.stamp_status = lambda block, fp, inputs: {**real(block, fp, inputs), "status": "current"}
        _, out = _run(["check"])
        ratchet.stamp_status = real
        _check("MUTANT that ignores the stamp prints no STALE line (the planted case above has teeth)",
               "[STALE-STAMP]" not in out, out)
    _with_tmp_ratchet(body)


def test_restamp_moves_only_the_stamp() -> None:
    atoms = {"scn/demo/base/tpr": 1.0}
    reason = "re-stamp after a services-only change, atoms equal"

    def body(tmp: Path) -> None:
        ratchet._input_digests = lambda: {"a.py": "2"}
        ratchet._write_json(ratchet.BASELINE_PATH, ratchet._baseline_doc(atoms, "fp-old"))
        ratchet._measure = lambda: ({"scn/demo/base/tpr": 0.5}, [], {"system_fingerprint": "fp-new"})
        rc, out = _run(["refresh", "--restamp", "--reason", reason])
        _check("restamp refuses while an atom differs", rc == 1 and "--restamp needs every atom equal" in out, out)
        ratchet._measure = lambda: (dict(atoms), [], {"system_fingerprint": "fp-new"})
        rc, out = _run(["refresh", "--restamp", "--reason", "short"])
        _check("restamp needs a >=20 character reason", rc == 1, out)
        before = ratchet._load_json(ratchet.BASELINE_PATH)
        rc, out = _run(["refresh", "--restamp", "--reason", reason])
        after = ratchet._load_json(ratchet.BASELINE_PATH)
        hist = ratchet._load_history(ratchet.HISTORY_PATH)
        _check("restamp writes the new stamp with date and manifest, atoms untouched",
               rc == 0 and after["atoms"] == before["atoms"] and after["fingerprint"]["system_fingerprint"] == "fp-new"
               and after["fingerprint"]["inputs"] == {"a.py": "2"} and bool(after["fingerprint"]["refreshed_at"]),
               out)
        _check("restamp appends a history entry naming the old stamp",
               hist[-1]["kind"] == "restamp" and hist[-1]["previous_fingerprint"] == "fp-old", str(hist))
        _check("the guard accepts the restamp (history appended)",
               not ratchet.guard_compare(before, after, [], hist, {"waivers": []}, today="2026-12-08"))
        _check("PLANTED stamp edit with no history entry is rejected by the guard",
               any("stamp changed" in p for p in ratchet.guard_compare(before, after, hist, hist, {"waivers": []},
                                                                       today="2026-12-08")))
        rc, out = _run(["refresh", "--restamp", "--reason", reason])
        _check("restamp on a current stamp is a no-op", rc == 0 and "already current" in out, out)
    _with_tmp_ratchet(body)


def test_restamp_refusals_and_forged_history() -> None:
    """Review of #297, findings 2-4: restamp refuses --retire/--lower and an open waived regression; the guard
    rejects a stamp edit backed only by a hand-written history line, or by none for the other stamp fields."""
    import datetime as _dt
    atoms = {"scn/demo/base/tpr": 1.0}
    reason = "re-stamp after a services-only change, atoms equal"

    def body(tmp: Path) -> None:
        ratchet._input_digests = lambda: {"a.py": "2"}
        ratchet._write_json(ratchet.BASELINE_PATH, ratchet._baseline_doc(atoms, "fp-old"))
        ratchet._measure = lambda: (dict(atoms), [], {"system_fingerprint": "fp-new"})
        for extra in (["--retire", "scn/demo"], ["--lower", "scn/demo/base/tpr=1.0"]):
            rc, out = _run(["refresh", "--restamp", "--reason", reason, *extra])
            _check(f"restamp refuses {extra[0]}", rc == 1 and "changes only the stamp" in out, out)
        today = _dt.date.fromisoformat(ratchet._today())
        ratchet._write_json(ratchet.WAIVERS_PATH, {"waivers": [{
            "id": "w1", "scope": "scn/demo/base/tpr", "floor": 0.4,
            "opened": (today - _dt.timedelta(days=1)).isoformat(),
            "expires": (today + _dt.timedelta(days=10)).isoformat(), "owner": "owner",
            "reason": "temporary approved detector migration evidence",
            "evidence": "https://github.com/supermhel/fengarde/issues/1"}]})
        ratchet._measure = lambda: ({"scn/demo/base/tpr": 0.5}, [], {"system_fingerprint": "fp-new"})
        rc, _ = _run(["check"])
        _check("setup: the waived regression keeps check green", rc == 0)
        before = ratchet._load_json(ratchet.BASELINE_PATH)
        rc, out = _run(["refresh", "--restamp", "--reason", reason])
        _check("PLANTED: restamp refuses while a waived regression is open (atom not equal to the measurement)",
               rc == 1 and "open waived regression" in out
               and ratchet._load_json(ratchet.BASELINE_PATH) == before, out)

    _with_tmp_ratchet(body)

    base = ratchet._baseline_doc(atoms, "fp-old")
    head = ratchet._baseline_doc(atoms, "fp-new", stamp={"refreshed_at": "2026-12-08", "inputs": {"a.py": "2"}})
    hist0 = [{"kind": "init", "reason": "first measurement after the full gate", "fingerprint": "fp-old"}]
    waivers: dict[str, list[dict]] = {"waivers": []}
    def stamp_problems(head_doc: dict, head_hist: list[dict]) -> list[str]:
        return [p for p in ratchet.guard_compare(base, head_doc, hist0, head_hist, waivers, today="2026-12-08")
                if "stamp changed" in p]
    good = {"kind": "restamp", "reason": reason, "fingerprint": "fp-new"}
    _check("the guard accepts a stamp change backed by a real restamp entry", not stamp_problems(head, hist0 + [good]))
    _check("PLANTED forged history line {kind: anything, reason: ''} is rejected by the guard",
           bool(stamp_problems(head, hist0 + [{"kind": "anything", "reason": ""}])))
    _check("PLANTED restamp entry with a short reason is rejected",
           bool(stamp_problems(head, hist0 + [{**good, "reason": "x"}])))
    _check("PLANTED restamp entry naming another stamp is rejected",
           bool(stamp_problems(head, hist0 + [{**good, "fingerprint": "fp-other"}])))
    _check("an old entry already on the base does not justify a new stamp",
           bool(stamp_problems(head, hist0 + [])))
    for field, value in (("inputs", {"a.py": "forged"}), ("refreshed_at", "2099-01-01"), ("refreshed_on", "f00")):
        edited = copy.deepcopy(base)
        edited["fingerprint"][field] = value
        _check(f"PLANTED hand-edit of fingerprint.{field} with no history entry is rejected",
               bool(stamp_problems(edited, hist0)))


def main() -> int:
    tests = [
        test_input_manifest_matches_the_fingerprint_inputs, test_stamp_status_names_what_changed,
        test_check_never_hides_a_stale_stamp, test_restamp_moves_only_the_stamp,
        test_restamp_refusals_and_forged_history,
        test_atom_direction_and_masking, test_null_and_improvement, test_waiver_validation,
        test_fingerprint_is_stable_and_sensitive, test_direction_table_completeness,
        test_causal_links_atoms, test_causal_observed_atoms, test_causal_order_atoms, test_technique_mapping_controls,
        test_trend_is_advisory,
        test_guard_controls, test_refresh_lower_accepts_a_reviewed_regression,
        test_weakened_rule_mutation_proof,
    ]
    for test in tests:
        test()
    print(f"[OK] {len(tests)} ratchet acceptance controls")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
