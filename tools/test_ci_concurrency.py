"""Every workflow that runs on pull requests cancels the outdated run of the same PR, and nothing else.

A push to a PR makes the run for its previous commit worthless, but that run keeps its runners and holds up
the queue. Runs on main, on a schedule, by hand and for a release must never be cancelled or queued behind
each other: they are the record for a commit.
"""
from __future__ import annotations

import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOWS = ROOT / ".github" / "workflows"
CANCEL = "${{ github.event_name == 'pull_request' }}"
# The one job that has to wait for its own earlier runs: Pages refuses a second deployment while one is running. It runs
# on main only and never cancels a running deployment. One that still waits is replaced by whichever arrives later; that
# this is never an older commit is the work of the build job's last step (tools/test_check_console_build.py).
SERIAL_JOBS = {("pages", "deploy"): {"group": "pages-deploy", "cancel-in-progress": False}}


def problems(name: str, workflow: dict) -> list[str]:
    triggers = workflow.get("on", workflow.get(True)) or {}     # YAML 1.1 reads the key `on` as true
    rule = workflow.get("concurrency")
    # a rule on one job would apply to its runs on main as well
    found = [f"{name}: job {job} has its own concurrency rule"
             for job, spec in (workflow.get("jobs") or {}).items()
             if "concurrency" in spec and spec["concurrency"] != SERIAL_JOBS.get((name, job))]
    if "pull_request_target" in triggers:
        found.append(f"{name}: pull_request_target is not covered by the rule")
    if "pull_request" not in triggers:
        return found + ([f"{name}: has a concurrency rule but no pull_request trigger"] if rule else [])
    if not isinstance(rule, dict):
        return found + [f"{name}: runs on pull requests without a concurrency rule"]
    # the run id is unique, so a run that belongs to no PR is alone in its group
    if rule.get("group") != f"{name}-${{{{ github.event.pull_request.number || github.run_id }}}}":
        found.append(f"{name}: group is {rule.get('group')!r}")
    if rule.get("cancel-in-progress") != CANCEL:
        found.append(f"{name}: cancel-in-progress is {rule.get('cancel-in-progress')!r}")
    if extra := rule.keys() - {"group", "cancel-in-progress"}:
        found.append(f"{name}: unexpected keys in the rule: {sorted(extra)}")
    return found


def main() -> int:
    files = sorted([*WORKFLOWS.glob("*.yml"), *WORKFLOWS.glob("*.yaml")])
    loaded = {p.stem: yaml.safe_load(p.read_text(encoding="utf-8")) for p in files}
    bad = [line for name, workflow in loaded.items() for line in problems(name, workflow)]
    on_pr = [name for name, workflow in loaded.items() if workflow.get("concurrency")]
    assert "ci" in loaded, "ci.yml not found"

    # The check can fail: no rule, a group shared by all runs, a rule that would cancel a run on main.
    group = "ci-${{ github.event.pull_request.number || github.run_id }}"
    rule: dict[str, object] = {"group": group, "cancel-in-progress": CANCEL}
    good = {"on": {"pull_request": None}, "concurrency": rule}
    assert problems("ci", good) == []
    assert problems("ci", {"on": {"pull_request": None}})
    for key, value in (("group", "ci"), ("group", "ci-${{ github.ref }}"), ("cancel-in-progress", True), ("queue", "max")):
        assert problems("ci", {**good, "concurrency": {**rule, key: value}}), (key, value)
    assert problems("nightly", {"on": {"schedule": []}, "concurrency": rule})
    assert problems("ci", {**good, "jobs": {"full-gate": {"concurrency": "main"}}})
    assert problems("ci", {"on": {"pull_request_target": None}})
    serial = SERIAL_JOBS[("pages", "deploy")]
    assert problems("ci", {**good, "jobs": {"deploy": {"concurrency": serial}}})        # allowed in pages.yml only
    assert problems("nightly", {"on": {}, "jobs": {"deploy": {"concurrency": serial}}})

    for line in bad:
        print(f"[FAIL] {line}")
    if bad:
        return 1
    print(f"[OK] ci concurrency: {len(on_pr)} workflows cancel the outdated run of a PR, no other run is cancelled")
    return 0


if __name__ == "__main__":
    sys.exit(main())
