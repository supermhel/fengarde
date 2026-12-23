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


def problems(name: str, workflow: dict) -> list[str]:
    triggers = workflow.get("on", workflow.get(True)) or {}     # YAML 1.1 reads the key `on` as true
    rule = workflow.get("concurrency")
    if "pull_request" not in triggers:
        return [f"{name}: has a concurrency rule but no pull_request trigger"] if rule else []
    if not isinstance(rule, dict):
        return [f"{name}: runs on pull requests without a concurrency rule"]
    found = []
    # the run id is unique, so a run that belongs to no PR is alone in its group
    if rule.get("group") != f"{name}-${{{{ github.event.pull_request.number || github.run_id }}}}":
        found.append(f"{name}: group is {rule.get('group')!r}")
    if rule.get("cancel-in-progress") != CANCEL:
        found.append(f"{name}: cancel-in-progress is {rule.get('cancel-in-progress')!r}")
    return found


def main() -> int:
    files = sorted(WORKFLOWS.glob("*.yml"))
    loaded = {p.stem: yaml.safe_load(p.read_text(encoding="utf-8")) for p in files}
    bad = [line for name, workflow in loaded.items() for line in problems(name, workflow)]
    on_pr = [name for name, workflow in loaded.items() if workflow.get("concurrency")]
    assert "ci" in on_pr, "ci.yml not found among the workflows with the rule"

    # The check can fail: no rule, a group shared by all runs, a rule that would cancel a run on main.
    good = {"on": {"pull_request": None}, "concurrency": dict(loaded["ci"]["concurrency"])}
    assert problems("ci", good) == []
    assert problems("ci", {"on": {"pull_request": None}})
    for key, value in (("group", "ci"), ("group", "ci-${{ github.ref }}"), ("cancel-in-progress", True)):
        assert problems("ci", {**good, "concurrency": {**good["concurrency"], key: value}}), (key, value)
    assert problems("nightly", {"on": {"schedule": []}, "concurrency": good["concurrency"]})

    for line in bad:
        print(f"[FAIL] {line}")
    if bad:
        return 1
    print(f"[OK] ci concurrency: {len(on_pr)} workflows cancel the outdated run of a PR, no other run is cancelled")
    return 0


if __name__ == "__main__":
    sys.exit(main())
