"""Issue forms and TESTING.md stay valid (roadmap R4).

GitHub silently drops an issue form it cannot parse, so a broken template looks
fine in review and simply vanishes from the "New issue" page. This checks the
forms against the parts of GitHub's issue-form schema we use, and that
TESTING.md's local links resolve and its template links name real forms.

    python tools/test_issue_templates.py
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
TEMPLATES = ROOT / ".github" / "ISSUE_TEMPLATE"
REQUIRED_FORMS = {"run_report.yml", "install_problem.yml", "demo_feedback.yml",
                  "detection_feedback.yml", "evaluation_finding.yml"}
BODY_TYPES = {"markdown", "textarea", "input", "dropdown", "checkboxes"}
ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def check_form(path: Path) -> list[str]:
    errs: list[str] = []
    where = path.name
    try:
        form = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as exc:
        return [f"{where}: not valid YAML: {exc}"]
    if not isinstance(form, dict):
        return [f"{where}: top level must be a mapping"]
    for key in ("name", "description", "body"):
        if not form.get(key):
            errs.append(f"{where}: missing top-level {key!r}")
    labels = form.get("labels", [])
    if not isinstance(labels, list) or not all(isinstance(lb, str) and lb for lb in labels):
        errs.append(f"{where}: labels must be a list of non-empty strings")
    body = form.get("body") or []
    if not isinstance(body, list):
        return errs + [f"{where}: body must be a list"]
    ids, labels_seen, inputs = set(), set(), 0
    for i, item in enumerate(body):
        tag = f"{where} body[{i}]"
        if not isinstance(item, dict):
            errs.append(f"{tag}: must be a mapping")
            continue
        kind = item.get("type")
        if kind not in BODY_TYPES:
            errs.append(f"{tag}: unknown type {kind!r}")
            continue
        attrs = item.get("attributes") or {}
        if kind == "markdown":
            if not attrs.get("value"):
                errs.append(f"{tag}: markdown needs attributes.value")
            continue
        inputs += 1
        fid = item.get("id")
        if not isinstance(fid, str) or not ID_RE.match(fid):
            errs.append(f"{tag}: id {fid!r} must be letters, digits, - or _")
        elif fid in ids:
            errs.append(f"{tag}: duplicate id {fid!r}")
        ids.add(fid)
        label = attrs.get("label")
        if not label:
            errs.append(f"{tag}: needs attributes.label")
        elif label in labels_seen:
            errs.append(f"{tag}: duplicate label {label!r}")
        labels_seen.add(label)
        if kind == "dropdown":
            opts = attrs.get("options")
            if not isinstance(opts, list) or not opts:
                errs.append(f"{tag}: dropdown needs a non-empty options list")
            elif len(set(map(str, opts))) != len(opts):
                errs.append(f"{tag}: dropdown options must be unique")
            elif any(str(o).strip().lower() == "none" for o in opts):
                errs.append(f"{tag}: 'None' is reserved by GitHub for dropdowns")
        validations = item.get("validations")
        if validations is not None and not isinstance(validations.get("required"), bool):
            errs.append(f"{tag}: validations.required must be true or false")
    if inputs == 0:
        errs.append(f"{where}: needs at least one non-markdown field")
    return errs


def check_config(path: Path) -> list[str]:
    cfg = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    errs = []
    if not isinstance(cfg.get("blank_issues_enabled"), bool):
        errs.append("config.yml: blank_issues_enabled must be a boolean")
    for link in cfg.get("contact_links") or []:
        if not all(link.get(k) for k in ("name", "url", "about")):
            errs.append(f"config.yml: contact link needs name, url, about: {link}")
        elif not str(link["url"]).startswith("https://"):
            errs.append(f"config.yml: contact link url must be https: {link['url']}")
    return errs


def check_testing_md() -> list[str]:
    errs = []
    path = ROOT / "docs" / "guides" / "testing.md"
    text = path.read_text(encoding="utf-8")
    for target in re.findall(r"\]\(([^)\s]+)\)", text):
        if target.startswith(("http://", "https://", "#", "mailto:")):
            m = re.search(r"issues/new\?template=([^&)]+)", target)
            if m and not (TEMPLATES / m.group(1)).is_file():
                errs.append(f"docs/guides/testing.md: template link names a missing form: {m.group(1)}")
            continue
        if not (path.parent / target.split("#")[0]).exists():  # relative to the doc, as GitHub resolves it
            errs.append(f"docs/guides/testing.md: local link does not resolve: {target}")
    for form in REQUIRED_FORMS:
        if f"template={form}" not in text:
            errs.append(f"docs/guides/testing.md: does not link the {form} template")
    if "docs/guides/testing.md" not in (ROOT / "README.md").read_text(encoding="utf-8"):
        errs.append("README.md: does not link docs/guides/testing.md")
    return errs


def main() -> int:
    errs: list[str] = []
    present = {p.name for p in TEMPLATES.glob("*.yml")} - {"config.yml"}
    for missing in sorted(REQUIRED_FORMS - present):
        errs.append(f"missing issue form {missing}")
    for path in sorted(TEMPLATES.glob("*.yml")):
        errs += check_config(path) if path.name == "config.yml" else check_form(path)
    errs += check_testing_md()
    run_report = (TEMPLATES / "run_report.yml").read_text(encoding="utf-8") if "run_report.yml" in present else ""
    for needle in ("Failed", "Operating system", "Python version", "Docker", "Which path"):
        if needle not in run_report:
            errs.append(f"run_report.yml: must ask about {needle!r}")
    if errs:
        print("[FAIL] issue templates / docs/guides/testing.md:", *errs, sep="\n  - ")
        return 1
    print(f"[OK] {len(present)} issue forms + config.yml valid; docs/guides/testing.md links resolve and name every form")
    return 0


if __name__ == "__main__":
    sys.exit(main())
