"""Vendor the OCSF schema that tools/test_ocsf_strict.py checks against. The only thing here that downloads.

    python tools/ocsf_schema_pin.py --update                          # download, write the files and their hashes
    python tools/ocsf_schema_pin.py --from-files EXPORT DATA_TYPES    # the same from two local copies, offline

Writes contracts/ocsf/1.10.0/ (S6b decision D4: a subset, not the 4.7 MB export):

  schema-export-v2.json   the classes the frozen WP0 table names, today and proposed, and every object they reach.
                          Each kept entry is unchanged; whole classes and objects are left out, and so is the
                          attribute dictionary, which no check reads. ``_subset`` names the export and its sha256.
  data-types.json         all data types

both with sorted keys, and puts the sha256 of both into tools/test_ocsf_strict.py. The content of the downloads must
have the sha256 in SOURCES: a changed schema is a change to review, not to pick up on the way. To accept one, edit
SOURCES in the same commit. The hash is taken after sorting the keys, because the server writes them in an order that
changes when it is rebuilt: the bytes of both files differed between 2026-12-04 and 2026-12-24, the content did not
(contracts/ocsf/1.10.0/README.md says how that was checked).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.request
from collections.abc import Iterable
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_ocsf_strict as strict  # noqa: E402

#: vendored file name -> (official URL, content_sha256 of the download)
SOURCES = {
    "schema-export-v2.json": ("https://schema.ocsf.io/1.10.0/export/v2/schema",
                              "2cc1dd82e83a823b113142a0d513ddb9832d2b45478be40083634b4f292e5e7e"),
    "data-types.json": ("https://schema.ocsf.io/1.10.0/api/data_types",
                        "05ba586cc9ba389778165cc345e5231104bc94188c2201874baf2d114eecf600"),
}

#: sha256 of the data types as downloaded on 2026-12-04, and the order in which today's content has that sha256: the
#: types, and the keys inside each. The test repeats it, so "the same content" is checked, not only said.
TYPES_SHA256_2026_12_04 = "3cf2f5f4823cfcc4be50f09cd3c2a805212f84c941bf41ed4d2bbd82032f31cb"
TYPES_2026_12_04 = (
    "boolean_t", "float_t", "integer_t", "json_t", "long_t", "string_t", "bytestring_t", "datetime_t", "email_t",
    "file_hash_t", "file_name_t", "file_path_t", "hostname_t", "ip_t", "mac_t", "port_t", "process_name_t",
    "resource_uid_t", "subnet_t", "timestamp_t", "url_t", "username_t", "uuid_t", "reg_key_path_t")
KEYS_2026_12_04 = ("values", "type", "description", "url", "range", "regex", "extension", "references", "extension_id",
                   "caption", "max_len", "type_name", "observable")


def _compact(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def content_sha256(raw: bytes) -> str:
    """sha256 of a JSON file whatever the order of its keys."""
    return hashlib.sha256(_compact(json.loads(raw)).encode("utf-8")).hexdigest()


def types_2026_12_04(types: dict) -> bytes:
    """data-types.json with its keys in the order of the download of 2026-12-04."""
    def order(value: object) -> object:
        if isinstance(value, dict):
            return {k: order(value[k]) for k in sorted(value, key=KEYS_2026_12_04.index)}
        return [order(v) for v in value] if isinstance(value, list) else value
    return json.dumps({name: order(types[name]) for name in TYPES_2026_12_04}, separators=(",", ":"), ensure_ascii=False).encode()


def wanted_classes(rows: Iterable[strict.Row]) -> set[int]:
    """Every class uid the WP0 table names: the ones events are in today and the ones they move to."""
    return {uid for row in rows for uid, _activity in (row.today, *row.proposed)}


def subset(export: dict, class_uids: set[int]) -> dict:
    classes = {name: c for name, c in export["classes"].items() if c["uid"] in class_uids}
    missing = class_uids - {c["uid"] for c in classes.values()}
    if missing:
        raise ValueError(f"the export has no class {sorted(missing)}")
    objects: dict = {}
    todo = list(classes.values())
    while todo:
        for attr in todo.pop()["attributes"].values():
            name = attr.get("object_type")
            if name is not None and name not in objects:
                objects[name] = export["objects"][name]
                todo.append(objects[name])
    url, sha = SOURCES["schema-export-v2.json"]
    return {"_subset": {"of": url, "content_sha256": sha, "by": "tools/ocsf_schema_pin.py",
                        "changed": "classes and objects that FENGARDE's events do not reach, the attribute dictionary "
                                   "and the categories are left out; every entry kept is unchanged"},
            "version": export["version"], "compile_version": export["compile_version"],
            "classes": classes, "objects": objects, "profiles": export["profiles"], "extensions": export["extensions"]}


def render(doc: dict) -> bytes:
    """One line per class and object, keys sorted: the same bytes every time, and a readable diff."""
    parts = []
    for key in sorted(doc):
        value = doc[key]
        if key in ("classes", "objects"):
            lines = ",\n".join(f"{json.dumps(n)}:{_compact(value[n])}" for n in sorted(value))
            parts.append(f"{json.dumps(key)}:{{\n{lines}\n}}")
        else:
            parts.append(f"{json.dumps(key)}:{_compact(value)}")
    return ("{" + ",\n".join(parts) + "}\n").encode("utf-8")


def render_types(types: dict) -> bytes:
    lines = ",\n".join(f"{json.dumps(n)}:{_compact(types[n])}" for n in sorted(types))
    return f"{{\n{lines}\n}}\n".encode()


def write(downloads: dict[str, bytes]) -> None:
    for name, (url, want) in SOURCES.items():
        got = content_sha256(downloads[name])
        if got != want:
            raise ValueError(f"{url}: content sha256 {got}, expected {want}. Not written")
    schema = subset(json.loads(downloads["schema-export-v2.json"]), wanted_classes(strict.wp0_rows()))
    files = {"schema-export-v2.json": render(schema), "data-types.json": render_types(json.loads(downloads["data-types.json"]))}
    strict.SCHEMA_DIR.mkdir(parents=True, exist_ok=True)
    test = Path(strict.__file__)
    text = test.read_text(encoding="utf-8")
    for name, raw in files.items():
        (strict.SCHEMA_DIR / name).write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        text, n = re.subn(rf'("{re.escape(name)}": ")[0-9a-f]{{64}}"', rf'\g<1>{digest}"', text)
        if n != 1:
            raise ValueError(f"{test.name}: {n} pins for {name}, expected 1")
        print(f"[OK] {name}: {len(raw)} bytes, sha256 {digest}")
    test.write_text(text, encoding="utf-8", newline="\n")


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])    # type: ignore[union-attr]
    how = ap.add_mutually_exclusive_group(required=True)
    how.add_argument("--update", action="store_true", help="download both files from schema.ocsf.io")
    how.add_argument("--from-files", nargs=2, type=Path, metavar=("EXPORT", "DATA_TYPES"))
    args = ap.parse_args(argv)
    if args.update:
        raw = []
        for url, _sha in SOURCES.values():
            with urllib.request.urlopen(url, timeout=120) as resp:  # noqa: S310  (fixed https URLs)
                raw.append(resp.read())
    else:
        raw = [p.read_bytes() for p in args.from_files]
    try:
        write(dict(zip(SOURCES, raw, strict=True)))
    except ValueError as exc:
        print(f"[FAIL] {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
