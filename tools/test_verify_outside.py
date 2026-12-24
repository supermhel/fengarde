"""`fengarde-verify --outside`: a package against the copies from the courier's
bucket (ADR-013 Amendment 4, step 4), zero infra.

The production path: WS-3 and WS-10 build a real package (the `World` of
services/ws3-indexer/test_evidence_v2.py), the real courier reads WS-10's store
and "sends" into a directory, laid out as services/ws10-courier/INTERFACE.md
tells an auditor to download it, and the verifier compares.

Proven here:
1. The package's checkpoint among the copies: exit 0, "also found in the copy you
   downloaded". The warning "local, not write-once" is printed in every case, also
   for a checkpoint that says `object-lock`.
2. It fails: the same size with another root, two histories among the copies, no
   consistency between two sizes.
3. "cannot be checked" and exit 3, never a pass: no copies, a package newer than
   the newest copy, one whose size is not there, a gap, an incomplete download.
4. Age and pause only from the bucket's list; without it "arrival time unknown".
5. What somebody without the signing key adds to the copies changes no verdict.

Run: python tools/test_verify_outside.py
"""
from __future__ import annotations

import contextlib
import copy
import datetime
import hashlib
import io
import json
import os
import random
import re
import shutil
import subprocess
import sys
import tempfile
import traceback
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(ROOT / "services"))
sys.path.insert(0, str(ROOT / "services" / "ws10-courier"))
sys.path.insert(0, str(ROOT / "services" / "ws3-indexer"))
os.environ["BUS_BACKEND"] = "memory"

import courier as cr  # noqa: E402
import evidence_package as ep  # noqa: E402
import test_evidence_v2 as v2  # noqa: E402
import verify_evidence as ve  # noqa: E402
from shared import seal_tiles, sealing  # noqa: E402

FAILS: list[str] = []
T0 = datetime.datetime(2026, 11, 1, 12, 0, tzinfo=datetime.timezone.utc)
WARNING = ep.LOCAL_STORE_WARNING
FOUND = "also found in the copy you downloaded"
CANNOT = "cannot be checked"


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


class Outside:
    """DIR: what an auditor downloaded. As a `Bucket` it keeps every version."""

    def __init__(self, tmp: Path, version_paths: bool = False):
        self.dir = Path(tempfile.mkdtemp(dir=tmp))
        self.versions: list[dict] = []
        self.version_paths = version_paths
        self.now = T0

    def put(self, name: str, body: bytes) -> None:
        self.now += datetime.timedelta(minutes=1)
        vid = f"v{len(self.versions)}"
        for v in self.versions:
            v["IsLatest"] = v["IsLatest"] and v["Key"] != name
        self.versions.append({"ETag": '"x"', "Size": len(body), "StorageClass": "STANDARD", "Key": name, "VersionId": vid,
                              "IsLatest": True, "LastModified": self.now.isoformat()})
        path = self.dir / "objects" / name
        path = path / vid if self.version_paths else path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(body)
        self.write_list()

    def write_list(self, **over) -> None:
        (self.dir / "versions.json").write_text(json.dumps({"Versions": self.versions, "RequestCharged": None, **over}))

    def copy(self) -> "Outside":
        other = copy.copy(self)
        other.dir = Path(tempfile.mkdtemp(dir=self.dir.parent)) / "dir"
        shutil.copytree(self.dir, other.dir, symlinks=True)
        other.versions = copy.deepcopy(self.versions)
        return other

    def files(self) -> list[Path]:
        return sorted(p for p in (self.dir / "objects").rglob("*") if p.is_file())

    def message(self, size: int) -> tuple[Path, dict]:
        path = next(p for p in self.files() if f"/{size:020d}-" in p.as_posix())
        return path, json.loads(path.read_bytes())


class Case:
    """A store with checkpoints of several sizes, a package for some of them, and the copies."""

    def __init__(self, tmp: Path, tenant: str | None = "acme"):
        self.tmp = tmp
        self.w = v2.World(tenant).standard()
        self.packages = [self.w.build()[0]]
        self.volume = Path(tempfile.mkdtemp(dir=tmp))
        self.out = Outside(tmp)

    def more(self, events: int = 2) -> dict:
        """More events, a checkpoint, and the package that cites it."""
        n = len(self.packages)
        for i in range(events):
            self.w.send("scored.events", v2.event(f"more-{n}-{i}", self.w.tenant, v2.NOW + 100 * n + i))
        self.w.seal_round()
        self.packages.append(self.w.build()[0])
        return self.packages[-1]

    def send(self, out: Outside | None = None) -> dict[str, str]:
        with contextlib.redirect_stdout(io.StringIO()):
            return cr.Courier(self.w.tmp, self.volume, out or self.out, self.w.trusted.verify, clock=lambda: v2.NOW).run_once()

    def message(self, leaves: int, prev: tuple[int, bytes] = (0, b""), word: str = "x", **over) -> dict:
        """A checkpoint of another history, signed with the deployment's own key: what somebody
        who holds the key can make."""
        log = sealing.MerkleLog()
        for i in range(leaves):
            log.append_hash(sealing.leaf_hash(sealing.doc_leaf_input("acme", "event", f"{word}-{i}", "0" * 64)))
        cp = {"tenant_id": "acme", "kind": "regular", "store": "local", "tree_size": leaves, "root_hash": log.root().hex(),
              "time_ms": v2.NOW, "key_id": self.w.signer.key_id, **over}
        cp["signature"] = self.w.signer.sign(sealing.checkpoint_body_of(cp)).hex()
        proof = sealing.proof_to_hex(log.consistency_proof(prev[0], leaves)) if prev[0] else []
        return {"v": 1, **cp, "prev_tree_size": prev[0], "consistency_proof": proof}

    def close(self) -> None:
        self.w.sealer.close()
        shutil.rmtree(self.w.tmp, ignore_errors=True)


def size_of(pkg: dict) -> int:
    return pkg["seal"]["checkpoint"]["tree_size"]


def run(case: Case, pkg: dict, out: Outside | Path, *args: str) -> tuple[int, str]:
    path = Path(tempfile.mkdtemp(dir=case.tmp)) / "package.json"
    path.write_text(json.dumps(pkg))
    text = io.StringIO()
    with contextlib.redirect_stdout(text):
        code = ve.main([str(path), "--trusted-key", case.w.key_hex(), "--outside",
                        str(out.dir if isinstance(out, Outside) else out), *args])
    check(WARNING in text.getvalue(), f"the warning is printed in every case: {text.getvalue()[:400]}")
    return code, text.getvalue()


def add(out: Outside, msg: dict | bytes, name: str | None = None) -> None:
    body = msg if isinstance(msg, bytes) else sealing.canonical_json(msg)
    if name is None:
        assert isinstance(msg, dict)
        name = cr.object_name(msg["tenant_id"], msg["tree_size"], body)
    out.put(name, body)


def test_found(c: Case) -> None:
    for i, pkg in enumerate(c.packages):
        code, text = run(c, pkg, c.out)
        check(code == 0 and FOUND in text and f"(size {size_of(pkg)}) is {FOUND}" in text and CANNOT not in text,
              f"package {i}: {code} {text}")
        check(text.startswith("PASS"), f"a pass is a pass: {text[:80]}")
        check("only if they could not change that bucket" in text, "what it does not show is said")
        # the copies alone do not show that they are all of them
        bare = c.out.copy()
        (bare.dir / "versions.json").unlink()
        code, text = run(c, pkg, bare)
        check(code == 3 and text.startswith("NOT CHECKED OUTSIDE") and "PASS" not in text
              and "cannot be checked completely: there is no versions.json" in text, f"no list, no pass: {code} {text}")
        check("arrival time unknown (there is no versions.json)" in text and " ago" not in text and "pause between" not in text,
              f"no list: no age and no pause: {text}")
    # not one word of it without the option
    plain = io.StringIO()
    path = c.tmp / "plain.json"
    path.write_text(json.dumps(c.packages[-1]))
    with contextlib.redirect_stdout(plain):
        check(ve.main([str(path), "--trusted-key", c.w.key_hex()]) == 0 and "OUTSIDE" not in plain.getvalue()
              and FOUND not in plain.getvalue() and WARNING in plain.getvalue(), "without --outside as before")


def test_arrivals(c: Case) -> None:
    now = datetime.datetime.now(datetime.timezone.utc)
    ages = [now - datetime.timedelta(days=d, minutes=1) for d in (30, 29, 5, 2)]
    out = c.out.copy()
    for v, when in zip(sorted(out.versions, key=lambda v: v["Key"]), ages):
        v["LastModified"] = when.isoformat()
    out.write_list()
    pkg = c.packages[-1]
    code, text = run(c, pkg, out)
    check(code == 0 and FOUND in text, f"with the list: {code} {text}")
    check(f"arrived {ages[3].isoformat()}, 2 d 0 h ago by this machine's clock" in text, f"the age of the newest: {text}")
    check(f"longest pause between two arrivals: 24 d 0 h, from {ages[1].isoformat()}" in text, f"the longest pause: {text}")
    out.versions[0]["LastModified"] = ages[0].isoformat().replace("+00:00", "Z")
    out.write_list()
    check("24 d 0 h" in run(c, pkg, out)[1], "Z is UTC")
    for v in out.versions:
        v["LastModified"] = (now + datetime.timedelta(days=1)).isoformat()
    out.write_list()
    check("in the future" in run(c, pkg, out)[1], "an arrival in the future is said to be one")
    # lists that are none
    for what, data in (("not JSON", b"{"), ("a list", b"[]"), ("text", b'"x"'), ("nested", b"[" * 100_000), ("empty", b""),
                       ("a number for a key", b'{"Versions": [{"Key": 1}]}'), ("no time", b'{"Versions": [{"Key": "%s"}]}'
                                                                                % out.versions[0]["Key"].encode()),
                       ("a time without a zone", json.dumps({"Versions": [
                           {**out.versions[0], "LastModified": "2026-01-01T00:00:00"}]}).encode()),
                       ("no size", json.dumps({"Versions": [{k: x for k, x in v.items() if k != "Size"}
                                                            for v in out.versions]}).encode()),
                       ("a size in words", json.dumps({"Versions": [{**v, "Size": "9"} for v in out.versions]}).encode()),
                       ("one version twice", json.dumps({"Versions": [*out.versions, out.versions[0]]}).encode()),
                       ("a part of the list", json.dumps({"Versions": out.versions, "NextToken": "x"}).encode()),
                       ("one page", json.dumps({"Versions": out.versions, "IsTruncated": True}).encode())):
        (out.dir / "versions.json").write_bytes(data)
        code, text = run(c, pkg, out)
        check(code == 3 and "cannot be checked completely: versions.json" in text and "PASS" not in text
              and "arrival time unknown" in text and " ago" not in text, f"{what}: {code} {text}")
    # a list that does not name a copy that is there
    out.write_list(Versions=out.versions[1:])
    code, text = run(c, pkg, out)
    check(code == 3 and "1 signed copy or copies are not in the bucket's list" in text
          and "arrival time unknown (versions.json does not name 1 of them)" in text, f"{text}")
    # copied by the sealer's clock? the time inside the checkpoint is never shown as an arrival
    check(str(pkg["seal"]["checkpoint"]["time_ms"]) not in "".join(x for x in text.splitlines() if "OUTSIDE" in x), "its time")


def test_versions(c: Case) -> None:
    """Two versions of one name: a checkpoint counts from its first arrival."""
    pkg = c.packages[-1]
    out = Outside(c.tmp, version_paths=True)
    shutil.rmtree(c.volume)
    c.volume.mkdir()
    c.send(out)
    path, msg = out.message(size_of(pkg))
    first = next(v for v in out.versions if v["VersionId"] == path.name)
    out.now += datetime.timedelta(days=3)
    out.put(first["Key"], sealing.canonical_json(msg))
    out.write_list()
    code, text = run(c, pkg, out)
    check(code == 0 and FOUND in text and f"arrived {first['LastModified']}" in text and "two arrivals: 0 h 1 min" in text,
          f"both versions: the first arrival counts, and an old one sent again hides or makes no pause: {text}")
    (path.parent / out.versions[-1]["VersionId"]).unlink()
    code, text = run(c, pkg, out)
    check(code == 3 and "cannot be checked completely: 1 version(s)" in text and f"arrived {first['LastModified']}" in text,
          f"the version that is there is the one that counts: {text}")
    # as many files as versions, but not the listed ones: another version id, or another size
    last = path.parent / out.versions[-1]["VersionId"]
    last.with_name("v999").write_bytes(sealing.canonical_json(msg))
    code, text = run(c, pkg, out)
    check(code == 3 and "cannot be checked completely: 1 version(s)" in text and "1 signed copy or copies" in text,
          f"another version id does not stand for the listed one: {code} {text}")
    last.with_name("v999").unlink()
    for what, body in (("cut off", sealing.canonical_json(msg)[:-9]), ("empty", b""), ("longer", sealing.canonical_json(msg) + b" ")):
        last.write_bytes(body)
        code, text = run(c, pkg, out)
        check(code == 3 and "cannot be checked completely: 1 version(s)" in text, f"a version {what}: {code} {text}")
    last.write_bytes(sealing.canonical_json(msg))
    check(run(c, pkg, out)[0] == 0, "whole again")
    last.unlink()
    flat = c.out.copy()
    flat.message(size_of(c.packages[0]))[0].write_bytes(b"{}")
    code, text = run(c, pkg, flat)
    check(code == 3 and "cannot be checked completely: 1 version(s)" in text, f"a plain sync with a wrong size: {code} {text}")
    # the right size and id, but damaged: it could have been the one that speaks against the package
    other = c.message(size_of(c.packages[1]))
    second = c.out.copy()
    add(second, other)
    code, text = run(c, pkg, second)
    check(code == 1 and "two histories" in text, f"a second history: {code} {text}")
    hidden = next(p for p in second.files() if p.read_bytes() == sealing.canonical_json(other))
    for what, body in (("one byte", b"[" + sealing.canonical_json(other)[1:]), ("zeros", bytes(hidden.stat().st_size)),
                       ("the unsigned part", sealing.canonical_json({**other, "prev_tree_size": 9}))):
        check(len(body) == hidden.stat().st_size, f"{what}: the size stays")
        hidden.write_bytes(body)
        code, text = run(c, pkg, second)
        check(code == 3 and "the content of 1 file(s) does not have the SHA-256 in its name" in text and "PASS" not in text
              and f"does not fit its name: {hidden.relative_to(second.dir / 'objects').as_posix()}\n" in text,
              f"damaged ({what}), so it cannot speak, and that is said: {code} {text}")
    # without version ids in the paths (a plain sync) it can be either: the later one claims less
    plain = c.out.copy()
    plain.versions = out.versions
    plain.write_list()
    code, text = run(c, pkg, plain)
    check(code == 3 and f"arrived {out.versions[-1]['LastModified']}" in text and "1 version(s)" in text, f"plain: {text}")
    out.write_list(DeleteMarkers=[{"Key": first["Key"], "VersionId": "d", "LastModified": first["LastModified"], "IsLatest": True}])
    check("1 delete marker(s)" in run(c, pkg, out)[1], "a delete marker is named")


def test_other_root(c: Case) -> None:
    pkg = c.packages[-1]
    other = c.message(size_of(pkg))
    for what, out in (("next to the right one", c.out.copy()), ("alone", Outside(c.tmp))):
        add(out, other)
        code, text = run(c, pkg, out)
        check(code == 1 and "contradicts the package" in text and "another root" in text and text.startswith("FAIL")
              and FOUND not in text, f"same size, another root, {what}: {code} {text}")
    # the package itself is the one that was changed afterwards: the copies hold the first history
    out = c.out.copy()
    check(ve.check_outside({"seal": {"checkpoint": other}}, out.dir, c.w.trusted)[0], "seen from the other side, too")


def test_two_histories(c: Case) -> None:
    pkg = c.packages[-1]
    sizes = [size_of(p) for p in c.packages]
    # a second history at a size that the first one does not have
    for at in (sizes[0] + 1, sizes[-1] - 1):
        out = c.out.copy()
        add(out, c.message(at))
        code, text = run(c, pkg, out)
        check(code == 1 and "two histories lie outside" in text and FOUND not in text, f"a fork at {at}: {code} {text}")
    # at a size where the first one has a checkpoint, but not the package's
    out = c.out.copy()
    add(out, c.message(sizes[0]))
    code, text = run(c, pkg, out)
    check(code == 1 and "have 2 different roots" in text, f"two roots at {sizes[0]}: {code} {text}")
    # it claims to follow the first one, with a proof that does not hold; and with a predecessor of its own
    for prev in (sizes[-1], sizes[-1] + 1):
        out = c.out.copy()
        add(out, c.message(sizes[-1] + 2, prev=(prev, b"")))
        code, text = run(c, pkg, out)
        check((code == 1 and "no consistency outside" in text) if prev == sizes[-1] else (code == 3 and CANNOT in text),
              f"size {sizes[-1] + 2} claims to follow {prev}: {code} {text}")
    # the proof of a genuine copy damaged, and no other version of it there
    out = c.out.copy()
    path, msg = out.message(sizes[1])
    msg["consistency_proof"][0] = "0" * 64
    path.unlink()
    add(out, msg)
    code, text = run(c, pkg, out)
    check(code == 1 and "no consistency outside" in text and "are not signed" in text, f"a proof that does not hold: {code} {text}")
    # the whole way: a store put back and gone on, sent by the courier
    x = Case(c.tmp)
    x.send()
    old = Path(tempfile.mkdtemp(dir=c.tmp)) / "store"
    shutil.copytree(x.w.tmp, old)
    first = x.more()
    x.send()
    x.w.sealer.close()
    shutil.rmtree(x.w.tmp)
    shutil.copytree(old, x.w.tmp)
    x.w.sealer = x.w.w.Sealer(x.w.tmp, x.w.w.KeyMap(x.w.signer, x.w.trusted.verify))
    x.w.sealer.append("acme", [sealing.doc_leaf_input("acme", "event", "false", "1" * 64)], v2.NOW + 200_000)
    x.w.sealer.checkpoint("acme", v2.NOW + 300_000)
    check(x.send() == {"acme": "conflict"}, "the courier says conflict and sends")
    code, text = run(x, first, x.out)
    check(code == 1 and "two histories lie outside" in text, f"and the auditor finds both: {code} {text}")
    x.close()


def test_cannot_be_checked(c: Case) -> None:
    pkg = c.packages[-1]
    sizes = [size_of(p) for p in c.packages]

    def cannot(what: str, out: Outside | Path, words: str, pkg: dict = pkg, *args: str) -> None:
        code, text = run(c, pkg, out, *args)
        check(code == 3 and words in text and CANNOT in text and text.startswith("NOT CHECKED OUTSIDE")
              and FOUND not in text and "PASS" not in text, f"{what}: {code} {text}")

    empty = Outside(c.tmp)
    cannot("nothing downloaded", empty, "has no directory objects/")
    (empty.dir / "objects").mkdir()
    cannot("no copy", empty, "no checkpoint of tenant acme that a key you trust signed")
    # DIR is one level too deep or a link: never a pass
    cannot("DIR is the wrong directory", c.out.dir / "objects", "has no directory objects/")
    link = Outside(c.tmp)
    (link.dir / "objects").symlink_to(c.out.dir / "objects")
    cannot("objects is a link", link, "has no directory objects/")
    newest = c.out.copy()
    newest.message(sizes[-1])[0].unlink()
    cannot("the package is newer", newest, f"(size {sizes[-1]}) is newer than the newest copy outside (size {sizes[-2]})")
    gap = c.out.copy()
    gap.message(sizes[1])[0].unlink()
    cannot("its size is not there", gap, "is not among the copies, although newer ones are there", c.packages[1])
    code, text = run(c, pkg, gap)
    check(code == 3 and f"cannot be checked between size {sizes[0]} and {sizes[2]}" in text and FOUND in text
          and not text.startswith("PASS"), f"a gap: {code} {text}")
    gap.write_list()
    check("cannot be checked completely: 1 version(s) in the bucket's list" in run(c, pkg, gap)[1], "the list shows the gap")
    # another tenant's copies only
    foreign = Outside(c.tmp)
    add(foreign, c.message(3, tenant_id="beta"))
    cannot("another tenant's", foreign, "no checkpoint of tenant acme")
    # a package without a checkpoint
    unsealed = copy.deepcopy(pkg)
    failures, lines = ve.check_outside({**unsealed, "seal": {"checkpoint": None}}, c.out.dir, c.w.trusted)
    check(failures == [] and lines == ["cannot be checked: the package carries no checkpoint"], f"no checkpoint: {lines}")
    w = v2.World("acme")
    for i in range(2):
        w.send("scored.events", v2.event(f"ev-{i}", "acme", v2.NOW + i))
    w.send("alerts", v2.alert("a-1", "acme", ["ev-0", "ev-1"], v2.NOW + 10))
    w.seal_round(checkpoint=False)
    path = c.tmp / "pending.json"
    path.write_text(json.dumps(w.build()[0]))
    with contextlib.redirect_stdout(io.StringIO()) as shown:
        code = ve.main([str(path), "--trusted-key", w.key_hex(), "--allow-unsealed", "--outside", str(c.out.dir)])
    check(code == 3 and "cannot be checked: the package carries no checkpoint" in shown.getvalue(), f"{code} {shown.getvalue()}")
    w.sealer.close()
    # without the Ed25519 library
    code, lines = ve._verify_v2_file(path, pkg, ve.load_verifier(), False, ve.SealContext(ve.load_sealing(), None, "no library"),
                                     False, c.out.dir)
    check(code != 0 and any(CANNOT in ln or "no library" in ln for ln in lines) and FOUND not in "".join(lines), f"{code} {lines}")
    # two files: the worst wins
    good, late = c.tmp / "good.json", c.tmp / "late.json"
    good.write_text(json.dumps(c.packages[0]))
    late.write_text(json.dumps(pkg))
    with contextlib.redirect_stdout(io.StringIO()):
        check(ve.main([str(late), str(good), "--trusted-key", c.w.key_hex(), "--outside", str(newest.dir)]) == 3, "worst wins")


def test_object_lock_label(c: Case) -> None:
    """Nobody signs `store: object-lock`. If somebody did, the warning would stay."""
    pkg = copy.deepcopy(c.packages[-1])
    cp = pkg["seal"]["checkpoint"]
    cp["store"] = "object-lock"
    cp["signature"] = c.w.signer.sign(sealing.checkpoint_body_of(cp)).hex()
    v2.rehash(pkg)
    code, text = run(c, pkg, c.out)
    check(code == 0 and WARNING in text and "under another checkpoint of that size" in text, f"object-lock: {code} {text}")
    out = c.out.copy()
    msg = {**out.message(size_of(pkg))[1], **{k: cp[k] for k in ("store", "signature")}}
    add(out, msg)
    code, text = run(c, pkg, out)
    check(code == 0 and WARNING in text and FOUND in text, f"object-lock, also outside: {code} {text}")
    pkg["seal"]["warning"] = None
    v2.rehash(pkg)
    check(any("seal.warning" in f for f in ep.verify_evidence_package(pkg)), "a package without the warning fails")
    for store in ("local", "object-lock"):
        built = ep.build_evidence_package_v2({"incident_id": "i", "tenant_id": "acme"}, [], [], None, now_ms=v2.NOW,
                                             package_id_prefix="t", checkpoint={**cp, "store": store})
        check(built["seal"]["warning"] == WARNING, f"built with a checkpoint that says {store}: {built['seal']['warning']}")


def test_added_by_somebody(c: Case) -> None:
    """Whoever can write into the bucket, or into DIR, but does not hold the key."""
    pkg = c.packages[-1]
    out = c.out.copy()
    genuine_path, genuine = out.message(size_of(pkg))
    other = v2._ws10().Ed25519Signer.generate()
    name = next(v["Key"] for v in out.versions if f"{size_of(pkg):020d}" in v["Key"])
    prefix = name.rsplit("/", 1)[0]
    root = {**genuine, "root_hash": "0" * 64}
    forged = {**root, "key_id": other.key_id}
    forged["signature"] = other.sign(sealing.checkpoint_body_of(forged)).hex()
    for junk in (sealing.canonical_json(root), sealing.canonical_json(forged), b"", b"{", b"[]", b"null", b"\xff",
                 b"[" * 100_000, b" " * (ve.MAX_OBJECT + 1), sealing.canonical_json({**genuine, "key_id": ["x"]}),
                 sealing.canonical_json({**genuine, "tree_size": -1}),
                 sealing.canonical_json({**genuine, "tree_size": True}),
                 sealing.canonical_json({**genuine, "consistency_proof": "x"}),
                 sealing.canonical_json({**genuine, "prev_tree_size": "1"}),
                 sealing.canonical_json({**genuine, "signature": "zz"}),
                 sealing.canonical_json({"tenant_id": "acme"})):
        add(out, junk, f"{prefix}/{size_of(pkg):020d}-{hashlib.sha256(junk).hexdigest()}.json")
    add(out, b"junk", "elsewhere/readme.txt")
    (out.dir / "objects" / "link.json").symlink_to(genuine_path)
    (out.dir / "objects" / "loop").symlink_to(out.dir / "objects")
    if hasattr(os, "mkfifo"):
        os.mkfifo(out.dir / "objects" / "pipe")
    code, text = run(c, pkg, out)
    check(code == 0 and FOUND in text and "2 file(s) name this tenant, but no key you trust signed them" in text,
          f"nothing of it counts: {code} {text}")
    check(re.search(r"\d+ file\(s\) lie under this tenant's name and are no checkpoint of it: left out", text), f"counted: {text}")
    # the signed fields right, the unsigned ones changed: the genuine copy next to it still speaks
    rnd = random.Random(11)
    for _ in range(150):
        noisy = c.out.copy()
        path, msg = noisy.message(size_of(rnd.choice(c.packages)))
        body = bytearray(sealing.canonical_json(msg))
        for _ in range(rnd.randint(1, 3)):
            body[rnd.randrange(len(body))] = rnd.choice(b'0123456789abcdef",:[]{}')
        if body == sealing.canonical_json(msg):
            continue                         # the same byte again: nothing was changed
        noisy.put(f"{path.parent.name}/{path.stem.split('-')[0]}-{hashlib.sha256(body).hexdigest()}.json", bytes(body))
        failures, lines = ve.check_outside(pkg, noisy.dir, c.w.trusted)
        check(not failures and FOUND in "".join(lines) and CANNOT not in "".join(lines),
              f"a changed copy changes the verdict: {bytes(body)!r} {failures} {lines}")
        shutil.rmtree(noisy.dir.parent)
    # what the courier's credentials can do without the key (INTERFACE.md, "What it cannot stop"): spoil the check, not pass it
    out = c.out.copy()
    out.versions.append({**out.versions[0], "Key": "x/" + out.versions[0]["Key"], "VersionId": "other"})
    out.write_list()
    code, text = run(c, pkg, out)
    check(code == 3 and "cannot be checked completely: 1 version(s)" in text, f"a name that is not downloaded: {code} {text}")
    out = c.out.copy()
    fork = c.message(size_of(pkg) - 1)
    add(out, fork)
    check(run(c, pkg, out)[0] == 1, "two histories")
    again = {**genuine, "prev_tree_size": size_of(pkg) - 1, "consistency_proof": []}
    add(out, again)
    add(out, {**fork, "prev_tree_size": size_of(pkg) + 5})
    code, text = run(c, pkg, out)
    check(code != 0 and "PASS" not in text, f"signed copies sent again with other unsigned fields: {code} {text}")
    # a genuine checkpoint sent again, before the courier's own copy is there, with another previous size: a false alarm
    # that the genuine copy clears
    sizes = [size_of(p) for p in c.packages]
    out = c.out.copy()
    path, msg = out.message(sizes[2])
    path.unlink()
    out.versions = [v for v in out.versions if v["Key"] != path.relative_to(out.dir / "objects").as_posix()]
    add(out, {**msg, "prev_tree_size": sizes[0], "consistency_proof": []})
    code, text = run(c, pkg, out)
    check(code == 1 and f"the copy of size {sizes[2]} follows size {sizes[0]}" in text and "are not signed" in text,
          f"a changed previous size, alone: {code} {text}")
    add(out, msg)
    code, text = run(c, pkg, out)
    check(code == 0 and FOUND in text, f"the courier's own copy clears it: {code} {text}")
    # a package whose own checkpoint is not signed is not helped by copies
    bad = copy.deepcopy(pkg)
    bad["seal"]["checkpoint"]["root_hash"] = "0" * 64
    check(ve.check_outside(bad, c.out.dir, c.w.trusted)[0], "check_outside trusts nothing about the package")


def test_command_line(c: Case) -> None:
    path = c.tmp / "p.json"
    path.write_text(json.dumps(c.packages[0]))
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        try:
            ve.main([str(path), "--outside", str(c.out.dir)])
            check(False, "--outside without a key must be refused")
        except SystemExit as exc:
            check(exc.code == 2 and "--outside needs --trusted-key" in err.getvalue(), f"{exc.code} {err.getvalue()}")
    with contextlib.redirect_stdout(io.StringIO()) as shown:
        code = ve.main([str(path), "--trusted-key", c.w.key_hex(), "--outside", str(c.tmp / "none")])
    check(code == 2 and "not a directory" in shown.getvalue(), f"no such directory: {code} {shown.getvalue()}")
    # the seal check comes first: a changed package fails for its own reason
    bad = copy.deepcopy(c.packages[0])
    v2.first(bad, "event")["content"]["src_endpoint"]["ip"] = "198.51.100.1"
    v2.rehash(bad)
    path.write_text(json.dumps(bad))
    with contextlib.redirect_stdout(io.StringIO()) as shown:
        code = ve.main([str(path), "--trusted-key", c.w.key_hex(), "--outside", str(c.out.dir)])
    check(code == 1 and FOUND not in shown.getvalue(), f"a changed package: {code} {shown.getvalue()}")


AWS = '''#!%s
"""A stand-in for the two commands of `aws s3api` that the documentation uses."""
import json, os, pathlib, sys
a = sys.argv[1:]
opt = {a[i]: a[i + 1] for i in range(2, len(a) - 1) if a[i].startswith("--")}
root = pathlib.Path(os.environ["FAKE_BUCKET"])
assert a[0] == "s3api" and opt["--bucket"] == "seals", a
if a[1] == "list-object-versions":
    print((root / "versions.json").read_text())
elif a[1] == "get-object":
    pathlib.Path(a[-1]).write_bytes((root / "objects" / opt["--key"] / opt["--version-id"]).read_bytes())
    print("{}")
else:
    sys.exit(2)
'''


def test_documented_download(c: Case) -> None:
    """The commands in services/ws10-courier/INTERFACE.md, "For the auditor", give what `--outside`
    reads, and no name from the bucket becomes a path outside DIR."""
    sh = shutil.which("bash") or shutil.which("sh")
    if os.name == "nt" or not sh:
        print("  (skip) test_documented_download: needs a POSIX shell")
        return
    text = (ROOT / "services" / "ws10-courier" / "INTERFACE.md").read_text(encoding="utf-8")
    block = text.split("tools/test_verify_outside.py runs this block", 1)[1].split("```sh\n", 1)[1].split("```", 1)[0]
    bucket = Outside(c.tmp, version_paths=True)
    shutil.rmtree(c.volume)
    c.volume.mkdir()
    c.send(bucket)
    evil = [{**bucket.versions[0], "Key": k, "VersionId": v} for k, v in (
        ("../../evil", "v0"), (bucket.versions[0]["Key"], "../../../../evil"), ("$(touch evil)", "null"), ("x; touch evil", "null"))]
    genuine = [{**v, "VersionId": v["VersionId"] + "-abc"} for v in bucket.versions]
    for v in genuine:
        path = bucket.dir / "objects" / v["Key"]
        (path / v["VersionId"].removesuffix("-abc")).rename(path / v["VersionId"])
    bucket.write_list(Versions=genuine + evil)
    home = Path(tempfile.mkdtemp(dir=c.tmp))
    (home / "bin").mkdir()
    (home / "bin" / "aws").write_text(AWS % sys.executable)
    (home / "bin" / "aws").chmod(0o755)
    (home / "work").mkdir()
    env = {**os.environ, "FAKE_BUCKET": str(bucket.dir), "PATH": f"{home / 'bin'}{os.pathsep}{os.environ['PATH']}"}
    r = subprocess.run([sh, "-c", block], cwd=home / "work", env=env, capture_output=True, text=True, timeout=60)
    check(r.returncode == 0, f"the commands run: {r.returncode} {r.stderr[-500:]}")
    got = sorted(p.relative_to(home / "work").as_posix() for p in (home / "work").rglob("*") if p.is_file())
    check(got == sorted(["outside/versions.json", *(f"outside/objects/{v['Key']}/{v['VersionId']}" for v in genuine)]), f"{got}")
    check(not [p for p in c.tmp.rglob("evil")], "nothing outside DIR")
    code, text = run(c, c.packages[-1], home / "work" / "outside")
    check(FOUND in text and "arrived" in text, f"--outside reads it: {code} {text}")
    bucket.write_list(Versions=genuine)
    code, text = run(c, c.packages[-1], bucket.dir)
    check(code == 0 and FOUND in text, f"and without the made-up names it is complete: {code} {text}")
    # an object that does not fit its name: named, and the documented way to check the rest without it
    key, bad = genuine[0]["Key"], b"{}"
    (bucket.dir / "objects" / key / "bad.1").write_bytes(bad)
    (bucket.dir / "objects" / key / "bad\x1b[2J").write_bytes(bad)
    bucket.write_list(Versions=[*genuine, {**genuine[0], "VersionId": "bad.1", "Size": len(bad)}])
    code, text = run(c, c.packages[-1], bucket.dir)
    check(code == 3 and f"does not fit its name: {key}/bad.1\n" in text and "\x1b" not in text, f"named: {code} {text!r}")
    (bucket.dir / "objects" / key / "bad\x1b[2J").unlink()
    rest = (ROOT / "services" / "ws10-courier" / "INTERFACE.md").read_text(encoding="utf-8").split("runs this block, too", 1)[1]
    block = "\n".join(ln[3:] for ln in rest.split("```sh\n", 1)[1].split("```", 1)[0].splitlines())
    r = subprocess.run([sh, "-c", block], env={**env, "DIR": str(bucket.dir), "KEY": key, "VERSION": "bad.1"},
                       capture_output=True, text=True, timeout=60)
    check(r.returncode == 0, f"the commands run: {r.returncode} {r.stderr[-500:]}")
    code, text = run(c, c.packages[-1], Path(f"{bucket.dir}-rest"))
    check(code == 0 and FOUND in text, f"the rest passes: {code} {text}")
    check(run(c, c.packages[-1], bucket.dir)[0] == 3, "the full download stays as it was")


def test_names_are_the_couriers(c: Case) -> None:
    """The verifier reads the names that the courier gives, without its code."""
    for f in c.out.files():
        m = ve._KEY_TAIL.search(f.relative_to(c.out.dir / "objects").as_posix())
        msg = json.loads(f.read_bytes())
        check(m and m.group(1) == seal_tiles.tenant_dir_name("acme") and int(m.group(2)) == msg["tree_size"], f"{f}")
    biggest = max(len(f.read_bytes()) for f in c.out.files())
    check(biggest * 4 < ve.MAX_OBJECT, f"a message of {biggest} bytes is far below the limit")


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="verify-outside-"))
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            c = Case(tmp)
            c.send()
            for n in (2, 3, 2):
                c.more(n)
                c.send()
        check(len({size_of(p) for p in c.packages}) == 4 and len(c.out.files()) == 4, "four packages, four copies")
        for name, fn in list(globals().items()):
            if name.startswith("test_") and callable(fn):
                before = len(FAILS)
                try:
                    with mock.patch.dict(os.environ):
                        fn(c)
                except Exception:  # noqa: BLE001 -- the other tests still run, and the report names this one
                    FAILS.append("it ends with " + traceback.format_exc()[-600:])
                FAILS[before:] = [f"{name}: {f}" for f in FAILS[before:]]
        c.close()
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    if FAILS:
        print(f"[FAIL] verify --outside: {len(FAILS)} failure(s)")
        for f in FAILS[:40]:
            print("  -", f[:1500])
        return 1
    print("[OK] verify --outside: another root at one size, two histories and no consistency fail; newer than the newest copy, "
          "a gap, no copies and an incomplete download are \"cannot be checked\" (exit 3); arrival times only from the "
          "bucket's list; the warning always; what is not signed is never a pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
