"""shared.tenant_allowlist: the deployment's tenant allow-list (owner decision
2026-12-15). Order of sources (FENGARDE_TENANTS, the file, the built-in
default), the file format, refusals, and reloading.

Run: python services/shared/test_tenant_allowlist.py
"""
from __future__ import annotations

import json
import os
import sys
import tempfile
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import shared.tenant_allowlist as ta  # noqa: E402
from shared.tenant_allowlist import (  # noqa: E402
    ENV_FILE, ENV_LIST, FILE_NAME, MAX_TENANTS, PERSIST_NAME, TenantAllowList, TenantListError,
    TenantListSaveError, default_file,
)

FAILS: list[str] = []


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)
        print(f"  [FAIL] {msg}")


def refused(env: dict) -> str | None:
    try:
        TenantAllowList(env)
    except TenantListError as exc:
        return str(exc)
    return None


def main() -> int:
    tmp = Path(tempfile.mkdtemp(prefix="tenant-list-"))
    missing = str(tmp / "nope.txt")
    # "no file" below means the default path (default_file()) holds none; a missing file that
    # FENGARDE_TENANTS_FILE names explicitly is refused instead (owner decision, review of #329)
    patcher = mock.patch.object(ta, "default_file", return_value=Path(missing))
    patcher.start()

    # 3. no variable, no file: default (+ TENANT_ID)
    msg = refused({ENV_FILE: missing})
    check(msg is not None and "does not exist" in msg, f"a {ENV_FILE} that names a missing file is refused ({msg})")
    a = TenantAllowList({})
    check(a.tenants == frozenset({"default"}) and a.source == "default" and a.allows("default")
          and not a.allows("acme"), f"no file: only 'default' ({a.tenants}, {a.source})")
    a = TenantAllowList({"TENANT_ID": "acme"})
    check(a.tenants == frozenset({"default", "acme"}), f"no file: default plus TENANT_ID ({a.tenants})")
    check(refused({"TENANT_ID": "Bad_Tenant"}) is not None,
          "an invalid TENANT_ID is refused, not dropped")

    # 2. the file
    f = tmp / FILE_NAME
    f.write_text("# the deployment's tenants\ndefault\n\nacme   # main customer\n  beta\n", encoding="utf-8")
    a = TenantAllowList({ENV_FILE: str(f), "TENANT_ID": "gamma"})
    check(a.tenants == frozenset({"default", "acme", "beta"}) and a.source == str(f),
          f"the file: one id per line, comments and blanks skipped, TENANT_ID not added ({a.tenants})")
    f.write_text("acme\nNot Valid\n", encoding="utf-8")
    msg = refused({ENV_FILE: str(f)})
    check(msg is not None and "not a valid tenant id" in msg, f"an invalid entry refuses the whole file ({msg})")
    f.write_text("# nobody yet\n\n", encoding="utf-8")
    msg = refused({ENV_FILE: str(f)})
    check(msg is not None and "names no tenant" in msg, f"a file that names no tenant is refused ({msg})")
    f.write_text("\n".join(f"t{i}" for i in range(MAX_TENANTS + 1)), encoding="utf-8")
    msg = refused({ENV_FILE: str(f)})
    check(msg is not None and "more than" in msg, f"a file over {MAX_TENANTS} tenants is refused ({msg})")

    # 1. the variable wins
    f.write_text("acme\n", encoding="utf-8")
    a = TenantAllowList({ENV_LIST: " default , zulu ", ENV_FILE: str(f)})
    check(a.tenants == frozenset({"default", "zulu"}) and a.source == ENV_LIST,
          f"{ENV_LIST} overrides the file ({a.tenants})")
    check(refused({ENV_LIST: "default,UPPER"}) is not None, f"an invalid id in {ENV_LIST} is refused")
    check(refused({ENV_LIST: " , "}) is None and TenantAllowList({ENV_LIST: " , "}).source == "default",
          f"an empty {ENV_LIST} counts as unset")

    # refresh
    f.write_text("default\n", encoding="utf-8")
    a = TenantAllowList({ENV_FILE: str(f)})
    check(a.refresh() is False, "refresh with no change reports no change")
    f.write_text("default\nacme\n", encoding="utf-8")
    os.utime(f, ns=(1, 1))
    check(a.refresh() is True and a.allows("acme"), "refresh picks up a changed file")
    f.write_text("default\nBROKEN\n", encoding="utf-8")
    os.utime(f, ns=(2, 2))
    try:
        a.refresh()
        raised = False
    except TenantListError:
        raised = True
    check(raised and a.tenants == frozenset({"default", "acme"}), "a bad new file raises and keeps the old list")
    check(a.refresh() is False, "the same bad file is reported once, not on every refresh")
    f.unlink()
    try:
        a.refresh()
        raised = False
    except TenantListError as exc:
        raised = "is gone" in str(exc)
    check(raised and a.tenants == frozenset({"default", "acme"}) and a.stale is not None and "gone" in a.stale,
          "a loaded file that goes away raises, keeps the previous list (never a silently smaller one) "
          "and marks the list stale")
    check(a.refresh() is False and a.tenants == frozenset({"default", "acme"}), "a gone file is reported once")
    f.write_text("default\nbeta\n", encoding="utf-8")
    check(a.refresh() is True and a.tenants == frozenset({"default", "beta"}) and a.stale is None,
          "the file coming back is read and the list is no longer stale")
    st = f.stat()
    f.write_text("default\ngamm\n", encoding="utf-8")            # same size as "beta", mtime put back
    os.utime(f, ns=(st.st_atime_ns, st.st_mtime_ns))
    check(f.stat().st_size == st.st_size and a.refresh() is True and a.tenants == frozenset({"default", "gamm"}),
          "a same-size edit with the same mtime is still seen (content hash)")
    fresh = TenantAllowList({})
    check(fresh.source == "default" and fresh.refresh() is False and fresh.stale is None,
          "with no file ever read, a missing default file keeps the built-in default without an error")
    Path(missing).write_text("default\nzeta\n", encoding="utf-8")
    check(fresh.refresh() is True and fresh.tenants == frozenset({"default", "zeta"}),
          "a file that appears at the default path is read on the next refresh")
    Path(missing).unlink()
    try:
        fresh.refresh()
        kept = False
    except TenantListError:
        kept = fresh.tenants == frozenset({"default", "zeta"})
    check(kept, "once read, the default-path file going away keeps the list too")
    big = tmp / "big.txt"
    big.write_bytes(b"default\n" + b"#" * (1024 * 1024 + 1))
    try:
        TenantAllowList({ENV_FILE: str(big)})
        too_big = False
    except TenantListError:
        too_big = True
    check(too_big, "a file over 1 MiB is refused")
    b = TenantAllowList({ENV_LIST: "default"})
    check(b.refresh() is False, f"a list from {ENV_LIST} is never reloaded")

    # the last good list, kept in a service's store (review of #329, M1)
    store = tmp / "store"
    store.mkdir()
    saved = store / PERSIST_NAME
    lf = tmp / "persisted-list.txt"
    lf.write_text("default\nacme\nbeta\n", encoding="utf-8")
    p1 = TenantAllowList({ENV_FILE: str(lf)}, persist=saved)
    doc = json.loads(saved.read_text(encoding="utf-8")) if saved.exists() else {}
    check(p1.stale is None and doc.get("tenants") == ["acme", "beta", "default"],
          f"a list read from the file is saved as the last good list ({doc})")
    lf.unlink()
    p2 = TenantAllowList({ENV_FILE: str(lf)}, persist=saved)
    check(p2.tenants == frozenset({"default", "acme", "beta"}) and p2.stale is not None
          and "last good" in p2.source and "does not exist" in p2.stale,
          f"restart with the configured file missing: the saved list, stale ({p2.source}, {p2.stale})")
    lf.write_text("Not A Tenant\n", encoding="utf-8")
    p3 = TenantAllowList({ENV_FILE: str(lf)}, persist=saved)
    check(p3.tenants == p2.tenants and p3.stale is not None and "not a valid tenant id" in p3.stale,
          f"restart with the file unusable: the saved list, stale ({p3.stale})")
    check(p3.refresh() is False and p3.stale is not None, "the same bad file does not clear the stale flag")
    lf.write_text("default\nacme\n", encoding="utf-8")
    check(p3.refresh() is True and p3.tenants == frozenset({"default", "acme"}) and p3.stale is None
          and json.loads(saved.read_text(encoding="utf-8"))["tenants"] == ["acme", "default"],
          "the file fixed: its list is used and saved, the list is no longer stale")
    lf.unlink()
    p4 = TenantAllowList({}, persist=saved)               # the default path (patched: holds no file)
    check(p4.tenants == frozenset({"default", "acme"}) and p4.stale is not None and "does not exist" in p4.stale,
          f"restart with no file at the default path: the saved list, never default alone ({p4.tenants})")
    check(json.loads(saved.read_text(encoding="utf-8"))["tenants"] == ["acme", "default"],
          "a stale start does not overwrite the saved list")
    fresh_store = tmp / "store2" / PERSIST_NAME
    fresh_store.parent.mkdir()
    p5 = TenantAllowList({}, persist=fresh_store)
    check(p5.source == "default" and p5.stale is None and not fresh_store.exists(),
          "nothing saved and no file: the built-in default, and the default is not saved")
    check(refused({ENV_FILE: str(lf)}) is not None, "nothing saved and a configured file missing: refused")
    p6 = TenantAllowList({ENV_LIST: "default,zeta"}, persist=fresh_store)
    check(p6.stale is None and not fresh_store.exists(), f"a list from {ENV_LIST} is neither saved nor replaced")
    for bad in (b"{not json", b'{"version": 1, "tenants": ["Bad Id"]}', b'{"version": 9, "tenants": ["a"]}',
                b'{"version": 1, "tenants": []}', b"[" * 100_000):
        saved.write_bytes(bad)
        msg = None
        try:
            TenantAllowList({ENV_FILE: str(lf)}, persist=saved)
        except TenantListError as exc:
            msg = str(exc)
        check(msg is not None and str(saved) in msg, f"an unusable saved list is refused, never skipped ({bad[:30]!r})")
    lf.write_text("default\n", encoding="utf-8")
    try:
        p7 = TenantAllowList({ENV_FILE: str(lf)}, persist=saved)
        good_file_wins = p7.stale is None and p7.tenants == frozenset({"default"})
    except TenantListError:
        good_file_wins = False
    check(good_file_wins, "a good file is used even when the saved copy is broken (and replaces it)")
    try:
        TenantAllowList({ENV_FILE: str(lf)}, persist=tmp / "no-such-dir" / PERSIST_NAME)
        unsaved = False
    except TenantListError as exc:
        unsaved = "cannot save" in str(exc)
    check(unsaved, "a last good list that cannot be saved is an error")

    # a save that fails on refresh (review of #329, D2-1): the new list is in use, the failure is its own
    # error, and the save is retried on every refresh until it works; a restart then restores the new list
    store3 = tmp / "store3"
    store3.mkdir()
    saved3 = store3 / PERSIST_NAME
    lf3 = tmp / "list3.txt"
    lf3.write_text("default\nalpha\n", encoding="utf-8")
    q = TenantAllowList({ENV_FILE: str(lf3)}, persist=saved3)
    lf3.write_text("default\nalpha\ngamma\n", encoding="utf-8")
    outcomes = []
    with mock.patch.object(ta.os, "replace", side_effect=OSError(28, "No space left on device")):
        for _ in range(2):
            try:
                q.refresh()
                outcomes.append("ok")
            except TenantListSaveError:
                outcomes.append("save")
            except TenantListError:
                outcomes.append("list")
    check(outcomes == ["save", "save"] and q.allows("gamma") and q.stale is None and q.unsaved is not None,
          f"a failed save: the new list is in use, a save error (not a bad list), retried ({outcomes})")
    check(json.loads(saved3.read_text(encoding="utf-8"))["tenants"] == ["alpha", "default"],
          "while the save fails, the saved copy is the previous one")
    check(q.refresh() is False and q.unsaved is None
          and json.loads(saved3.read_text(encoding="utf-8"))["tenants"] == ["alpha", "default", "gamma"],
          "the next refresh saves the list in use once the disk works")
    lf3.unlink()
    q2 = TenantAllowList({ENV_FILE: str(lf3)}, persist=saved3)
    check(q2.allows("gamma") and q2.stale is not None, "a restart without the file then restores the newer list")

    # where the file is looked for
    d = default_file()
    check(d.name == FILE_NAME and d.parent.name == "tenants" and d.parent.parent.name == "contracts",
          f"the default file is contracts/tenants/{FILE_NAME} ({d})")

    if FAILS:
        print(f"[FAIL] shared tenant allow-list: {len(FAILS)} check(s) failed")
        return 1
    print("[OK] shared tenant allow-list: FENGARDE_TENANTS, then contracts/tenants/allowed-tenants.txt, then "
          "default plus TENANT_ID; invalid, empty or oversized lists refused; reload on change keeps the old "
          "list on a bad file; the last good list is saved and used, stale, on a restart without a usable file")
    return 0


if __name__ == "__main__":
    sys.exit(main())
