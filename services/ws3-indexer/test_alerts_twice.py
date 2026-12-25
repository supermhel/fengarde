"""alerts_twice.py: every page is read, an incomplete answer is an error, tenants stay apart.

Zero-infra: a small imitation of OpenSearch's two answers. That the real one agrees, and that a
plain query misses alerts, is `storage/test_opensearch_live.py`.
Run: python services/ws3-indexer/test_alerts_twice.py
"""
from __future__ import annotations

import contextlib
import io
import json
import sys
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import alerts_twice  # noqa: E402

FAILS: list[str] = []
WHOLE = {"total": 3, "successful": 3, "failed": 0}


def check(cond, msg):
    if not cond:
        FAILS.append(msg)


class Fake:
    """Documents {(index, id): source}, asked as alerts_twice.py asks."""

    def __init__(self, docs, shards=None, bad_at=0):
        self.docs, self.shards, self.bad_at, self.asked = docs, shards or WHOLE, bad_at, []

    def _request(self, method, path, body):
        check(method == "POST" and path.startswith("/alerts-*/_search?allow_partial_search_results=false"),
              f"only searches of the alerts, no partial answers: {method} {path}")
        self.asked.append(body)
        shards = self.shards if len(self.asked) > self.bad_at else WHOLE
        if "aggs" not in body:
            want = set(body["query"]["terms"]["alert_id"])
            hits = [{"_index": i, "_id": d, "_source": s} for (i, d), s in self.docs.items() if s["alert_id"] in want]
            return {"_shards": shards, "hits": {"total": {"value": len(hits)}, "hits": hits[:body["size"]]}}
        q = body["aggs"]["ids"]["composite"]
        counts: dict[str, int] = {}
        for s in self.docs.values():
            counts[s["alert_id"]] = counts.get(s["alert_id"], 0) + 1
        keys = [k for k in sorted(counts) if k > (q.get("after") or {"id": ""})["id"]][:q["size"]]
        agg = {"buckets": [{"key": {"id": k}, "doc_count": counts[k]} for k in keys]}
        if keys:
            agg["after_key"] = {"id": keys[-1]}
        return {"_shards": shards, "aggregations": {"ids": agg}}


def doc(aid, **triage):
    return {"alert_id": aid, "time": 1, "triage": {"status": "new", **triage}, "event_ids": ["e"]}


def run(store, *args):
    out, err = io.StringIO(), io.StringIO()
    with mock.patch("storage.opensearch.OpenSearchStore", lambda: store), contextlib.redirect_stdout(out), \
            contextlib.redirect_stderr(err):
        code = alerts_twice.main(list(args))
    return code, out.getvalue(), err.getvalue()


def main() -> None:
    d1, d2 = "alerts-acme-2026.01.01", "alerts-acme-2026.01.02"
    docs = {(d1, f"a{i:02d}"): doc(f"a{i:02d}") for i in range(25)}
    for i in (0, 9, 10, 24):
        docs[(d2, f"a{i:02d}")] = doc(f"a{i:02d}")
    docs[(d1, "a09")] = doc("a09", status="closed", updated_at=7)
    docs[("alerts-other-2026.01.02", "a03")] = doc("a03")             # another tenant's: not a second copy
    store = Fake(docs)
    found = alerts_twice.stored_twice(store, page=10)
    check([a["alert_id"] for a in found] == ["a00", "a09", "a10", "a24"],
          f"every page is read, the last id included: {[a['alert_id'] for a in found]}")
    check([a["used"] for a in found] == [d2, d1, d2, d2], f"the triaged copy, else the newest day: {found}")

    code, out, _ = run(Fake(docs))
    check(code == 3 and out.count("WS-3 uses") == 4 and out.count("extra") == 4 and "4 alert(s)" in out, f"{code} {out}")
    code, out, _ = run(Fake(docs), "--json")
    check(code == 3 and [json.loads(x)["alert_id"] for x in out.splitlines()] == ["a00", "a09", "a10", "a24"], out)
    code, out, _ = run(Fake({(d1, "a"): doc("a")}))
    check(code == 0 and "No alert" in out, f"nothing twice: {code} {out}")
    for bad_at in (0, 1):                        # the walk, then the copies
        for shards in ({"total": 3, "successful": 2, "failed": 0}, {"total": 3, "successful": 3, "failed": 1}):
            code, out, err = run(Fake(docs, shards, bad_at))
            check(code == 2 and not out and "no answer" in err, f"a missing shard is no answer: {code} {out!r} {err!r}")

    if FAILS:
        print(f"[FAIL] alerts stored twice: {len(FAILS)} problem(s)")
        for f in FAILS:
            print("  -", f)
        sys.exit(1)
    print("[OK] alerts stored twice: all pages read, tenants apart, an incomplete answer is an error")


if __name__ == "__main__":
    main()
