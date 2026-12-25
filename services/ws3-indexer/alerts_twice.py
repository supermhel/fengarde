"""WS-3: list the alerts that OpenSearch holds in two or more copies.

That can happen after a shard was missing (INTERFACE.md, "What a missing shard means for
a triaged alert"). For each such alert this prints every copy and which one WS-3 uses.

    python services/ws3-indexer/alerts_twice.py [--json]

It walks through ALL alert ids, page by page (a composite aggregation), so the number of
alerts makes it slower, not incomplete. A `terms` aggregation with `min_doc_count: 2` is no
substitute: each shard sends only its first few thousand ids, each of them seen once there,
and an alert whose copies are cut off on one shard is missing without an error.

It only reads: OPENSEARCH_URL (and OPENSEARCH_USERNAME, OPENSEARCH_PASSWORD,
OPENSEARCH_CA_FILE) as for WS-3. An answer without some shards is an error, not a shorter
list. Not seen: a copy written in the last second or while this runs, and a copy in a closed
index or one whose `alert_id` is not the mapped keyword.

Exit codes: 0 no alert is stored twice; 3 some are; 2 no answer.
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

from canonical import dated_base, preferred_copy  # noqa: E402

PAGE = 1000                  # ids per request; a cluster allows 10,000 buckets by default and more
HITS = 10_000                # the most a search returns (index.max_result_window)
_SEARCH = "/alerts-*/_search?allow_partial_search_results=false"


class NoAnswer(Exception):
    """OpenSearch did not give a complete answer."""


def _search(store: Any, body: dict) -> dict:
    got = store._request("POST", _SEARCH, body)
    shards = got.get("_shards") or {}
    if got.get("timed_out") or shards.get("failed") or shards.get("successful", 0) < shards.get("total", 0):
        raise NoAnswer(f"some shards gave no answer ({shards}): bring them back first (GET _cat/shards)")
    return got


def repeated_ids(store: Any, page: int = PAGE) -> dict[str, int]:
    """Every alert id that more than one document has -> how many."""
    out: dict[str, int] = {}
    after: dict | None = None
    while True:
        ids: dict[str, Any] = {"size": page, "sources": [{"id": {"terms": {"field": "alert_id"}}}]}
        if after is not None:
            ids["after"] = after
        agg = (_search(store, {"size": 0, "aggs": {"ids": {"composite": ids}}}).get("aggregations") or {}).get("ids")
        if agg is None:                          # no alert index at all
            return out
        out.update((b["key"]["id"], b["doc_count"]) for b in agg["buckets"] if b["doc_count"] > 1)
        following = agg.get("after_key")
        if not agg["buckets"] or following is None:
            return out
        if following == after:
            raise NoAnswer("OpenSearch gave the same page twice")
        after = following


def stored_twice(store: Any, page: int = PAGE) -> list[dict[str, Any]]:
    """[{alert_id, tenant's index without the day, used, copies: [...]}] for every alert that one
    tenant has more than once."""
    batches: list[list[str]] = [[]]
    room = HITS
    for aid, count in repeated_ids(store, page).items():
        if count > HITS:
            raise NoAnswer(f"{count} documents have the alert id {aid!r}; more than can be read at once")
        if count > room or len(batches[-1]) >= 500:
            batches.append([])
            room = HITS
        batches[-1].append(aid)
        room -= count
    found: dict[tuple[str, str], dict[str, dict]] = {}
    for ids in filter(None, batches):
        hits = _search(store, {"size": HITS, "query": {"terms": {"alert_id": ids}}, "track_total_hits": True,
                               "_source": ["alert_id", "time", "rule_title", "triage", "event_ids"]})["hits"]
        if hits["total"]["value"] > len(hits["hits"]):
            raise NoAnswer("copies were added while this ran: run it again")
        for h in hits["hits"]:
            found.setdefault((h["_source"]["alert_id"], dated_base(h["_index"])), {})[h["_index"]] = {
                **h["_source"], "_id": h["_id"]}
    out = []
    for (aid, base), docs in sorted(found.items()):
        if len(docs) < 2:
            continue
        copies = []
        for index, doc in sorted(docs.items()):
            kept = doc.get("triage")
            triage = kept if isinstance(kept, dict) else {}
            events = doc.get("event_ids")
            copies.append({"index": index, "id": doc["_id"], "time": doc.get("time"), "status": triage.get("status"),
                           "triaged_at": triage.get("updated_at"),
                           "events": len(events) if isinstance(events, list) else 0})
        out.append({"alert_id": aid, "indices": base, "used": preferred_copy(docs), "copies": copies})
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="List the alerts that are stored more than once. Reads only.")
    ap.add_argument("--json", action="store_true", help="one JSON object per alert")
    args = ap.parse_args(argv)
    try:
        from storage.opensearch import OpenSearchStore
        found = stored_twice(OpenSearchStore())
    except Exception as exc:  # noqa: BLE001 -- whatever fails, it must not look like "none"
        why = exc.read(600).decode("utf-8", "replace") if isinstance(exc, urllib.error.HTTPError) else ""
        print(f"alerts_twice: no answer: {type(exc).__name__}: {exc} {why}".rstrip(), file=sys.stderr)
        return 2
    for alert in found:
        if args.json:
            print(json.dumps(alert))
            continue
        print(f"alert {json.dumps(alert['alert_id'])}")
        for c in alert["copies"]:
            state = f"triaged at {c['triaged_at']}" if c["triaged_at"] is not None else "never triaged"
            print(f"  {'WS-3 uses' if c['index'] == alert['used'] else 'extra    '}  {c['index']}/_doc/"
                  f"{json.dumps(c['id'])}  status {json.dumps(c['status'])}, {state}, time {c['time']}, "
                  f"{c['events']} event id(s)")
    if not args.json:
        print(f"{len(found)} alert(s) stored more than once." if found else "No alert is stored more than once.")
    return 3 if found else 0


if __name__ == "__main__":
    sys.exit(main())
