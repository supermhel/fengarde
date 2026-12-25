"""cmp.py <before> <after>: what changed between two files of dump.py."""
import json, sys
a, b = (json.load(open(p)) for p in sys.argv[1:3])
for k in ("policies", "templates", "indices"):
    gone, new = sorted(set(a[k]) - set(b[k])), sorted(set(b[k]) - set(a[k])); ch = sorted(x for x in a[k] if x in b[k] and a[k][x] != b[k][x])
    print(f"  {k}: {len(a[k])} before, {len(b[k])} after, removed={gone} added={new} content changed={ch}")
print("  policies written again (version counter moved):", sum(a["policy_versions"][x] != b["policy_versions"].get(x) for x in a["policy_versions"]), "of", len(a["policy_versions"]))
for i in a["docs"]:
    x, y = a["docs"][i], b["docs"].get(i, {})
    print(f"  {i}: {len(x)} documents before, removed={len(set(x) - set(y))} changed={sum(x[d] != y[d] for d in x if d in y)} added={len(set(y) - set(x))}")
