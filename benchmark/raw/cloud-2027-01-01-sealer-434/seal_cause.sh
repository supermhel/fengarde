#!/bin/bash
# Is the file check of pull request 434 the cause? bash seal_cause.sh TREES_DIR. `c50832da-nocheck` is that tree with `TenantLog.check_files` doing nothing.
here=$(cd "$(dirname "$0")" && pwd); T=$1; N=$(mktemp -d)
cp -r "$T/c50832da" "$N/c50832da-nocheck"
python - "$N/c50832da-nocheck/services/ws10-sealer/log_store.py" <<'P'
import sys
t = open(sys.argv[1]).read()
a = '        """`check_files`, with the tenant in the reason."""\n'
assert t.count(a) == 1
open(sys.argv[1], "w").write(t.replace(a, a + "        return\n"))
P
{ echo "# date: $(date -u +%FT%TZ)"; for i in $(seq 1 8); do
  if ((i % 2)); then o="be24e6e3 c50832da c50832da-nocheck"; else o="c50832da-nocheck c50832da be24e6e3"; fi
  for t in $o; do d=$T; [ "$t" = c50832da-nocheck ] && d=$N; python "$here/seal_small.py" "$d/$t" "$t"; done; done; } > "$here/seal_cause.txt"
rm -rf "$N"
