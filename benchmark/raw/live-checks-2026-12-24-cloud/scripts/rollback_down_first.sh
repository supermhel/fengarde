#!/bin/bash
# Rollback 1 as the corrected guide now says: stop the failed release with its own files first, then check out the old tag.
. "$(dirname "$0")/rollback_lib.sh"; T=$O/13-rollback-without-remove-orphans.txt; L=$O/13-build.log.txt
other() { docker compose -f $S/other/infra/docker-compose.yml "$@"; }
ready() { t=$(date +%s); until python3 - <<'PY'
import json, os, sys, urllib.request
q = urllib.request.Request("http://127.0.0.1:8080/api/auth/login", data=json.dumps({"username": "admin", "password": os.environ["FENGARDE_ADMIN_PASSWORD"]}).encode(), headers={"Content-Type": "application/json"})
try: urllib.request.urlopen(q, timeout=5)
except Exception as e: print("console not ready yet:", str(e)[:80]); sys.exit(1)
PY
do [ $(( $(date +%s)-t )) -lt 60 ] || break; sleep 2; done; }
own() { docker ps -a --filter label=com.docker.compose.project=infra --format '{{.Names}} | {{.State}} | {{.Label "com.docker.compose.project.working_dir"}}' | sed "s#$S#WORK#" | sort; }
{ step "an unrelated project in another folder named infra"; other up -d 2>&1 | tail -1
step "v0.13.0: start, write data"; git checkout -q v0.13.0; old up -d --build > $L 2>&1; echo "exit $?"; ready; probe write before 2>&1
step "upgrade to main (d44b158) as in the guide: down, checkout, up -d --build"; old down 2>&1 | tail -1; git checkout -q d44b158; new up -d --build >> $L 2>&1; echo "exit $?"; ready; probe write after 2>&1; probe read 2>&1 | head -1
step "volume names from the compose files (config)"; docker compose -f infra/docker-compose.yml $OV config | sed -n '/^volumes:/,$p'
step "rollback 1: down with the files of the failed release"; new down 2>&1 | grep -vE "Stopp|Removing"; own
step "rollback 1: checkout v0.13.0, up -d --build"; git checkout -q v0.13.0; old up -d --build > $L.2 2>&1; echo "exit $?"; grep -o "Found orphan containers ([^)]*)" $L.2 | sort -u
step "containers afterwards"; own; imgs | tail -2; ready; probe read 2>&1
step "stop"; old down -v 2>&1 | tail -1; other down 2>&1 | tail -1; docker volume rm infra_seal-key infra_seal-log; docker ps -aq | wc -l; echo done; } > $T 2>&1
