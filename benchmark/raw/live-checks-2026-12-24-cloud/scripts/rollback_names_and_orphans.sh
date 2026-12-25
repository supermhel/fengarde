#!/bin/bash
# Second look after the outside review: volume names (base and homelab) and orphans when another project's folder is also called infra.
. "$(dirname "$0")/rollback_lib.sh"; T=$O/12-after-review.txt
other() { docker compose -f $S/other/infra/docker-compose.yml "$@"; }
mkdir -p $S/other/infra; printf 'services:\n  unrelated:\n    image: busybox:1.36\n    command: sleep 3600\n' > $S/other/infra/docker-compose.yml
own() { docker ps -a --filter label=com.docker.compose.project=infra --format '{{.Names}} | {{.State}} | {{.Label "com.docker.compose.project.working_dir"}}' | sed "s#$S#WORK#" | sort; }
{ step "a copy from a volume name that does not exist"; mkdir -p $S/other/st; docker run --rm -v no_such_volume_ws3:/src:ro -v $S/other/st:/dst alpine cp -a /src/. /dst/; echo "exit $?, files copied: $(ls -A $S/other/st | wc -l), volume now exists: $(docker volume ls -q | grep -c no_such_volume_ws3)"; docker volume rm no_such_volume_ws3 >/dev/null
step "an unrelated project in another folder named infra"; other up -d 2>&1 | tail -1
step "main (d44b158), base file: start"; git checkout -q d44b158; new up -d --build > $O/12-build.log.txt 2>&1; echo "exit $?"
step "real volume names, read from the containers (base file)"
docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Destination}} = {{.Name}}{{println}}{{end}}{{end}}' $(docker compose -f infra/docker-compose.yml $OV ps -aq ws3-indexer ws6-inventory ws1-collectors) | grep .
step "rollback 1 to v0.13.0 WITHOUT --remove-orphans"; git checkout -q v0.13.0; old up -d --build >> $O/12-build.log.txt 2>&1; echo "exit $?"; grep -o "Found orphan containers ([^)]*)" $O/12-build.log.txt | tail -1
step "which container came from which folder"; own
step "remove only the ones of the failed release, by name"; docker rm -f infra-ws10-sealer-1 infra-ws10-seal-keygen-1 infra-ws10-seal-init-1; sleep 5; own | grep -E "unrelated|ws10"; probe read | tail -1
step "for comparison: the same start with --remove-orphans"; old up -d --remove-orphans 2>&1 | grep -iE "unrelated|remov"; own | grep -c unrelated
step "stop"; old down -v 2>&1 | tail -1; other down 2>&1 | tail -1; docker volume rm infra_seal-key infra_seal-log
step "homelab profile (main): volume names, containers created but not started"; git checkout -q d44b158
H="-f infra/docker-compose.yml -f infra/docker-compose.homelab.yml -f $S/ca/override.yml"; export INGEST_HTTP_TOKEN=throwaway FENGARDE_INGEST_TOKEN=throwaway
docker compose $H create > $O/12-homelab.log.txt 2>&1; echo "create exit $?"; tail -2 $O/12-homelab.log.txt
docker inspect -f '{{range .Mounts}}{{if eq .Type "volume"}}{{.Destination}} = {{.Name}}{{println}}{{end}}{{end}}' $(docker compose $H ps -aq ws3-indexer ws6-inventory ws1-collectors) | grep .
docker compose $H down -v 2>&1 | tail -1; echo done; } > $T 2>&1
