#!/bin/bash
# the demo burst with a current timestamp: does it then show in the console? (running default stack, project fglc)
S=${WORK:?set WORK to a scratch directory}; cd "${REPO:?set REPO to the checkout}"; export COMPOSE_PROJECT_NAME=fglc NODE_PATH=$(npm root -g); O=$S/raw/g2/console/demo-now.txt
F="-f infra/docker-compose.yml -f $S/ca/nomemlock.yml"
date -u +%FT%TZ > $O; NOW=$(( $(date +%s)/60*60 ))
docker compose $F run --rm -e FEEDER_BASE_S=$NOW devkit-feeder >> $O 2>&1
node $S/tools/console_time.cjs 198.51.100.23 $(date +%s%3N) 30 $S/raw/g2/console/demo-now.png >> $O 2>&1; cat $O
