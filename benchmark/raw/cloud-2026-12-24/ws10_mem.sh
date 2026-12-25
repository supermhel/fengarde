#!/usr/bin/env bash
# Process memory of the sealer apart from the file cache that `docker stats` also counts. One line per 30 s until killed.
# usage: ws10_mem.sh <container> <out.tsv>
printf 'utc\tcontainer_started\tprocess_rss_mb\tcgroup_rss_mb\tcgroup_file_cache_mb\n' > "$2"
while :; do
  pid=$(docker inspect -f '{{.State.Pid}}' "$1" 2>/dev/null); id=$(docker inspect -f '{{.Id}}' "$1" 2>/dev/null)
  if [ -n "$pid" ] && [ "$pid" != 0 ]; then
    m=/sys/fs/cgroup/memory/docker/$id/memory.stat
    printf '%s\t%s\t%s\t%s\t%s\n' "$(date -u +%H:%M:%SZ)" "$(docker inspect -f '{{.State.StartedAt}}' "$1" | cut -c12-19)" \
      "$(awk '/VmRSS/{printf "%.0f", $2/1024}' /proc/$pid/status)" "$(awk '$1=="total_rss"{printf "%.0f", $2/1048576}' $m)" \
      "$(awk '$1=="total_cache"{printf "%.0f", $2/1048576}' $m)" >> "$2"
  fi; sleep 30
done
