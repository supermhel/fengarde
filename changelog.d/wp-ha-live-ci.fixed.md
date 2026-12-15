- **HA profile: the app services now wait for a Sentinel before they start.** In `infra/docker-compose.ha.yml`
  every bus service (ws1-ws6, ws8, ws9, ws10-sealer) waited only for `redis-1`, so it could start before any
  Sentinel answered. CI job `ha-live` caught it: ws6-inventory's bus thread called `Bus()` 6 s before the
  Sentinels came up, `discover_master()` raised `MasterNotFoundError`, and the thread died without a restart
  while the API process lived on, so the container stayed unhealthy. Each of these services now also waits for
  `redis-sentinel-1` to be healthy (its healthcheck passes only once it answers `get-master-addr-by-name`).
- **HA profile: the Redis nodes, Sentinels, OpenSearch nodes and Dashboards now restart with the host.** They had no
  restart policy, while the app services carry `unless-stopped`. After a Docker daemon or host restart the apps
  came back without the cluster under them and crash-looped. All ten now carry `restart: unless-stopped`
  (`docker kill`, which ha-live and the chaos tools use, counts as a manual stop, so test kills stay down). New
  gate check `tools/check_ha_restart.py` fails if a service the HA profile runs has no policy. The Sentinel
  healthcheck now wants an IP address from `get-master-addr-by-name`, not just any output.
