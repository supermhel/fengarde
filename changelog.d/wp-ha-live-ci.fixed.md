- **HA profile: the app services now wait for a Sentinel before they start.** In `infra/docker-compose.ha.yml`
  every bus service (ws1-ws6, ws8, ws9, ws10-sealer) waited only for `redis-1`, so it could start before any
  Sentinel answered. CI job `ha-live` caught it: ws6-inventory's bus thread called `Bus()` 6 s before the
  Sentinels came up, `discover_master()` raised `MasterNotFoundError`, and the thread died without a restart
  while the API process lived on, so the container stayed unhealthy. Each of these services now also waits for
  `redis-sentinel-1` to be healthy (its healthcheck passes only once it answers `get-master-addr-by-name`).
