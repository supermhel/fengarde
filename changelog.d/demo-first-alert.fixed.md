- Bus clean-up (`trim_acked`, both buses): nothing is deleted from a topic until every consumer group that
  `contracts/bus-topics.md` expects there is registered. Before, only registered groups counted, so on a first start
  WS-3's clean-up could delete alerts before WS-3 itself had read them (5 of 21 first starts on 2026-12-24).
  `services/shared/test_bus_trim_acked.py` checks every topic with every group as the late one, on the memory bus, on
  the Redis code with an in-process server and, on one topic, on a real Redis.
- A service that is switched off therefore keeps its topics, and Redis grows. WS-3 warns about it and names the topic
  and the group (for a group left behind by an earlier run: after an hour without a read). New setting
  `BUS_GROUPS_OFF` on `ws3-indexer`: groups that are off on purpose. The clean-up ignores them, so what they have not
  read is deleted. In the shipped Compose files every service is on, so nothing needs to be set there.
- `devkit-feeder`: the demo's brute-force burst carries the current time instead of June 2025, so the console can show
  its alert. Each start is a new burst with its own alert; `FEEDER_BASE_S` still fixes the date for a replay.
- Console: a page opened while WS-3 is still starting asks again every 2 seconds instead of staying on a sign-in form
  until it is reloaded. On an install without sign-in it then shows the console, on others the form stays.
- Measured on a shared cloud machine (`docs/reports/first-alert-2026-12-24-cloud.md`): the demo's alarm is visible in
  the console 20-21 s after `docker compose up -d`, or 69-70 s after `git clone` with nothing built, and was there in
  46 of 46 first starts. Not measured again on the laptop.
