- An alert that arrives a day late no longer stores its incident a second time. The second document went into the index
  of the earlier day, the console listed the incident twice, and evidence packages, graphs and reports kept reading the
  older one. ws3 now updates an incident in the index it was first stored in, as it does for entities and graphs.
  With several ws3 replicas, too: ws8 names one fixed day in every message about an incident (`incident_day`), and ws3
  files the incident and its graph under that day.
- **Upgrade notes:** nothing is converted. Update ws8 and ws3 together. New incidents made from old logs are filed under
  the day the logs arrived. Incidents that were stored twice before stay twice; how to find them and which document is
  the newer one: `docs/guides/upgrade.md`, "One document per incident".
