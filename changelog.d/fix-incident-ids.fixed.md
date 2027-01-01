- An attack that comes back no longer overwrites its old incident. When alerts of the same person, address or device
  returned after a day of silence with event times of the same day (a log uploaded in parts, a device clock that stands
  still), the new incident got the id of the old one and replaced it, with its graph and its report. It now gets an id
  of its own that ends with the time ws8 began to watch it; the old incident, its graph, report and member records
  stay. Ids of incidents that begin with current events look as before.
- **Upgrade notes:** nothing is converted, open incidents keep their id, and links stay valid. Read the day of an
  incident from `first_seen`, not from its id. Old alerts sent through the pipeline again after more than a day now make
  a second incident. Steps: `docs/guides/upgrade.md`, "Incident ids".
