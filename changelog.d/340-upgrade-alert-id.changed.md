- **Upgrade note (#340, WS-4):** a stateful alert whose `group_by` value is longer than 128 characters
  now gets the id `rule:tenant:#len:sha256:bucket` instead of embedding the value. Shorter values keep their
  id byte for byte. For such an alert whose window is open during the upgrade, the next emission after the
  upgrade is stored under the new id, so it appears once as a second alert (one-time duplicate); later
  emissions stay idempotent. Nothing to run; the old alert stays readable under its old id. Proven by
  `services/ws4-detection/test_alert_id_long_group.py`.
