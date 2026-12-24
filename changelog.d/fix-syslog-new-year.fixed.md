- WS-2, syslog lines in the old format (RFC 3164, which has no year): `generic_syslog` now takes the year from the
  time of receipt (`meta.received_at`), with the neighbouring year at the turn of the year. Before, it took the year of the moment of parsing.
  - **Seen at New Year before this fix:** a line of 31 December 2026 parsed on 1 January went to
    `events-common-2027.12.31`. The console listed it as the newest event in every time range until that index was
    deleted, 90 days after its creation. A host ahead of UTC (all of Europe) writes "Jan  1 00:30" while UTC still has
    31 December; that line went to `events-common-2026.01.01`, and no recent time range showed it. Both carried a
    `siem.clock_skew_ms` of about one year. A line parsed again after New Year was stored a second time, in another
    index. sshd, Cisco ASA, DNS, CEF and Siemens lines take the time of receipt and were not affected.
  - **Detection:** no shipped rule matches a generic syslog event. For your own rules, windows already used the time of
    receipt when the two were this far apart (`siem.time_clamped`). `FENGARDE_WINDOW_TIME_SOURCE=event` and
    `periodicity` rules skipped a line dated a year ahead, and `outside_hours` saw the wrong weekday. An alert dated a
    year back could land in last year's `alerts-` index, which is deleted 365 days after its creation.
  - **Now:** the event is in the index of its own day, over New Year, after an outage of some days and on 29 February.
    Nothing changes for a line that is parsed in the year it was written, with one exception: a line of 1 January that
    is received almost a year later, on 31 December, is dated one day ahead, into the next year.
  - **Limits:** a line that is from last year and more than half a year old when it is received, or more than a year
    old, gets the wrong year, as before. A line's local time is still read as UTC. Events already stored keep their time.
- WS-2: a time that cannot be read (30 February in a syslog line, a broken `TimeCreated` in a Windows Security or
  Sysmon record) becomes the time of receipt. Before, it became the moment of parsing, which is later after an outage
  and different each time the record is parsed. `ingest_id` does not change. Proven by
  `services/ws2-normalization/test_syslog_new_year.py` with synthetic lines and a fixed clock, not on a live stack.
