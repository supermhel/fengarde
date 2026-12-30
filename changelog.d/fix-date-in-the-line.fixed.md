- WS-2: `linux_ssh`, `cef`, `dns_query`, `siemens_netsyslog` and `ruggedcom_ros` date an event by the date in the line.
  They used the time of receipt, so a line of 31 December that arrived on 1 January was dated 1 January, and one that
  waited two hours in a buffer was two hours late. The year rule is the one of `generic_syslog`; a date that does not
  exist, or lies more than 7 days before or 1 day after receipt, is not used, and without a good one the time of receipt
  counts. CEF uses `end`, else `rt`, else `start`, else the syslog header. Such an event has `siem.time_from_line: true` (additive field).
- **Check your hosts' time zone.** A date without a zone is read as UTC, as everywhere in FENGARDE. sshd events of a host
  that writes local time used to have the right time (that of receipt) and are now off by its zone; `siem.clock_skew_ms`
  shows by how much. Send dates with a zone, or run the host's syslog daemon in UTC (`docs/guides/syslog-tcp.md`, "Which
  time an event gets").
- WS-4 counts these events at their time of receipt, as before, so a sender's wrong or false clock moves none of them out
  of a detection window, nor a night logon into office hours (`outside_hours`, the learned hours of an account). `FENGARDE_WINDOW_TIME_SOURCE=event` (replay) now uses the date of the line for them.
- Alerts about these events (WS-4 and WS-5) are dated by the time of receipt, so one burst whose lines carry different
  dates is one alert document, dated today (`tools/test_alert_time_of_line_date.py`).
- Evaluation: a time shift or mirror (`eval/adversarial/mutate_generic.py`) now also moves the date in a text line, and
  the clock-forging probe forges it: a stretched sshd burst is still found by default and is lost only under
  `FENGARDE_WINDOW_TIME_SOURCE=event`. Four cases of the frozen unseen triage set get a time 200 ms earlier.
- Proven by `services/ws2-normalization/test_date_in_the_line.py` (New Year, buffer, every form, a burst and a beacon with
  wrong clocks through WS-2 and WS-4) with synthetic lines. Not tried with a Siemens device or a CEF appliance.
