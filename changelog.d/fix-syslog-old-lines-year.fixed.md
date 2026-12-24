- WS-2, syslog lines without a year (RFC 3164): a line more than half a year old keeps the year of receipt, for example
  a line of May that arrives in December from a container log read from its start. Last year is used only when that
  date is closer to receipt, and next year only when the line is at most one day ahead of receipt (a fast clock, or a
  zone ahead of UTC). A line that is really more than a year old cannot be recognised. Proven by
  `services/ws2-normalization/test_syslog_new_year.py` with synthetic lines, not on a live stack.
