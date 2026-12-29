"""Whether an event's ``time`` is only the claim of a text line (``siem.time_from_line``, set by WS-2)."""
from __future__ import annotations

import os


def receipt_of_line_date(event: dict) -> int | None:
    """The time of receipt of an event that is dated by the text of its line, else None. Detection uses it in place of
    ``time``, so a sender's wrong or false clock changes the date shown and never what is detected."""
    siem = event.get("siem")
    if not isinstance(siem, dict) or siem.get("time_from_line") is not True:
        return None
    received = siem.get("received_ms")
    return received if isinstance(received, int) and not isinstance(received, bool) else None


def alert_time(event: dict):
    """The ``time`` of an alert about ``event``: the event's own, but the time of receipt when only its line dates it.
    WS-3 picks the day index of an alert by it and WS-8 the start of an incident, so one burst with several clocks must
    give one time. In a replay (``FENGARDE_WINDOW_TIME_SOURCE=event``) the date of the line counts here too."""
    if os.environ.get("FENGARDE_WINDOW_TIME_SOURCE", "").strip().lower() == "event":
        return event.get("time")
    received = receipt_of_line_date(event)
    return event.get("time") if received is None else received
