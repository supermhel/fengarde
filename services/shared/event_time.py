"""Whether an event's ``time`` is only the claim of a text line (``siem.time_from_line``, set by WS-2)."""
from __future__ import annotations


def receipt_of_line_date(event: dict) -> int | None:
    """The time of receipt of an event that is dated by the text of its line, else None. Detection uses it in place of
    ``time``, so a sender's wrong or false clock changes the date shown and never what is detected."""
    siem = event.get("siem")
    if not isinstance(siem, dict) or siem.get("time_from_line") is not True:
        return None
    received = siem.get("received_ms")
    return received if isinstance(received, int) and not isinstance(received, bool) else None
