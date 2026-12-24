- The guides ask for ws1's two HTTP request limits to be raised before Fluent Bit is connected: with the defaults a burst ends in a
  request that ws1 refuses on every retry. They also say that the event rate limit is one budget for all senders of a tenant, not one
  per sender, and that RFC 3164 times from a host that is not on UTC are wrong.
