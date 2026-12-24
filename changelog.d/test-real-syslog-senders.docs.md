- The guides ask for ws1's HTTP request limits to be changed before Fluent Bit is connected: with the defaults a burst ends in a
  request that ws1 refuses on every retry. They name ws1's memory with these limits, and the compose command keeps the homelab files.
- The Docker recipe no longer promises that the logins of an `sshd` in a container are read: a real one raised no alert.
- The guides also say that the event rate limit is one budget for all senders of a tenant, not one
  per sender, and that RFC 3164 times from a host that is not on UTC are wrong.
