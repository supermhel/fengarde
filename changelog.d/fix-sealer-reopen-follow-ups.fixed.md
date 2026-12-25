- **Evidence sealing: three small corrections around a log that waits to be opened again.** Its catch-up records are
  no longer acknowledged and dropped, they come again. `vouching` cannot briefly say true for an unverified log that is
  dropped while it is read. The verify thread's back-off starts anew after every reopen that succeeds.
