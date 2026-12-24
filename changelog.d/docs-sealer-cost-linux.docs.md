- What the evidence sealer costs is now also measured on Linux, on one **shared cloud machine**, next to the Windows
  figures (ADR-013 Amendment 3, `services/ws10-sealer/INTERFACE.md`, `docs/guides/sizing.md`). The signed tail record
  took 0.3 to 0.5 ms in the median per batch of 100, about 0.2 ms of it computing; the full open of 100,000 document
  leaves took 3.1 to 6.7 s. That machine's `fsync` (0.03 to 0.06 ms) never empties the disk's write cache, so the batch figures
  do not size a server: a real `fsync` comes on top. Not measured: a disk with a real flush, a journal, a start with a
  cold cache. No behaviour changes.
