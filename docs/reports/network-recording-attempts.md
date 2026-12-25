# Network recording: every attempt

Each attempt gets its line here, pushed **before** it starts. So an attempt cannot disappear with the machine it ran on.
The first complete one counts, whatever it shows
([plan](../design/proposals/2026-12-real-network-capture.md), section 9). At most three attempts. Label of all of them:
**real recording, own cloud lab, not independent**. All times are UTC.

Machine A: one cloud session of the owner, KVM virtual machine, 4 CPUs (Intel Xeon, 2.10 GHz), 15.7 GiB RAM, kernel
6.18.44, Docker Engine 29.10.2. It was freshly booted at 18:57 on 2026-12-24. A trial of the recipe on it, with the clock
watch, passed afterwards (`20261224T190106Z-trial`).

| Attempt | Line written | Commit of the recipe | Machine | Result |
|---|---|---|---|---|
| 1 | 2026-12-24 19:19 | `fe6738a5` | A | **complete.** `20261224T191917Z-capture`, started 19:19:17, first packet planned for 19:21:00, checked 19:57:54. Checksums: [list](network-recording-attempt-1.sha256) |

[`runs/attempts.log`](network-recording-attempts-log.txt) on machine A also names three captures of 2026-12-24, 07:39 to 07:42. Nobody started them: the test
suite wrote them ([report of the trials](network-lab-trial-2026-12-24.md)).
