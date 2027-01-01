- The sealer's memory is no longer called flat in `docs/guides/homelab.md`, both Compose files' comments and
  `services/ws10-sealer/INTERFACE.md`: it grows between Python's full garbage collections. Under the homelab profile's 256 MiB
  limit a test at about 10 events/s survived and one at about 100 events/s was killed (`benchmark/loadtest.md` section 11h). The
  limit is unchanged; pull request 432 fixed the cause afterwards (its own entry), and the guides now give these figures as history. `docs/guides/hardened-profile.md` ("about 20 MiB per tenant") and `docs/guides/capabilities.md`
  ("its memory stays flat") name it as well.
- `benchmark/loadtest.md` section 11i: 100 events/s held for 12 minutes on `main` with its changed bus code as well.
