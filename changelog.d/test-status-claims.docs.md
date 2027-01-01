- Guides, contracts documents, ADRs, README, SECURITY and CONTRIBUTING were read against the code and corrected. For operators:
  the WS-6 inventory and its API keys do persist on the shipped compose, so back them up (`docs/guides/upgrade.md`); syslog
  UDP 5514 is open on all interfaces in the demo profile; the ingest rate limits are per tenant; `make chaos` does not kill
  ws10-sealer. `docs/guides/capabilities.md` was read in part; live runs and measurements were not repeated.
