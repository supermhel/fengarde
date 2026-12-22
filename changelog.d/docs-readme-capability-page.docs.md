- README shortened again: the capability table moved to `docs/guides/capabilities.md`, row for row, with
  relative links rewritten for the new folder. The README keeps a short summary of what works, what is partial
  and what fails its bar or is not done. The new page is checked as the table was in the README: register rows
  (`CLAIM_PAGES` in `tools/claims.py`), rule and parser counts (`tools/check_counts.py`), the scorecard doc
  lint and the rule cascade count list. `tools/test_claims.py` shows that a changed, deleted or added row and
  a missing page fail.
- Corrected an under-claim: TLS syslog (RFC 5425, port 6514, client certificate required) ships opt-in since
  PR #322 and was still listed as planned (new register row `cap-syslog-tls`). `docs/guides/syslog-tcp.md`,
  `docs/guides/tls-profile.md`, the ws1 `INTERFACE.md`, the comments in `infra/docker-compose.tls.yml` and the
  Mittelstand page say so too. It is tested without infrastructure only. RFC 5424 stays planned.
