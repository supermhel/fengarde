- **Failed logons from three sources are counted.** The brute-force, password-spray and credential-stuffing
  rules did not count failed logons from AWS CloudTrail console sign-ins, n8n or OPC UA. They do now. A failed
  n8n logon with no address is counted per account only. A CloudTrail record without an ARN is now named after its
  user, not the account. For n8n this holds for the record shape in `docs/guides/shipping/n8n.md`; n8n's own log format is not parsed.
  A rejected OPC UA certificate is not counted as a failed logon, nor is the refused `CreateSession` that a server
  reports with it. A number as OPC UA status is read as a status code: 0 is Good, 0x80...... is Bad (it was the other way round).
  New alerts you may see from these three sources: a client that retries a wrong password every few seconds,
  and 8 or more accounts failing from one address within 5 minutes (a shared gateway with many typing errors).
  The first repeats every minute. `docs/guides/running-the-stack.md` says how to quiet them, and which command makes
  a changed rule or allowlist take effect on a running stack.
  Evaluation figures on the synthetic storylines change. No alert that was raised before is lost. Mutation
  robustness goes from 397 to 390 of 494 variants (AWS storyline 1.0 to 0.708): in 5 of the 7 (attempts thinned
  to 25 % or 60 %, slowed 6 times, 2 source addresses, 2 accounts) only the new credential-stuffing alert stays
  silent; in 2 (a new address for every attempt, reversed delivery) the incident links the steps less well.
  Keyed coverage goes from 161 of 297 to 161 of 299 attack alerts: two new CloudTrail alerts carry no key.
  False correlation in the AWS storyline goes from 0 to 1 (1 of 1 forbidden pair): before, it had no incident
  at all; the incident join does not check the order of alerts. The answer key of that storyline
  (`eval/twin/oracle_cloud_iam_abuse.yaml`) changes in what it expects: its failed console logins must now raise the credential-stuffing
  alert (they were a listed gap), and one incident instead of none. The other answer keys change only in the checksums of the reworded rules.
