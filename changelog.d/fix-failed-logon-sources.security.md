- **Failed logons from three sources are counted.** The brute-force, password-spray and credential-stuffing
  rules did not count failed logons from AWS CloudTrail console sign-ins, n8n or OPC UA. They do now. A failed
  n8n logon with no address is counted per account only. A CloudTrail record without an ARN is now named after its
  user, not the account. A rejected OPC UA certificate is not counted as a failed logon.
  New alerts you may see from these three sources: a client that retries a wrong password every few seconds,
  and 8 or more accounts failing from one address within 5 minutes (a shared gateway with many typing errors).
  `docs/guides/running-the-stack.md` says how to quiet them.
  Evaluation figures on the synthetic storylines change. No alert that was raised before is lost. Mutation
  robustness goes from 397 to 390 of 494 variants (AWS storyline 1.0 to 0.708): in 5 of the 7 (attempts thinned
  to 25 % or 60 %, slowed 6 times, 2 source addresses, 2 accounts) only the new credential-stuffing alert stays
  silent; in 2 (a new address for every attempt, reversed delivery) the incident links the steps less well.
  Keyed coverage goes from 161 of 297 to 161 of 299 attack alerts: two new CloudTrail alerts carry no key.
  False correlation in the AWS storyline goes from 0 to 1 (1 of 1 forbidden pair): before, it had no incident
  at all; the incident join does not check the order of alerts.
