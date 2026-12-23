- **Failed logons from three sources are counted.** The brute-force, password-spray and credential-stuffing
  rules did not count failed logons from AWS CloudTrail console sign-ins, n8n or OPC UA. They do now. A failed
  n8n logon with no address also records the reporting host, when the sender names one.
