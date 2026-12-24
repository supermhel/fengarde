- **Failed logons from three sources are counted.** The brute-force, password-spray and credential-stuffing
  rules did not count failed logons from AWS CloudTrail console sign-ins, n8n or OPC UA. They do now. A failed
  n8n logon with no address is counted per account only. A CloudTrail record without an ARN is now named after its
  user, not the account. A rejected OPC UA certificate is not counted as a failed logon.
