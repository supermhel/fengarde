- Changing a password now ends the user's open sessions. So do a new role and a disabled account, directly in the
  session store; admins who change their own password keep the session they do it in. WS-3 `PATCH /users/{name}`
  answers 503 when the sessions could not be ended (the change is saved; send it again), and the console returns to
  the sign-in page when its session has ended. `POST /auth/mfa/enable` answers 503 in the same case, `/auth/mfa/verify`
  200 with a warning. With Redis, this takes a few round trips instead of one or two per open session. Test:
  `services/ws3-indexer/test_session_end.py`.
- WS-3 checks the access to every changing route again when the request body has arrived and right before the write, so a
  change of the account, session or key counts at once. Test: `services/ws3-indexer/test_late_write.py`.
- A new second-factor secret becomes active only with a code from that secret, and a login counts only for the second
  factor the account has at its end.
- `GET /auth/me` answers 503 instead of 401 while the session store does not answer, so the console stays open.
