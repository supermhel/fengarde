- `db_audit`: a plain change of structure (for example `ALTER TABLE accounts ADD COLUMN note text`) no longer
  raises the critical "Privileged database operation on a banking DB" alert. It is stored as Datastore
  Activity 3 Update, medium; dropping a column is 4 Delete, critical. The statement is only read this way when
  `operation` holds all of it, up to 2048 characters, and every part is understood: a bare `ALTER TABLE` command
  tag, an unknown clause, `CASCADE`, `FOREIGN KEY`, `REFERENCES` or `CHECK` still alerts.
- `db_audit`: `SET ROLE` and `SET SESSION AUTHORIZATION` are now privileged operations, also when the rest of the
  text is not understood. `SET ROLE NONE`, `RESET ROLE` and `SET SESSION AUTHORIZATION DEFAULT` stay quiet, as they
  only go back to the login's own rights.
- `db_audit`: a text over 384 characters is not read for a role switch. If it holds the words SET and ROLE (or
  AUTHORIZATION) and could hold a switch (a `;` before its end, or a start that is `SET` or no word), it alerts,
  whatever it does with them (a long `SET ROLE NONE` included), and its message says that it was too long to read. A
  long single `UPDATE`, `INSERT` or `CREATE` without a `;` stays as before. All limits: `services/ws2-normalization/INTERFACE.md`.
  Proven by `parsers/test_db_audit.py` (parser, rule engine and scorer); not checked against audit logs captured
  from a real database.
