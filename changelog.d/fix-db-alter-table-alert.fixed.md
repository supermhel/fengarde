- `db_audit`: a plain change of structure (for example `ALTER TABLE accounts ADD COLUMN note text`) no longer
  raises the critical "Privileged database operation on a banking DB" alert. It is stored as Datastore
  Activity 3 Update, medium; dropping a column is 4 Delete, critical. `SET ROLE` and
  `SET SESSION AUTHORIZATION` are now privileged operations and do raise it. The statement is only read this
  way when `operation` holds all of it and every part is understood: a bare `ALTER TABLE` command tag, an
  unknown clause or `CASCADE` still alerts. `FOREIGN KEY`, `REFERENCES` and `CHECK` still alert too. A role
  switch alerts even when the rest of the text is not understood, and also when only one database's way of
  reading quotes and comments makes it a statement of its own. A statement over 8 KiB is not read: it alerts if it
  holds `set` and `role` or `authorization`, and its message says that it was too long; `SET ROLE NONE`, `RESET ROLE` and
  `SET SESSION AUTHORIZATION DEFAULT` do not, as they only go back to the login's own rights. Proven by `parsers/test_db_audit.py` (parser, rule engine and
  scorer); not checked against audit logs captured from a real database.
