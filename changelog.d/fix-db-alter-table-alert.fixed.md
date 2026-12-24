- `db_audit`: a plain change of structure (for example `ALTER TABLE accounts ADD COLUMN note text`) no longer
  raises the critical "Privileged database operation on a banking DB" alert. It is stored as Datastore
  Activity 3 Update, medium; dropping a column is 4 Delete, critical. `SET ROLE` and
  `SET SESSION AUTHORIZATION` are now privileged operations and do raise it. The statement is only read this
  way when `operation` holds all of it and every part is understood: a bare `ALTER TABLE` command tag, an
  unknown clause or `CASCADE` still alerts. Proven by `parsers/test_db_audit.py` (parser, rule engine and
  scorer); not checked against audit logs captured from a real database.
