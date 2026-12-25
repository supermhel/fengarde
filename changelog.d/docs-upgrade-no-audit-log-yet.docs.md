- `docs/guides/upgrade.md`: the backup step says what to do when `backup.py` stops because the audit log does not exist
  yet (nobody has done an audited action): no archive was made, and without `--audit-log` one is made that names the audit log
  as not backed up. Run on a live stack in both states.
