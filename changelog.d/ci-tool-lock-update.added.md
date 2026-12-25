- A monthly CI job (`tool-lock-age.yml`) turns red when the CI tool locks were last upgraded more than 30 days ago, and
  says what to do. It only reads the repository. `python tools/check_lock_markers.py --upgrade` does the upgrade: it
  takes no release younger than 14 days, moves no pin back and records the date. Automatic updates stay off. Guide:
  `CONTRIBUTING.md`, "Monthly upgrade of the CI tools". Proven by `tools/test_check_lock_markers.py` with fixed dates.
