- CI installs `cryptography` pinned to the version ws10-sealer ships (input
  `.github/ci-requirements/yaml-hypothesis-redis.in`; the lock already had it). `tools/check_lane_coverage.py` now
  compares every package that a service and a CI lock both pin, not only PyYAML and redis. A version bump in a
  service's requirements file alone turns the gate red until the CI lock follows.
  The same check also fails when services ship two versions of a package CI installs, or when a pin line cannot be
  read. CONTRIBUTING.md "Dependabot relocks" says how to move cryptography, cffi and pycparser.
