- CI tool locks (`.github/ci-requirements/`): restored the environment markers Dependabot relocks had dropped
  (`librt` in `quality.txt`; the `typing-extensions` pin for Python below 3.13 in `cyclonedx.txt`). New offline
  gate check `tools/check_lock_markers.py` fails a lock whose markers differ from the recorded uv output.
