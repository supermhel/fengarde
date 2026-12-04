- **Hardened secrets never start with `-`.** `tools/hardened_env.py` drew every character from letters, digits,
  `-` and `_`, so about one value in 64 started with `-`. OpenSearch Dashboards' image entrypoint passes
  `OPENSEARCH_PASSWORD` as `--opensearch.password=<value>`, its CLI splits that into two arguments and refuses a value
  starting with `-` (`Extra serve options "--opensearch.password" must have a value`, exit 64), so Dashboards did not
  start; CI job `hardened-boot` failed this way on #266. Reproduced with the 2.13.0 image and a forced leading-dash
  password; the same value without the dash parses. The first character is now a letter or digit; length, alphabet
  and the four character classes are unchanged, and `tools/rotate_hardened.py` uses the same generator.
  `tools/test_hardened_env.py` renders 2000 env files and checks every value (the old generator fails it).
- **Older env files are caught before compose.** `check_open_surfaces --strict` (run by `make up-hardened`) reports
  a Dashboards password starting with `-` as OPEN `dashboards-password-option`, naming the fix: on a running stack
  `python tools/rotate_hardened.py --env-file infra/hardened.env --only OPENSEARCH_DASHBOARDS_PASSWORD`, on a stack
  that never started a fresh `tools/hardened_env.py --write`. Tested as mutation 36 in
  `tools/test_check_open_surfaces.py`, and the rotation of such a value in `tools/test_rotate_hardened.py` (fake
  stack). Only this secret is checked: it is the one known to break. Redis also gets its password on a command line
  (`--requirepass "$REDIS_PASSWORD"`), and `redis:7-alpine` takes a value starting with `-` there (tried by hand:
  an authenticated PING answers); the others reach their services through the environment or files.
