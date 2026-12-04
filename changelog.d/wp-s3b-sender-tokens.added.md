- Hardened profile: per-sender HTTP ingest tokens (roadmap S3b item h). `tools/hardened_env.py --add-sender <id>`
  issues a token into `infra/hardened.env` and prints the id only; `--revoke-sender <id>` removes it. Both rewrite
  the env file owner-only. A one-shot `ingest-sender-tokens` service is the only container that receives the
  tokens; it writes ws1's tokens file (uid 10001, mode 0400) into a named volume that ws1 mounts read-only, and
  `make up-hardened` re-renders it and restarts ws1 when the list changed. `tools/test_sender_tokens_hardened.py`
  (gate and the Windows env-file job) checks that no other container gets a token, also through
  `docker compose config`, and the add and revoke rules. Live run by hand on 2026-12-04
  (`docs/hardened-profile.md`): sender token 200 with `siem.sender.auth.id` indexed, revoked token 401, shared
  token unaffected. Not covered yet: rotation by `make rotate-hardened`, and the CI hardened-boot check.
