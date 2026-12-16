- The four console recordings in `docs/video/` (attack to evidence, sign-in to settings, triage
  and NIS2 in German, connecting a device) are re-recorded against a running stack (roadmap P3),
  now with English and German captions. `/demo`, `/evaluators`, `/mittelstand` and `/mssp` load them
  as `<track>` files and show the track in the page language (English by default); each `<video>`
  also carries an MP4 download link as fallback content. The caption wording follows
  `docs/claims.yml`: the incident join is "entity-linked, not causal" (ADR-012), the evidence package
  is a hash chain rebuilt and checked when it is served, and no caption names a rule count.
  `tools/console_e2e/tourlib.mjs` writes the captions from `cue(en, de)` calls in each script, placed
  on the video's own timeline, and encodes in real time (short screencast frames are no longer
  padded, which had stretched the old videos past wall-clock time). The attack and triage chapters
  scroll the evidence result ("Verified · N blocks") into view and hold on it (`showVerified`, which
  fails the recording if the result never appears), and the attack chapter holds long enough to read
  the "entity-linked, not causal" caption. Chapters 1, 3 and 4 were recorded on a fresh stack, so the
  incident in chapter 1 holds only that recording's alarms. `pages.mjs` now checks that every embedded
  chapter has both caption tracks, that each loads as WebVTT, and that the shown track follows the
  page language. Proven by `pages.mjs` against the built site and `build_site.py --check`.
- README "Admin APIs": a rule switch no longer reads "WS-4 honours it within a request". WS-4 caches
  the tenant config until its rule-reload watcher sees the change (every 5 s in the compose stack,
  no restart; off by default outside compose), as `test_tenants.py` and `test_hot_reload.py` show;
  row `cap-admin-api` cites both. The access chapter's caption says "within seconds, no restart",
  the console's own wording. German page text and captions use the same terms (DNS-Schwall,
  Audit-Protokoll, as the console's audit view is titled).
