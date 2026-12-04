- The four console recordings in `docs/video/` (attack to evidence, sign-in to settings, triage
  and NIS2 in German, connecting a device) are re-recorded against a running stack (roadmap P3),
  now with English and German captions. `/demo`, `/evaluators`, `/mittelstand` and `/mssp` load them
  as `<track>` files and show the track in the page language (English by default). The caption wording follows `docs/claims.yml`: the
  incident join is "entity-linked, not causal" (ADR-012), the evidence package is a hash chain
  rebuilt and checked when it is served, and no caption names a rule count. `tools/console_e2e/tourlib.mjs`
  writes the captions from `cue(en, de)` calls in each script, placed on the video's own timeline,
  and encodes in real time (short screencast frames are no longer padded, which had stretched the
  old videos past wall-clock time). `pages.mjs` now checks that every embedded chapter has both
  caption tracks, that each loads as WebVTT, and that the shown track follows the page language.
  The durations on the pages are the new lengths (1:35, 1:28, 1:11, 0:44). Proven by `pages.mjs` against the built site and
  `build_site.py --check`.
