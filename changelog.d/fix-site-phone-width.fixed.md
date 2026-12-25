- Project site: `/claims/` and `/attack/` were wider than a phone screen, and the part that stuck out was cut off, because
  the page does not scroll sideways. Long file names and commands now break. The area table on `/claims/` still scrolls
  inside its own box, which can now be reached with the Tab key in every browser and has a name for screen readers. The
  label "AHEAD-OF-EVIDENCE" no longer sticks out of its card. At 1440 px the
  layout is the same as before; on narrower screens some long names now wrap.
- `tools/console_e2e/pages.mjs` checks every page at 320, 360, 390, 768 and 1440 px, in both languages, light and dark;
  `--widths` runs only that part. It is run by hand, not in CI.
