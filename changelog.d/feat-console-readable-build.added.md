- **A console build with readable code, for developers:** `make console-readable` builds the console unminified and with
  source maps into a git-ignored folder (`docs/guides/console-debugging.md`). What ships does not change: the
  normal and the demo build stay minified and without source maps, and the gate fails when a source map turns up under
  `docs/`.
