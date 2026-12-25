- Console opened before the stack is ready: it now says that it is waiting for the indexer (WS-3) and no longer asks
  for a reload. It asks again after 2 s, then with a growing pause of at most 10 s (before: every 2 s for ever).
  - A page that got no answer at all while it waited (nginx down too) opened the console as if there were no sign-in,
    and on an install with one it stayed on "data unavailable" until it was reloaded. It now keeps waiting.
  - A refusal (401, 403) is an answer and is not asked again.
  - Checked by `src/lib/session.test.ts` and, in a browser on a live stack, by the new
    `tools/console_e2e/early_open.mjs`, which also looks for the demo's alarm in the default range of 24 h. That check
    is run by hand, not in CI.
  - Not covered: a page opened before port 8080 answers is the browser's own error page and needs a reload.
