- **`tools/alert_labeller.py publish` stops at every word it does not know** (`tools/label_words.py`). After the
  pattern checks it looks at each word that is left, with the lab scrubber's code and list of public words, and lists
  the ones that are neither on that list nor a pseudonym, with the places (exit 3, nothing published). `publish
  --review` asks a person about each one: keep it or replace it. There is no answer for all; a pipe or pasted answers
  do not count. The answers are kept in `eval/real/words.jsonl` (git-ignored, with editor copies of it), so the next
  run asks only about new words. **A script that runs `publish` now gets exit 3 until somebody has answered.** What the
  list does not show, such as a name made of public words, is in `docs/guides/labelling.md`.
