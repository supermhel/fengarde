# changelog.d: one file per change

**Do not edit `CHANGELOG.md` in a pull request.** Add a file here instead. Two PRs that each
add their own file never conflict; two PRs that both insert text into `CHANGELOG.md` always do.

## File name

`<pr-or-branch>.<type>.md`

- `<pr-or-branch>`: the PR number (`257`) or a branch-like slug (`wp-console-sources`).
  Letters, digits, `-` and `_` only, so write `/` in a branch name as `-`.
- `<type>`: `added`, `changed`, `fixed`, `security` or `docs`.

Examples: `257.fixed.md`, `wp-rd1-sandbox.added.md`. A PR may add several files.

## Content

Markdown bullets, nothing else. Continuation lines and code blocks are indented under their
bullet. No headings: the type in the file name picks the section.

```
- `tools/example.py`: what changed, and what a user or operator notices. Say how it was
  proven (test name, run) and what is not covered.
```

## Check

```sh
python tools/changelog.py --check
```

This runs in the gate (`run_all_tests.sh`) with the other documentation checks.

## Release

**First, in a pull request of its own:** renew
[docs/security/threat-assessment.md](../docs/security/threat-assessment.md) for the state you release (its last section
says how), and set the new date and commit at its top. It cannot go into the release PR, because the guard below allows
nothing else there. No check enforces this step.

Then fold the fragments:

```sh
python tools/changelog.py --build 0.13.0
```

This folds every fragment into `CHANGELOG.md` under `## [0.13.0] - <today>` (sections: Added,
Changed, Fixed, Security, Docs), moves the `[Unreleased]` compare link at the foot of the file
forward, and deletes the fragment files. Entries still sitting under
`## [Unreleased]` from before this directory existed move into the same release. Commit both
changes in one release PR.

`--build` needs at least one fragment, and the guard needs at least one consumed fragment, so a
release made only from legacy `[Unreleased]` text isn't supported. On the first release that
legacy text keeps its own `### ...` headings below the fragment sections, even where a title
repeats; leave it that way, the guard expects it unchanged.

**After the release PR is merged:** the maintainer signs the version tag and pushes it, step by step in
[docs/guides/signing-a-release.md](../docs/guides/signing-a-release.md). Read the warning there first. While the tag
ruleset "Release tags" is active, nobody can move or delete a `v*` tag on GitHub, so a wrong one can only be followed by
a new version.

## The CI guard, and its one exception

The `changelog-guard` job fails a PR that edits `CHANGELOG.md`. The exception is a **release
PR**, recognised by its diff, which is what `--build` produces:

- a new `## [x.y.z]` heading directly under `## [Unreleased]`, and at least one deleted fragment;
- the text of every deleted fragment, and any legacy `[Unreleased]` text, unchanged under that
  heading (you may add text there, such as an introduction);
- nothing else changed, apart from the `[Unreleased]` and new-version compare links.

To reword an entry, change its fragment in an ordinary PR before the release. No label is
involved. A correction to an already released entry goes into the next release PR.

Transition: PRs numbered up to `LAST_PRE_FRAGMENT_PR` in `tools/changelog.py` (#272) may still edit
`CHANGELOG.md`; the guard only prints a warning for them. PRs opened after #257 merges use `changelog.d/`.
