# Governance

How decisions are made in FENGARDE, how merges happen today, and how a contributor earns review
rights. Written for the project as it is: **one maintainer**, no company, no paid review.

## Roles

| Role | Who today | What they can do |
|---|---|---|
| **Maintainer** | 1, listed in [MAINTAINERS.md](MAINTAINERS.md) | Merge, release, decide scope and roadmap, grant the roles below. |
| **Reviewer** | none yet | Their approval counts as the required review on a pull request in their areas. |
| **Contributor** | anyone with a merged pull request | Open issues and pull requests, review others' pull requests (non-binding). |
| **User / evaluator** | anyone | Run FENGARDE and report results ([TESTING.md](docs/guides/testing.md)), check claims ([REPRODUCE.md](docs/guides/reproduce.md)). |

If the maintainer is away, merges, releases and security fixes wait. There is no second person who could do them within
a week (stated by the owner on 2026-12-25).

## Contributor ladder

Each step has written criteria so nobody has to guess what is expected. Steps are granted by the
maintainer, recorded in a pull request that edits [MAINTAINERS.md](MAINTAINERS.md), and can be stepped
back from at any time. **Owner decision (roadmap R6): the ladder is the only route. There is no paid review
and no review swapping ("I approve yours, you approve mine").** A review is worth something only when the
reviewer has shown they can find real problems.

### 1. First contribution

- Pick an issue labelled [`good first issue`](https://github.com/supermhel/fengarde/labels/good%20first%20issue),
  or start with a parser or rule ([CONTRIBUTING.md](CONTRIBUTING.md) walks through both, no Docker needed).
- Done when one pull request is merged that follows the PR rules in CONTRIBUTING.md: tests green,
  a test for new behaviour, DCO sign-off on every commit, no claim stronger than its evidence.

### 2. Regular contributor

Criteria, all of:

- at least **3 merged pull requests** beyond typo fixes, over **at least 2 months**;
- at least one of them changed behaviour and came with a test that fails without the change;
- at least **3 written reviews** on other people's pull requests that raised a concrete point (a bug, a
  missing test, an overclaim), whether or not the point was accepted;
- no history of overstating results (an honest "it did not work" is a plus, not a minus).

What changes: you are asked to review pull requests in areas you have worked on. Your review is still
non-binding; it is how you build the record for step 3.

### 3. Reviewer

Criteria, all of:

- regular contributor for at least **3 months**;
- at least **5 reviews** in which you found a problem that the author then confirmed and fixed (the
  pull request thread is the record);
- for a security-relevant area (rule engine, `contracts/rules/`, auth/RBAC/sessions, the evidence
  package, CI and release workflows): at least one confirmed finding in that area;
- you have read [SECURITY.md](SECURITY.md) and agree to handle vulnerability reports privately.

What changes: you are listed in MAINTAINERS.md with your areas and added to
[`.github/CODEOWNERS`](.github/CODEOWNERS) for them, and **your approval counts as the one required
review** on pull requests in those areas. You may not approve your own pull request or one you co-wrote.

### 4. Maintainer

Not open yet. Once there are two or more reviewers, the maintainer will propose criteria for a second
maintainer in a pull request to this file.

## Merge policy while there is a single maintainer

Branch protection on `main` requires a pull request, every required CI check green, and **one approving
review**. GitHub does not let an author approve their own pull request, and today there is no second
person qualified to review. So, stated plainly:

- **Merges to `main` use an admin bypass** of the required-review rule. The bypass skips only the
  missing human approval; required CI checks still have to pass.
- **Each bypass needs the owner's recorded OK for that pull request, given before the merge**: the
  owner's own written approval naming that pull request, either as a comment on it or as an explicit
  message to the agent doing the merge (quoted on the pull request when the merge happens). **A merge by
  the owner's account is not by itself evidence of an OK**: AI sessions run `gh` with the owner's
  credentials, so a merge event cannot show who decided. An OK for one pull request does not carry over
  to another, and no automation merges with the bypass without that written OK.
- Before the owner's OK, the change gets an **independent review** that did not write the change (today
  usually an AI review run in a separate session, with its findings posted to or linked from the pull
  request). That review is recorded, but it is **not** the qualified second reviewer this policy is
  waiting for, and the project does not present it as one.
- **Release tags are fixed.** A tag ruleset covers `v*`: nobody, the owner included, can move or delete such a tag
  while the ruleset is active (read 2026-12-25). `main` itself has classic branch protection, not a ruleset, and its rules do not bind the admin
  account. That is what makes the bypass above possible.
- No force-push to `main`, no squashing away someone else's DCO sign-off, no merge with a red required check.

**When this ends:** as soon as one person reaches step 3, their approval is required as normal and the
admin bypass is no longer used for routine merges. The only exception then is an urgent security fix
when no reviewer answers in time; such a merge says so in its description and gets a review afterwards.

## Results published about FENGARDE: the `author-verified` label

Numbers and findings about FENGARDE (detection rates, throughput, a claim checked, a run report with
measurements) are only as good as the number of people who have rerun them. The convention:

- **From this pull request on**, a result that **only its author has run** is marked **`author-verified`**:
  the label on its issue or pull request, and the words "author-verified" next to the result where it is
  published (README, docs, a write-up). This includes the maintainer's own results.
- **Not applied yet to existing numbers.** Almost every number already in the README and docs has been
  run only by the maintainer, but none carries the marker yet; marking them is a follow-up. Until then,
  read an unmarked number in this repository as author-verified, not as reproduced.
- When **someone else reruns it** following [REPRODUCE.md](docs/guides/reproduce.md) and posts their run (commands,
  commit, output), the result is marked **reproduced by @name** with a link to that run, and the label
  is removed. A rerun that disagrees is posted next to the original, not instead of it.
- The label says nothing bad about a result. It tells the reader how many people have checked it.

Each public claim's status and evidence is tracked in [CLAIMS.md](docs/CLAIMS.md); this label is about who has
run it, not whether it holds.

## Decisions

The maintainer decides, in the open: scope and roadmap changes go through an issue or pull request,
architecture decisions are written as ADRs in [`docs/design/adr/`](docs/design/adr/), and status lives in
[SSOT.md](SSOT.md). Disagreement is welcome on the pull request or issue; the code of conduct
([CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)) applies everywhere.

Changes to this file go through a pull request like any other change.
