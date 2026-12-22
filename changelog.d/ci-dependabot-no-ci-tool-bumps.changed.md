- Dependabot no longer opens routine version PRs for `.github/ci-requirements`: its resolver drops environment markers
  from the uv locks, so the PRs could not be merged. The tools are bumped by hand; `CONTRIBUTING.md` now gives the full
  command. An advisory for them shows as a Dependabot alert; it opens a PR only if security updates are switched on.
