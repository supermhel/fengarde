- Dependabot no longer opens routine version PRs for `.github/ci-requirements`: its resolver drops environment markers
  from the uv locks, so the PRs could not be merged. The tools are bumped by hand; security PRs still open.
