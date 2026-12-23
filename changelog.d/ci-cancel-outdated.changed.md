- CI: a new push to a pull request cancels the runs for its previous commit in all six workflows that run on pull
  requests (so far only the fuzz workflow did). Runs on `main`, scheduled and manual runs are never cancelled.
