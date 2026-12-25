---
date: 2026-12-25
area: [demo]
prs: []
claims: [try-make-demo, testing-paths]
---
# The demo claim states its times and conditions, 2026-12-25

Owner decision of 2026-12-25: "Exact text, then passed". README and testing guide name the measured times and their
conditions, and the two rows are PASS for exactly that wording. Records:
`docs/reports/demo-start-pc-2026-12-25.md` and `docs/reports/demo-and-speed-2026-12-24-cloud.md`, commit `d5206c32`.
The FAIL of `2026-12-11-live-checks-demo` was right for the old wording, "within about a minute".

| PR | On main now | Evidence | Level |
|---|---|---|---|
| none yet | With images built and the machine not overloaded: alarm in the console 42-61 s after the start on a quiet Windows laptop (5 of 5), about 21 s on a cloud machine (10 cold starts, one of 38 first starts 51 s). The first start also builds the images; one trial on the busy laptop took 453.7 s | recorded runs 2026-12-24 and 2026-12-25 | PROVEN (recorded runs, images prebuilt) |
