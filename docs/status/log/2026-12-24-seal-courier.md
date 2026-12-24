---
date: 2026-12-24
area: [evidence]
prs: []
claims: [sealing-outside-copy]
---
# Signed checkpoints can leave the host

Before: whoever controls the host and holds the key could replace the whole sealed history unnoticed. Now an opt-in
courier (`services/ws10-courier/`, ADR-013 Amendment 4, step 4) copies every signed checkpoint to a bucket with object
lock, and `fengarde-verify --outside` compares a package with what an auditor downloaded from it. Proven by
`services/ws10-courier/test_courier.py` and `tools/test_verify_outside.py` against a server written for the test. No
real storage product was used, and the image and overlay were not booted. Off by default; every package keeps its
warning.
