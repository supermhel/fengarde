# The evidence sealer with at most 10,000 leaves per checkpoint, 2026-12-30

Raw output behind the figures in `services/ws10-sealer/INTERFACE.md` (Capacity), `docs/guides/homelab.md` and
`docs/guides/sizing.md`. **One run each.** In the scripts, `SCRATCH` and `REPO` stand for local folders; set them before a repeat.

**Machine:** shared cloud machine, 4 virtual CPUs (Intel Xeon, 2.10 GHz), 15 GiB of memory, Linux 6.18, Python 3.13 outside the
containers. CPU steal was not recorded.

| File | What | Commit |
|---|---|---|
| `live-2m-steady.txt`, `live.py` | Live in the homelab profile, sealer limit 256 MiB, 200 new leaves a second: 1 million waiting leaves (289 s), then a restart with another million waiting (863 s). No kill, at most 121 MB of its own memory | working tree before `3518f0ab` was committed, same sealer code; Compose files of `08b57081` |
| `catchup-2m-steady.txt`, `catchup.py` | 2 million catch-up lines for an old log, 200 new leaves a second: 267 s, longest wait of a batch of new leaves 1.6 s, 78 MB. Without Docker, with the test signer | `3518f0ab` |
| `one-go-*.txt`, `one_go.py` | 100,000, 300,000 and 1 million waiting leaves, two per document: memory to sign them all and for the full check after it. Without Docker, with the test signer, 2026-12-29 | working tree right before `993d3f75` |

**Commands**

```sh
STEADY=200 python live.py NAME IMAGE 1000000 0 --again 1000000
python catchup.py 2000000 200
python one_go.py REPO 1000000
```

`live.py` needs the images of the stack and the sealer image to test; it starts and removes its own stack. In `live-2m-steady.txt`
"signed" means that fewer than 10,000 leaves wait, because new ones keep coming in. The first number of `peak anon/total` is the
process's own memory in MB. The second one also counts pages of mapped files, which the system can take back, so it can be above
the limit. The time for the restart includes the full check, during which nothing is signed.
