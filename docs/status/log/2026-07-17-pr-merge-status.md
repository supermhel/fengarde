---
date: 2026-07-17
area: [governance]
prs: []
migrated: true
---
# PR / merge status

Moved verbatim from `SSOT.md` section 1 (old line 159) by the SSOT split (M2, 2026-12-16). History: true when written, not necessarily now; the current state of the area is its `SSOT.md` section 1 row.

| Fact | Value |
|---|---|
| PR / merge status | **PR #2** (`github.com/supermhel/fengarde/pull/2`, branch `claude/repo-status-plan-ehbr6k` → `main`) carried all of M1-M6 + the adversarial bug-hunt fixes above — 31 commits, 185 files, +10877/-391. **Merged 2026-07-18** after semantic conflict resolution across 14 files (`Makefile`, `CHANGELOG.md`, `SSOT.md`, `base.py`, `active_directory.py`, `cisco_asa.py`, `db_audit.py`, `generic_syslog.py`, `linux_ssh.py`, `mcp_agent.py`, `n8n_audit.py`, `opcua_audit.py`, `vmware_vsphere.py`, `windows_eventlog.py`) — `main`'s independent P2.x hardening series (cross-source severity rubric / `sector` param) and this branch's envelope-v1 work (`meta` param, tenant propagation) both touched `base_event()`'s call sites; resolution kept both params/both call-site kwargs everywhere rather than picking a side, since neither superseded the other. `services/ws4-detection/main.py` (the tenant-isolation-sensitive file) auto-merged cleanly with zero conflicts. Full test suite run post-merge before landing — see `run_all_tests.sh` output in the merge commit. |
