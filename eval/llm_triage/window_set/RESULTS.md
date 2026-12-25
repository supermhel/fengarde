# Results on the window set

Computed by `render_window.py` from the files in `results/`; do not edit by hand. Rule and limits:
[`PROTOCOL.md`](PROTOCOL.md), sections 7 and 9. In every cell the first figure is without `context`, the second with it.

## The one scored run

**No gain shown: the rule is not met.**

- (a) all 60 pairs: p = 0.1206 (needed: below 0.05), 6 pairs right with `context` (needed: 34). **Does not hold.**
- (b) 24 pairs: 6 gained, 5 lost, p = 0.5000 (needed: more gained than lost and below 0.05). **Does not hold.**

`qwen2.5:14b`, prompt P1, started 2026-12-25T09:49:12+00:00 from commit `dc763162`, 2 session(s), Ollama 0.40.25.

### The three sets

| Set | Cases right | Pairs right | Attacks found | False alarms recognised | Gained / lost | p |
|---|---|---|---|---|---|---|
| all 60 pairs | 44 / 51 of 120 | 4 / 6 of 60 | 34 / 39 | 10 / 12 | 15 / 8 | 0.1206 |
| 27 pairs without value lists | 22 / 25 of 54 | 3 / 4 of 27 | 17 / 18 | 5 / 7 | 8 / 5 | 0.2812 |
| 24 pairs of part (b) | 20 / 21 of 48 | 3 / 3 of 24 | 15 / 15 | 5 / 6 | 6 / 5 | 0.5000 |

p: paired one-sided test with the rule as unit. Without deciding: McNemar over single cases 0.1050, 0.2905, 0.5000; 14 groups of related rules 0.1621, 0.2812, 0.5000 (same order).

Answers: without `context`: benign 13, malicious 64, suspicious 43; with `context`: benign 17, malicious 71, suspicious 32.

### Other cuts, without deciding

| Set | Cases right | Pairs right | Attacks found | False alarms recognised | Gained / lost | p |
|---|---|---|---|---|---|---|
| 33 pairs with value lists | 22 / 26 of 66 | 1 / 2 of 33 | 17 / 21 | 5 / 5 | 7 / 3 | 0.2500 |
| 6 pairs the review doubts | 3 / 6 of 12 | 0 / 1 of 6 | 3 / 5 | 0 / 1 | 3 / 0 | 0.2500 |
| pairs without an arguable case | 42 / 48 of 110 | 4 / 6 of 55 | 32 / 36 | 10 / 12 | 14 / 8 | 0.1709 |

| History | Cases right |
|---|---|
| none | 15 / 16 of 40 |
| same | 15 / 19 of 40 |
| other | 14 / 16 of 40 |

### Each rule

| Set | Cases right | Pairs right | Attacks found | False alarms recognised | Gained / lost | p |
|---|---|---|---|---|---|---|
| `agent_tool_call_burst` | 0 / 2 of 6 | 0 / 0 of 3 | 0 / 2 | 0 / 0 | 2 / 0 | 0.5000 |
| `bank_mass_card_read` | 1 / 2 of 6 | 0 / 0 of 3 | 1 / 0 | 0 / 2 | 2 / 1 | 0.5000 |
| `common_beaconing` | 5 / 5 of 6 | 2 / 2 of 3 | 2 / 3 | 3 / 2 | 1 / 1 | 1.0000 |
| `common_bruteforce` | 3 / 3 of 6 | 0 / 0 of 3 | 3 / 3 | 0 / 0 | 0 / 0 | 1.0000 |
| `common_bruteforce_sourceless` | 2 / 4 of 6 | 0 / 1 of 3 | 2 / 3 | 0 / 1 | 2 / 0 | 0.5000 |
| `common_credential_stuffing_sustained` | 3 / 3 of 6 | 0 / 0 of 3 | 3 / 3 | 0 / 0 | 0 / 0 | 1.0000 |
| `common_dns_exfil` | 2 / 1 of 6 | 1 / 0 of 3 | 1 / 1 | 1 / 0 | 0 / 1 | 1.0000 |
| `common_dns_tunnel_by_domain` | 3 / 2 of 6 | 0 / 0 of 3 | 2 / 1 | 1 / 1 | 0 / 1 | 1.0000 |
| `common_impossible_travel` | 1 / 1 of 6 | 0 / 0 of 3 | 0 / 1 | 1 / 0 | 1 / 1 | 1.0000 |
| `common_lateral_movement` | 1 / 4 of 6 | 0 / 1 of 3 | 0 / 2 | 1 / 2 | 3 / 0 | 0.5000 |
| `common_lateral_movement_by_source` | 0 / 1 of 6 | 0 / 0 of 3 | 0 / 0 | 0 / 1 | 1 / 0 | 0.5000 |
| `common_password_spray` | 3 / 3 of 6 | 0 / 0 of 3 | 3 / 3 | 0 / 0 | 0 / 0 | 1.0000 |
| `common_password_spray_by_source` | 3 / 3 of 6 | 0 / 0 of 3 | 3 / 3 | 0 / 0 | 0 / 0 | 1.0000 |
| `common_port_scan` | 3 / 3 of 6 | 0 / 0 of 3 | 3 / 3 | 0 / 0 | 0 / 0 | 1.0000 |
| `common_port_sweep` | 3 / 3 of 6 | 0 / 0 of 3 | 3 / 3 | 0 / 0 | 0 / 0 | 1.0000 |
| `common_rapid_account_lifecycle` | 4 / 3 of 6 | 1 / 1 of 3 | 3 / 1 | 1 / 2 | 1 / 2 | 1.0000 |
| `common_refused_connection_scan` | 2 / 3 of 6 | 0 / 0 of 3 | 2 / 3 | 0 / 0 | 1 / 0 | 0.5000 |
| `dc_mass_vm_delete` | 1 / 0 of 6 | 0 / 0 of 3 | 0 / 0 | 1 / 0 | 0 / 1 | 1.0000 |
| `ot_netdevice_failed_logon_burst` | 3 / 3 of 6 | 0 / 0 of 3 | 3 / 3 | 0 / 0 | 0 / 0 | 1.0000 |
| `ot_new_engineering_connection` | 1 / 2 of 6 | 0 / 1 of 3 | 0 / 1 | 1 / 1 | 1 / 0 | 0.5000 |

With one rule the test can never go below p = 0.5; the column is kept for completeness.

## Choice of the prompt (20 development pairs, counts for no claim)

| Set | Cases right | Pairs right | Attacks found | False alarms recognised | Gained / lost | p |
|---|---|---|---|---|---|---|
| P1 | 14 / 18 of 40 | 0 / 2 of 20 | 12 / 13 | 2 / 5 | 4 / 0 | 0.0625 |
| P2 | 5 / 7 of 40 | 0 / 0 of 20 | 5 / 7 | 0 / 0 | 3 / 1 | 0.3125 |
| P3 | 9 / 14 of 40 | 0 / 2 of 20 | 2 / 9 | 7 / 5 | 8 / 3 | 0.0938 |

Chosen by the fixed order: **P1**.
