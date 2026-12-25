# Baselines without AI on the window set

Computed by `eval/llm_triage/window_set/baselines.py`; do not edit by hand. Limits: [`PROTOCOL.md`](PROTOCOL.md),
section 6. 120 cases, 60 pairs. A coin gets 50 % of the cases and a quarter of the pairs.

**Limits broken: 0.**


## One field alone

| Looking only at | Best accuracy | Limit |
|---|---|---|
| score | 50.0 % | exactly 50 % |
| severity | 50.0 % | exactly 50 % |
| tier | 50.0 % | exactly 50 % |
| log source | 50.0 % | exactly 50 % |
| rules fired | 50.0 % | exactly 50 % |
| sector | 50.0 % | exactly 50 % |
| history | 50.0 % | exactly 50 % |
| outside Mon-Fri 08-18 | 50.0 % | 60.0 % |
| weekday | 50.0 % | 60.0 % |
| country | 50.0 % | 60.0 % |
| private or public source address | 50.0 % | 60.0 % |
| status | 50.0 % | 60.0 % |
| hour of day | 50.0 % | 60.0 % |
| earlier alerts of the account | 51.7 % | 60.0 % |
| earlier alerts of the address | 50.8 % | 60.0 % |
| earlier alerts, higher of the two | 50.0 % | 60.0 % |
| earlier rules | 50.0 % | 60.0 % |

"Best" means fitted with the answers in hand, so these are upper limits.

## One value, word, number or length

| Input | Rules tried | Best | Limit | Best rule |
|---|---|---|---|---|
| event alone | 1573 | 57.5 % | 65.0 % | length of actor.user.name >= 9 |
| event and context | 2558 | 57.5 % | 65.0 % | length of actor.user.name >= 9 |

## Rules that learn

Too easy from 84 cases or 34 pairs on.

| Rule | Cases right | Pairs with both right |
|---|---|---|
| counting words, event alone, pair left out | 60 of 120 | 11 of 60 |
| counting words, event alone, rule left out | 57 of 120 | 7 of 60 |
| counting words, event alone, trained on the development pairs | 66 of 120 | 9 of 60 |
| counting words and numbers, event alone, pair left out | 70 of 120 | 20 of 60 |
| counting words and numbers, event alone, rule left out | 72 of 120 | 19 of 60 |
| counting words and numbers, event alone, trained on the development pairs | 66 of 120 | 11 of 60 |
| counting words, event and context, pair left out | 50 of 120 | 6 of 60 |
| counting words, event and context, rule left out | 50 of 120 | 3 of 60 |
| counting words, event and context, trained on the development pairs | 67 of 120 | 8 of 60 |
| counting words and numbers, event and context, pair left out | 60 of 120 | 12 of 60 |
| counting words and numbers, event and context, rule left out | 59 of 120 | 7 of 60 |
| counting words and numbers, event and context, trained on the development pairs | 65 of 120 | 6 of 60 |
| two-question tree over the named fields, rule left out | 74 of 120 | 22 of 60 |

The same tree fitted on all cases with the answers in hand gets 76 cases and 23 pairs.

## History

| History | Attacks | False alarms |
|---|---|---|
| none | 20 | 20 |
| same | 20 | 20 |
| other | 20 | 20 |

## Known giveaway, found by the outside review

Harmless lists of counted values are often evenly numbered (ports 31001, 31002, ...). The rule "evenly numbered list =
false alarm, any other list = attack" gets **54 of 66 cases and 22 of 33 pairs** with lists right. (The reviewer's version
of the rule got 53 and 20.) The owner accepted the set with this fault and a stricter decision rule instead
(protocol, section 9). The pairs with lists; `x` marks those the rule solves:

| Pair | Cases | |
|---|---|---|
| common_credential_stuffing_sustained:role-mailbox | w079 w118 | x |
| common_credential_stuffing_sustained:still-going | w021 w107 | x |
| common_credential_stuffing_sustained:travelling-tablet | w012 w068 | x |
| common_dns_exfil:inner-names | w059 w114 |  |
| common_dns_exfil:random-names | w004 w109 |  |
| common_dns_exfil:reverse-lookups | w043 w104 |  |
| common_dns_tunnel_by_domain:host-names-in-queries | w019 w085 |  |
| common_dns_tunnel_by_domain:long-chunks | w005 w115 |  |
| common_dns_tunnel_by_domain:numbered-chunks | w022 w108 | x |
| common_impossible_travel:cloud-console | w063 w081 |  |
| common_impossible_travel:mailbox-taken | w007 w082 |  |
| common_impossible_travel:server-login | w003 w039 |  |
| common_lateral_movement:clerk-everywhere | w072 w084 | x |
| common_lateral_movement:key-servers | w023 w110 | x |
| common_lateral_movement:management-plane | w031 w083 | x |
| common_lateral_movement_by_source:after-spray | w064 w101 | x |
| common_lateral_movement_by_source:copied-passwords | w024 w099 | x |
| common_lateral_movement_by_source:one-notebook-many-people | w016 w033 |  |
| common_password_spray:already-inside | w053 w076 | x |
| common_password_spray:board-member | w025 w117 | x |
| common_password_spray:payroll | w066 w087 | x |
| common_port_scan:after-remote-tools | w020 w119 | x |
| common_port_scan:plant-protocols | w018 w098 | x |
| common_port_scan:services-of-a-server | w032 w049 | x |
| common_port_sweep:camera-telnet | w102 w113 | x |
| common_port_sweep:file-sharing | w044 w069 |  |
| common_port_sweep:remote-desktop | w026 w055 | x |
| common_refused_connection_scan:cameras-and-routers | w045 w054 | x |
| common_refused_connection_scan:databases | w027 w112 | x |
| common_refused_connection_scan:web-consoles | w006 w105 | x |
| ot_new_engineering_connection:after-switch-logins | w075 w090 | x |
| ot_new_engineering_connection:every-quarter-hour | w088 w095 |  |
| ot_new_engineering_connection:from-the-office | w058 w071 | x |

5 pairs hold an arguable case (at most 15). In 56 pairs part of the reason is in
`context` (at least 40).

## The 20 development pairs, for comparison

Highest single field: 52.5 %. History: none 7 and 7, same 7 and 7, other 6 and 6 (attacks and false alarms).
