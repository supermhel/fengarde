- ws4 lineage tracker: an exit of the right image that arrives after another image's exit marked a lifetime dead
  (`end_unknown`) no longer closes that lifetime with the later time. It used to make the dead process count as alive
  until that later exit, so a child in between linked `lifetime_tracked` to it (found by the external review of PR
  #325, F6; the bug was on `main` before). The exit is now held for a late start of its own holder. NEGATIVE case 10
  in `services/ws4-detection/test_lineage.py`.
