"""Gate test for the window set. No model, no network."""
from __future__ import annotations

import json
import sys
import unittest
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import baselines as bl  # noqa: E402
import build_set  # noqa: E402
import context as ctx  # noqa: E402
import replay as rp  # noqa: E402


class WindowSet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.sets = {w: bl.load(w) for w in ("scored", "dev")}

    def test_files_equal_a_fresh_replay(self):
        """build() also checks rules, planned history, evidence paths and equal partners."""
        for which, path in build_set.FILES.items():
            self.assertEqual(build_set.read(path), build_set.render(build_set.build(which)), which)

    def test_sizes_and_balance(self):
        for which, n in (("scored", 3), ("dev", 1)):
            cases = self.sets[which]
            self.assertEqual(set(Counter(c["rule"] for c in cases).values()), {2 * n})
            self.assertEqual(len({c["rule"] for c in cases}), 20)
            kinds = Counter((c["label"], c["history"]) for c in cases)
            for k in ("none", "same", "other"):
                self.assertEqual(kinds[(bl.TP, k)], kinds[(bl.FP, k)], (which, k))

    def test_earlier_alerts_are_balanced(self):
        """Every title of another earlier alert, and the numbers of alerts, equally often on both sides."""
        for which, cases in self.sets.items():
            titles, numbers = {bl.TP: Counter(), bl.FP: Counter()}, {bl.TP: Counter(), bl.FP: Counter()}
            for c in cases:
                rows = [r for w in c["context"]["earlier_alerts_24h"].values() for r in w or []]
                titles[c["label"]].update({r["rule"] for r in rows} - set(c["request"]["reason"]))
                n = bl.named(c)
                numbers[c["label"]][(n["earlier alerts, higher of the two"], n["earlier rules"])] += 1
            self.assertEqual(titles[bl.TP], titles[bl.FP], which)
            self.assertEqual(numbers[bl.TP], numbers[bl.FP], which)

    def test_context_form(self):
        for c in self.sets["scored"] + self.sets["dev"]:
            self.assertLessEqual(len(json.dumps(c["context"])), ctx.MAX_CHARS)
            for r in c["context"]["rules"]:
                self.assertGreaterEqual(r["count"], r["threshold"])
                if "values" in r:
                    self.assertLessEqual(len(r["values"]), 10)
                    self.assertEqual(len(r["values"]) + r["values_not_shown"], r["count"])
                self.assertFalse(r["counted"].endswith("user.name") and "values" in r, "account names are never listed")

    def test_hostile_value_is_cut_and_cleaned(self):
        self.assertEqual(ctx.clean("a\n\u202eb\x1b" + "x" * 99), "ab" + "x" * 62)

    def test_no_label_words_in_the_raw_records(self):
        for which in build_set.FILES:
            for pair, side, items in build_set.plan(which):
                for item in items:
                    self.assertEqual(bl.ck.label_words_in({"r": item["envelope"]["raw"]}), set(), f"{pair['key']}/{side}")

    def test_no_person_or_host_in_both_sets(self):
        self.assertEqual(bl.problems_between(self.sets["scored"], self.sets["dev"]), [])

    def test_baselines_file_is_current(self):
        a, d = bl.analyse(self.sets["scored"], self.sets["dev"]), bl.analyse(self.sets["dev"], self.sets["scored"])
        self.assertEqual(build_set.read(bl.OUT), bl.render(a, d, []))
        self.assertEqual(a["slips"], [])

    def test_a_set_that_is_too_easy_is_not_frozen(self):
        if bl.analyse(self.sets["scored"], self.sets["dev"])["too_easy"]:
            self.assertFalse(build_set.MANIFEST.exists())

    def test_nothing_in_the_product_uses_this(self):
        for f in (rp.ROOT / "services").rglob("*.py"):
            self.assertNotIn("window_set", f.read_text(encoding="utf-8", errors="replace"), f)


if __name__ == "__main__":
    unittest.main()
