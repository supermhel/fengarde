"""Contract test for the triage improvement experiment (zero-infra, no model)."""
from __future__ import annotations

import json
import re
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import analyse_abstentions as aa  # noqa: E402
import render_improve  # noqa: E402
import run_improve as ri  # noqa: E402

CASES = ri.run_eval.load_cases()["cases"]
RULES = aa.rules_by_title()


def _values(o):
    if isinstance(o, dict):
        for v in o.values():
            yield from _values(v)
    elif isinstance(o, list):
        for v in o:
            yield from _values(v)
    elif isinstance(o, str):
        yield o


class Prompts(unittest.TestCase):
    def test_fixed_text_holds_no_case_text(self):
        fixed = (ri.VERDICT_RULES + ri.REPLY_VERDICT_FIRST + ri.REPLY_EVIDENCE_FIRST).lower()
        for c in CASES:
            e = c["request"]["event"]
            for v in [c["provenance"]["step"], *c["request"]["reason"], e["message"],
                      *_values(e.get("actor", {})), *_values(e.get("src_endpoint", {})),
                      *_values(e.get("dst_endpoint", {})), *_values(e.get("unmapped", {}))]:
                if len(v) >= 5:
                    self.assertNotRegex(fixed, r"\b" + re.escape(v.lower()) + r"\b", c["case_id"])

    def test_no_label_or_storyline_reaches_the_prompt(self):
        for c in CASES:
            for s in ri.STEPS:
                p = ri.prompt_for(s, c, RULES)
                for leak in (c["case_id"], c["provenance"]["group"], "true_positive", "false_positive", "decoy"):
                    self.assertNotIn(leak, p)

    def test_rule_facts_depend_on_the_rules_only(self):
        seen = {}
        for c in CASES:
            k = tuple(c["request"]["reason"])
            self.assertEqual(seen.setdefault(k, ri.rule_facts(c, RULES)), ri.rule_facts(c, RULES))

    def test_control_is_the_shipped_prompt(self):
        r = CASES[0]["request"]
        self.assertEqual(ri.prompt_for("S0", CASES[0], RULES), ri.llm_adapter.PROMPT_TEMPLATE.format(
            event=json.dumps(r["event"]), reasons=json.dumps(r["reason"])))


class Scoring(unittest.TestCase):
    @staticmethod
    def rows(att, fa):
        return [{"label": "true_positive", "pred": p, "margin": m} for p, m in att] + \
               [{"label": "false_positive", "pred": p, "margin": m} for p, m in fa]

    def test_always_malicious_shows_no_judgement(self):
        j = ri.judgement(self.rows([("true_positive", 1)] * 44, [("true_positive", 1)] * 10))
        self.assertEqual((j["J"], j["auc_malicious_vs_benign"], j["fisher_one_sided_p"]), (0.0, 0.5, 1.0))

    def test_perfect_split(self):
        j = ri.judgement(self.rows([("true_positive", 2)] * 4, [("false_positive", -2)] * 4))
        self.assertEqual((j["J"], j["auc_malicious_vs_benign"]), (1.0, 1.0))
        self.assertAlmostEqual(j["fisher_one_sided_p"], 1 / 70, places=4)

    def test_verdict_probs(self):
        lp = [{"token": t} for t in ('{"', "verdict", '":', ' "')] + [
            {"token": "s", "top_logprobs": [{"token": "s", "logprob": -0.1}, {"token": "sus", "logprob": -7.0}, {"token": "mal", "logprob": -2.0}]}]
        self.assertEqual(ri.verdict_probs(lp), {"benign": None, "suspicious": -0.1, "malicious": -2.0})
        self.assertEqual(ri.margin(ri.verdict_probs(lp)), 23.0)
        self.assertIsNone(ri.verdict_probs([]))


class Records(unittest.TestCase):
    def test_every_result_is_labelled_development(self):
        for f in (HERE / "results").glob("*.json"):
            d = json.loads(f.read_text(encoding="utf-8"))
            self.assertTrue(f.name.startswith("dev_"), f.name)
            self.assertEqual((d["purpose"], d["counts_for_claim"]), (ri.PURPOSE, False), f.name)
            if d["complete"]:
                self.assertEqual(ri.run_eval.score(d["rows"]), d["metrics"], f.name)
                self.assertEqual(ri.judgement(d["rows"]), d["judgement"], f.name)

    def test_results_page_is_current(self):
        self.assertEqual((HERE / "RESULTS.md").read_text(encoding="utf-8"), render_improve.render())

    def test_no_recorded_abstention_was_made_by_our_code(self):
        for name, r in aa.analyse()["runs"].items():
            self.assertEqual(r["made_abstention_by_our_code"], 0, name)


if __name__ == "__main__":
    unittest.main()
