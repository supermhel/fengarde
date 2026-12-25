"""Tests of the runner and the statistic on made-up answers. No model."""
from __future__ import annotations

import itertools
import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import baselines as bl  # noqa: E402
import build_set  # noqa: E402
import prompts  # noqa: E402
import run_window as rw  # noqa: E402
import statistic as st  # noqa: E402

CASES = bl.load("scored")
PAIRS = sorted({c["pair"] for c in CASES})
STRICT = set(st.subsets(PAIRS)["strict"])


def answers(with_right, without_right) -> list:
    """Made-up rows: the two functions say for a case whether that answer is right; a wrong answer is `suspicious`."""
    return [{k: c[k] for k in ("case_id", "pair", "rule", "label")}
            | {"input": x, "verdict": st.RIGHT[c["label"]] if f(c) else "suspicious"}
            for c in CASES for x, f in (("with", with_right), ("without", without_right))]


class Statistic(unittest.TestCase):
    def test_sign_flip_equals_counting_all_patterns(self):
        for d in ([1, 2, 0, -1], [3, 3, 3], [0, 0], [-2, 1], [5, -4, 2, 2, 0, 1]):
            all_ = [sum(s * x for s, x in zip(signs, d)) for signs in itertools.product((1, -1), repeat=len(d))]
            self.assertEqual(st.sign_flip_p(d), sum(x >= sum(d) for x in all_) / len(all_))

    def test_subsets(self):
        s = st.subsets(PAIRS)
        self.assertEqual([len(s[k]) for k in ("all", "no_lists", "strict")], [60, 27, 24])
        self.assertEqual({c["pair"] for c in CASES if "values" in c["context"]["rules"][0]}, set(s["all"]) - set(s["no_lists"]))
        self.assertLessEqual(set(st.DOUBTED), set(PAIRS))
        named = {i for text in st.DOUBTED.values() for i in __import__("re").findall(r"w\d{3}", text)}
        self.assertEqual({c["pair"] for c in CASES if c["case_id"] in named}, set(st.DOUBTED))
        self.assertEqual(sorted(r for g in st.GROUPS for r in g), sorted({c["rule"] for c in CASES}))

    def test_gain_everywhere_counts(self):
        rows = answers(lambda c: True, lambda c: False)
        self.assertEqual(st.decide(rows, PAIRS), {"a_holds": True, "b_holds": True, "gain_counts": True})
        s = st.summary(rows, PAIRS)
        self.assertEqual((s["difference"], s["p"], s["with"]["pairs_right"]), (120, 2 ** -20, 60))

    def test_no_difference_never_counts(self):
        self.assertFalse(st.decide(answers(lambda c: True, lambda c: True), PAIRS)["gain_counts"])

    def test_gain_only_on_pairs_with_lists_fails_b(self):
        got = st.decide(answers(lambda c: c["pair"] not in STRICT, lambda c: False), PAIRS)
        self.assertEqual(got, {"a_holds": True, "b_holds": False, "gain_counts": False})

    def test_always_malicious_gets_no_pair(self):
        rows = answers(lambda c: c["label"] == st.TP, lambda c: False)
        self.assertEqual(st.summary(rows, PAIRS)["with"]["pairs_right"], 0)
        self.assertFalse(st.decide(rows, PAIRS)["a_holds"])

    def test_33_pairs_are_not_enough(self):
        few = set(sorted(STRICT) + [p for p in PAIRS if p not in STRICT][:9])
        self.assertFalse(st.decide(answers(lambda c: c["pair"] in few, lambda c: False), PAIRS)["a_holds"])

    def test_missing_or_double_answers_are_refused(self):
        rows = answers(lambda c: True, lambda c: True)
        for bad in (rows[:-1], rows + rows[:1]):
            with self.assertRaises(ValueError):
                st.summary(bad, PAIRS)


class Prompts(unittest.TestCase):
    def test_inputs_differ_only_in_context(self):
        for name in prompts.CANDIDATES:
            for c in CASES[:10]:
                a, b = prompts.prompt(name, c, False), prompts.prompt(name, c, True)
                self.assertEqual(b, a + prompts.CONTEXT_NOTE + json.dumps(c["context"]) + "\n")
                self.assertNotIn(c["case_id"], b)
                self.assertNotIn(c["label_reason"], b)

    def test_no_hint_at_the_giveaway(self):
        text = " ".join(prompts.CANDIDATES.values()).lower() + prompts.CONTEXT_NOTE.lower()
        for w in ("consecutive", "sequential", "numbered", "evenly", "step", "port"):
            self.assertNotIn(w, text)

    def test_the_chosen_prompt_is_frozen(self):
        if rw.CHOSEN.exists():
            c = json.loads(rw.CHOSEN.read_text(encoding="utf-8"))
            self.assertEqual(c["sha256"], prompts.sha(c["prompt"]))


class Runner(unittest.TestCase):
    def setUp(self):
        test = self
        self.asked, self.plan = [], {}

        class Fake(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def reply(self, code, obj):
                data = json.dumps(obj).encode()
                self.send_response(code)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self.reply(200, {"version": "x", "models": [{"name": rw.MODEL, "digest": rw.DIGEST}]})

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                if "prompt" not in body:
                    return self.reply(200, {})
                n = len(test.asked)
                if test.plan.get(n) == "down":
                    test.plan.pop(n)
                    return self.reply(503, {})
                test.asked.append(body["prompt"])
                self.reply(200, {"response": test.plan.get(n, '{"verdict": "malicious"}'), "prompt_eval_count": 1})

        self.server = HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.tmp = tempfile.TemporaryDirectory()
        self.out = Path(self.tmp.name) / "run.json"
        self.patch = mock.patch.object(rw, "URL", f"http://127.0.0.1:{self.server.server_port}")
        self.patch.start()

    def tearDown(self):
        self.patch.stop()
        self.server.shutdown()
        self.server.server_close()
        self.tmp.cleanup()

    def test_run_breaks_off_continues_and_is_never_repeated(self):
        self.plan = {5: "down", 7: "no json", 8: '{"verdict": "MALICIOUS "}', 9: '{"verdict": "true_positive"}'}
        with self.assertRaises(rw.ServerGone):
            rw.run("dev", "P1", self.out)
        self.assertEqual(len(json.loads(self.out.read_text())["rows"]), 5)
        doc = rw.run("dev", "P1", self.out)
        cases = bl.load("dev")
        self.assertEqual((len(doc["rows"]), len(self.asked), doc["complete"], len(doc["sessions"])), (80, 80, True, 2))
        self.assertEqual(len(set(self.asked)), 80)
        self.assertEqual([r["input"] for r in doc["rows"][:4]], ["without", "with", "with", "without"])
        self.assertEqual([r["verdict"] for r in doc["rows"][7:10]], [None, "malicious", None])
        self.assertEqual(self.asked[1], prompts.prompt("P1", cases[0], True))
        with self.assertRaises(SystemExit):
            rw.run("dev", "P1", self.out)

    def test_wrong_model_is_refused(self):
        with mock.patch.object(rw, "DIGEST", "other"), mock.patch.object(rw, "post", return_value={"models": []}):
            with self.assertRaises(SystemExit):
                rw.run("dev", "P1", self.out)


class Frozen(unittest.TestCase):
    def test_files_are_the_frozen_ones(self):
        rw.frozen_ok()
        self.assertTrue(build_set.MANIFEST.exists())


if __name__ == "__main__":
    unittest.main()
