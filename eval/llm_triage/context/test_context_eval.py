"""Zero-infra tests for the window-context experiment. No model is called.

They pin three things to PROTOCOL.md: the statistics and the decision rule, the prompts and rendered blocks, and
the properties of the committed `context_cases.json`. They also drive the runner with fake answers (order,
early stop, one repeat per failed call, stop on timeouts, resuming).
"""
from __future__ import annotations

import contextlib
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import analyse_context as an  # noqa: E402
import build_context_cases as build  # noqa: E402
import run_context as run  # noqa: E402
import run_eval  # noqa: E402
import variants  # noqa: E402

DOC = json.loads(run.CASES.read_text(encoding="utf-8"))
CASES = DOC["cases"]


def rows(found: int, attacks: int, wrong: int, false_alarms: int, rules: int = 9) -> list[dict]:
    """Final records in which the first `found` attacks and `wrong` false alarms are called malicious."""
    return [{"case_id": f"a{i}", "label": "true_positive", "rules": [f"rule {i % rules}"], "error": None, "latency_ms": 1.0,
             "verdict": "malicious" if i < found else "benign"} for i in range(attacks)] + \
           [{"case_id": f"f{i}", "label": "false_positive", "rules": ["rule 0"], "error": None, "latency_ms": 1.0,
             "verdict": "malicious" if i < wrong else "benign"} for i in range(false_alarms)]


class Statistics(unittest.TestCase):
    def test_smallest_gain_that_counts(self):
        for losses, gains in ((0, 6), (1, 8), (2, 10)):
            self.assertLess(an.mcnemar(gains, losses), 0.05)
            self.assertGreaterEqual(an.mcnemar(gains - 1, losses), 0.05)

    def test_t3_table_of_the_protocol(self):
        for wrong, need in enumerate((9, 13, 16, 18, 20)):
            self.assertLess(an.fisher(need, 21, wrong, 7), 0.05)
            self.assertGreaterEqual(an.fisher(need - 1, 21, wrong, 7), 0.05)
        self.assertGreaterEqual(an.fisher(21, 21, 5, 7), 0.05)

    def test_every_outcome_of_the_decision_table(self):
        none = rows(0, 21, 0, 7)
        for a, b, c, reading in (
            (none, rows(12, 21, 0, 7), none, "Context helps"),
            (none, rows(18, 21, 6, 7), none, "more suspicious"),
            (none, rows(12, 21, 0, 7), rows(11, 21, 0, 7), "not shown to come from the content"),
            (none, rows(2, 21, 0, 7), none, "No sign"),
            (none, rows(4, 21, 0, 7), none, "Unclear"),
            (none, rows(12, 21, 0, 7, rules=3), rows(0, 21, 0, 7, rules=3), "Unclear"),
        ):
            self.assertIn(reading, an.decide(a, b, c)["reading"])
        failed = rows(12, 21, 0, 7)
        failed[0]["error"] = failed[1]["error"] = "x"
        self.assertIn("invalid", an.decide(none, failed, none)["reading"])

    def test_j_does_not_reward_suspicion(self):
        for found, wrong in ((21, 7), (0, 0)):
            self.assertAlmostEqual(an.tally(rows(found, 21, wrong, 7))["j"], 0)


class Prompts(unittest.TestCase):
    def test_a_is_todays_prompt(self):
        self.assertEqual(run.build_prompt(CASES[0], "A"), (variants._defs(CASES[0]), variants.VARIANTS["E_binary_schema"][1]))

    def test_b_and_c_differ_only_in_the_block(self):
        for r in an.RENDERINGS:
            b, c = (run.build_prompt(CASES[0], f"{k}:{r}")[0] for k in "BC")
            self.assertEqual(b.removesuffix(CASES[0]["blocks"][r]["B"]), c.removesuffix(CASES[0]["blocks"][r]["C"]))

    def test_b_and_c_use_the_wording_of_the_protocol(self):
        changes = re.findall(r"^- `(.+)` becomes `(.+)`$", (HERE / "PROTOCOL.md").read_text(encoding="utf-8"), re.M)
        self.assertEqual(len(changes), 3)
        text = variants.DEFINITIONS
        for old, new in changes:
            self.assertEqual(text.count(old), 1, old)
            text = text.replace(old, new)
        for cond in (f"{k}:{r}" for k in "BC" for r in an.RENDERINGS):
            self.assertTrue(run.build_prompt(CASES[0], cond)[0].startswith(text + variants.REPLY), cond)

    def test_ask_sends_the_settings_of_the_protocol(self):
        with mock.patch.object(run.urllib.request, "urlopen", return_value=io.BytesIO(b"{}")) as opened:
            run.ask("http://127.0.0.1:1", "text", run.BINARY)
        body = json.loads(opened.call_args.args[0].data)
        self.assertEqual(body, {"model": "qwen2.5:3b", "prompt": "text", "stream": False, "format": run.BINARY,
                                "options": {"temperature": 0, "seed": 7, "num_predict": 200, "num_ctx": 4096}})
        self.assertEqual(opened.call_args.kwargs, {"timeout": 300})

    def test_list_shows_the_newest_events_that_fit(self):
        text = build.render_list([(100 - i, {"n": i, "pad": "x" * 400}) for i in range(20)])
        shown = [json.loads(x)["n"] for x in text.splitlines()[1:]]
        self.assertEqual(shown, list(range(20 - len(shown), 20)))
        self.assertIn(f"({len(shown)} of 20 shown", text)
        self.assertLessEqual(len(text.split("\n", 1)[1]), build.MAX_BLOCK_CHARS)

    def test_digest_counts(self):
        text = build.render_digest([(9, {"user": "a", "port": 1}), (5, {"user": "a", "port": 2, "x": 0})])
        d = json.loads(text.splitlines()[1])
        self.assertEqual((d["events"], d["first_seconds_before_alert"], d["last_seconds_before_alert"]), (2, 9, 5))
        self.assertEqual(d["same_in_all"], {"user": "a"})
        self.assertEqual(d["varies"], {"port": {"distinct": 2, "examples": [1, 2]},
                                       "x": {"distinct": 1, "examples": [0], "present_in": 1}})

    def test_score_and_class_ids_are_left_out(self):
        ev = {"time": 1, "class_uid": 3, "severity_id": 4, "metadata": {"a": 1},
              "siem": {"score": 70, "source_type": "s"}, "message": "m" * 500}
        self.assertEqual(build.compact(ev), {"source_type": "s", "message": "m" * build.MAX_STRING})


class BuilderGuards(unittest.TestCase):
    def test_a_later_related_event_fails(self):
        case = {"case_id": "c", "request": {"event_id": "t"}}

        def ids(order: int, time: int) -> list[str]:
            events = {"t": {"order": 5, "event": {"time": 50}}, "e": {"order": order, "event": {"time": time}}}
            cited = {"t": [{"stateful": True, "ids": ["e", "t"], "omitted": 0}]}
            return build.related_ids({"events": events, "cited": cited}, case)[0]
        self.assertEqual(ids(4, 50), ["e"])
        for order, time in ((6, 40), (4, 51)):  # processed later; or processed earlier but with a later time
            with self.assertRaisesRegex(RuntimeError, "later than the triggering event"):
                ids(order, time)

    def test_a_leaked_word_fails_the_build(self):
        def built(text: str) -> dict:
            case = {"case_id": "c", "set": "FRESH", "label": "true_positive", "request": {"event": {}}, "blocks": {"B": text}}
            fresh = {"cases": [{"provenance": {"group": "twin-line", "step": "s", "rules": ["r"]}}], "benign_steps": {"line": []}}
            frozen = {"cases": [], "leak_words": ["decoy"], "storylines": ["Secret_Line"], "step_names": ["step_x"]}
            pool = mock.MagicMock()
            pool.return_value.__enter__.return_value.map.return_value = (frozen, fresh)
            with mock.patch.multiple(build, ProcessPoolExecutor=pool, prepare=lambda rep: rep, make_case=lambda *a: case,
                                     related_ids=lambda *a: (["e"], 0)), \
                    mock.patch.object(run_eval, "load_cases", return_value={"cases": []}):
                return build.build()
        self.assertEqual(built("plain text")["counts"]["FRESH"]["true_positive"], 1)
        for word in ("DECOY", "secret_line", "Step_X"):
            with self.assertRaisesRegex(RuntimeError, "rendered text contains"):
                built(f"a {word} b")


class CommittedCases(unittest.TestCase):
    def test_pinned_file(self):
        self.assertEqual(run_eval.cases_sha(run.CASES), run.CASES_SHA256)

    def test_counts_match_the_protocol(self):
        got = {s: (v["true_positive"], v["false_positive"]) for s, v in DOC["counts"].items()}
        self.assertEqual(got, {"DEV": (9, 6), "FRESH": (21, 7), "HOLDOUT": (7, 3)})
        self.assertEqual(len(DOC["single_event_case_ids"]), 29)
        fresh = [c for c in CASES if c["set"] == "FRESH"]
        self.assertEqual(len({tuple(c["rules"]) for c in fresh if c["label"] == "true_positive"}), 9)
        self.assertFalse({c["storyline"] for c in fresh} & {c["storyline"] for c in CASES if c["set"] != "FRESH"})

    def test_related_and_unrelated_events_do_not_mix(self):
        for c in CASES:
            self.assertTrue(c["related_event_ids"], c["case_id"])
            for r in an.RENDERINGS:
                other = c["unrelated"][r]["event_ids"]
                self.assertEqual(len(set(other)), len(c["related_event_ids"]), c["case_id"])
                self.assertFalse(set(other) & {*c["related_event_ids"], c["request"]["event_id"]}, c["case_id"])

    def test_control_text_is_about_as_long(self):
        for r, allowed in (("R1_list", 0), ("R2_digest", 4)):
            far = [c["case_id"] for c in CASES if abs(c["unrelated"][r]["length_ratio"] - 1) > 0.2]
            self.assertLessEqual(len(far), allowed, far)

    def test_blocks_hide_labels_and_fit(self):
        for c in CASES:
            for r in an.RENDERINGS:
                for k in "BC":
                    text = c["blocks"][r][k].lower()
                    self.assertFalse([w for w in ("decoy", "bystander", "twin_", "true_positive", "false_positive") if w in text])
                    self.assertLessEqual(len(text.split("\n", 1)[1]), build.MAX_BLOCK_CHARS + 1)


class CommittedRun(unittest.TestCase):
    """The committed log belongs to the pinned cases, and the published text says what the log says."""

    def test_results_md_is_generated_from_the_log(self):
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(an.main(["--check"]), 0)

    def test_log_matches_the_cases_and_the_readme(self):
        records = [json.loads(x) for x in an.CALLS.read_text(encoding="utf-8").splitlines()]
        for r in (r for r in records if r["type"] == "run"):
            self.assertEqual((r["context_cases_sha256"], r["model"], r["git_dirty"]), (run.CASES_SHA256, run.MODEL, False))
        calls = [r for r in records if r["type"] == "call"]
        dev = {c["case_id"]: c["label"] for c in CASES if c["set"] == "DEV"}
        self.assertEqual({c["case_id"]: c["label"] for c in calls}, dev)  # HOLDOUT and FRESH stayed unused
        self.assertEqual((len(calls), {c["verdict"] for c in calls}, {c["error"] for c in calls}), (75, {"benign"}, {None}))


class Runner(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "calls.jsonl"

    def go(self, answer):
        log = run.Log(self.path)
        with contextlib.redirect_stdout(io.StringIO()):
            return log, run.run_all(log, answer, CASES, [{**CASES[0], "set": "SINGLE"}])

    @staticmethod
    def says(verdict):
        return {"response": json.dumps({"verdict": verdict, "level": "low", "summary": ""}),
                "prompt_eval_count": 900, "eval_count": 9}

    def test_early_stop_leaves_the_other_sets_unused(self):
        log, end = self.go(lambda prompt, fmt: self.says("benign"))
        self.assertIn("early stop", end)
        self.assertEqual({r["set"] for r in log.records}, {"DEV"})
        self.assertEqual(len(log.records), 15 * 5)

    def test_full_run_report_and_resume(self):
        def answer(prompt, fmt):
            return self.says("malicious" if "Summary of the" in prompt else "benign")
        log, end = self.go(answer)
        self.assertEqual(end, "finished with R2_digest")
        self.assertEqual(len(log.records), 15 * 5 + 15 * 2 + 38 * 3 + 15 * 2 + 1)
        header = {"type": "run", "model": "m", "model_digest": "d" * 12, "ollama_version": "0", "started": "now",
                  "context_cases_sha256": "0" * 64, "git_head": "0" * 40}
        text = an.render([header, *log.records])
        self.assertIn("not shown to come from the content", text)  # C got the same answers as B
        n = len(log.records)
        self.assertEqual(self.go(lambda *a: self.fail("a finished call was repeated"))[1], end)
        self.assertEqual(len(self.path.read_text(encoding="utf-8").splitlines()), n)

    def test_failed_call_is_repeated_once(self):
        seen: dict = {}

        def answer(prompt, fmt):
            seen[prompt] = seen.get(prompt, 0) + 1
            if len(seen) == 1 and seen[prompt] == 1:
                raise ConnectionResetError("gone")
            return self.says("benign")
        log, _ = self.go(answer)
        self.assertEqual(sorted(seen.values())[-2:], [1, 2])
        self.assertEqual([bool(r["error"]) for r in log.records if r["attempt"] == 2], [False])
        self.assertFalse(any(r["error"] for r in log.final()))

    def test_stops_when_calls_time_out(self):
        def answer(prompt, fmt):
            raise TimeoutError("slow")
        with self.assertRaises(run.StopRun):
            self.go(answer)
        self.assertLessEqual(len(self.path.read_text(encoding="utf-8").splitlines()), 10)

    def test_too_long_prompt_is_an_error(self):
        rec = run.call(lambda p, f: {**self.says("malicious"), "prompt_eval_count": 3897}, CASES[0], "A")
        self.assertIsNone(rec["verdict"])
        self.assertIn("limit 3896", rec["error"])


if __name__ == "__main__":
    unittest.main(verbosity=1)
