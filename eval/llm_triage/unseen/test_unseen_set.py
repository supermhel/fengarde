"""Gate test for the frozen unseen set and for `run_eval.py --set unseen`. Stub and a fake server only.

No model may run on these cases here or anywhere else outside the one scored run per model (PROTOCOL.md).
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import shutil
import sys
import tempfile
import threading
import unittest
from collections import Counter
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parent))

import build_unseen  # noqa: E402
import checks  # noqa: E402
import run_eval  # noqa: E402
import scenarios  # noqa: E402

import yaml  # noqa: E402

TEXT = (HERE / "unseen_cases.json").read_bytes().replace(b"\r\n", b"\n")
DOC = json.loads(TEXT)
CASES = DOC["cases"]
MANIFEST = json.loads((HERE / "MANIFEST.json").read_text(encoding="utf-8"))

# What the product may produce differently from the frozen requests: {path prefix: reason}. A prefix of the
# form "u017:event.siem.score" holds for one case. Added fields never need an entry.
ACCEPTED_DRIFT = {
    "event.metadata.version": "moves with every release of the event contract",
}


class Frozen(unittest.TestCase):
    def test_file_is_the_one_in_the_manifest(self):
        self.assertEqual(hashlib.sha256(TEXT).hexdigest(), MANIFEST["sha256"],
                         "unseen_cases.json changed after the freeze; see PROTOCOL.md, 'Freeze'")
        self.assertEqual(DOC["counts"], MANIFEST["counts"])

    def test_scenarios_still_describe_the_frozen_cases(self):
        planned = build_unseen.plan()
        self.assertEqual(len(planned), len(CASES))
        for (key, kind, side, envelopes), c in zip(planned, CASES):
            self.assertEqual((key, build_unseen._LABEL[kind], side["why"], side["evidence"], side["arguable"]),
                             (c["pair"], c["label"], c["label_reason"], c["evidence"], c["arguable"]), c["case_id"])
            self.assertEqual(json.loads(json.dumps(envelopes)), c["input"], c["case_id"])

    def test_raw_input_still_gives_the_stored_request(self):
        def leaves(o):
            return {(p, json.dumps(v, ensure_ascii=False)) for p, v in checks.leaves(o)}
        problems = []
        for c, (request, _rules) in zip(CASES, build_unseen.replay_all([c["input"] for c in CASES])):
            if request is None:
                lost = [("event", "raises no request to WS-5 any more")]
            else:
                lost = sorted(leaves(c["request"]) - leaves(request))
            problems += [f"{c['case_id']}: {p} = {v}" for p, v in lost
                         if not any(p.startswith(d) or f"{c['case_id']}:{p}".startswith(d) for d in ACCEPTED_DRIFT)]
        self.assertEqual(problems, [], "today's parsers and rules no longer produce these stored values; if that is "
                                       "intended, add them to ACCEPTED_DRIFT, never rebuild the set")


class Promises(unittest.TestCase):
    """PROTOCOL.md, checked on the frozen file."""

    def test_balance_and_pairs(self):
        self.assertGreaterEqual(len(CASES), 60)
        self.assertEqual(Counter(c["label"] for c in CASES), {"true_positive": len(CASES) / 2, "false_positive": len(CASES) / 2})
        pairs: dict = {}
        for c in CASES:
            pairs.setdefault(c["pair"], []).append(c)
        signatures: Counter = Counter()
        for key, partners in pairs.items():
            self.assertEqual({c["label"] for c in partners}, set(run_eval.CLASSES), key)
            self.assertEqual(len(partners), 2, key)
            a, b = partners
            self.assertEqual(build_unseen.pair_signature(a), build_unseen.pair_signature(b), key)
            self.assertEqual((a["rules"], a["prod_tier"]), (b["rules"], b["prod_tier"]), key)
            signatures[(tuple(a["rules"]), a["request"]["event"]["siem"]["source_type"])] += 1
        self.assertLessEqual(max(signatures.values()), 4)

    def test_every_case_is_complete(self):
        sys.path.insert(0, str(run_eval.SERVICES / "ws5-ai"))
        import llm_adapter
        self.assertEqual(build_unseen.MAX_EVENT_CHARS, llm_adapter._MAX_EVENT_CHARS)
        self.assertEqual([c["case_id"] for c in CASES], [f"u{i:03d}" for i in range(1, len(CASES) + 1)])
        self.assertEqual(len({c["request"]["event_id"] for c in CASES}), len(CASES), "WS-5 caches by event_id")
        for c in CASES:
            self.assertTrue(c["label_reason"].endswith("."), c["case_id"])
            self.assertTrue(c["evidence"], c["case_id"])
            for path in c["evidence"]:
                self.assertNotIn(build_unseen.lookup(c["request"]["event"], path), (None, "", []), c["case_id"])
            self.assertLess(len(json.dumps(c["request"]["event"])), llm_adapter._MAX_EVENT_CHARS)
            self.assertIn(c["expected_level"], ("low",) if c["label"] == "false_positive" else run_eval._LEVELS, c["case_id"])
            self.assertEqual(set(c["request"]), {"event_id", "event", "tier", "reason"}, "the message as WS-4 puts it on the bus")

    def test_checks_hold_and_the_page_is_current(self):
        doc, old, context = checks.load()
        result = checks.analyse(doc, old["cases"], context["cases"])
        self.assertEqual(result["problems"], [])
        self.assertEqual((HERE / "CHECKS.md").read_text(encoding="utf-8"), checks.render(doc, result),
                         "run eval/llm_triage/unseen/checks.py --write")

    def test_the_checks_can_fail(self):
        doc, old, context = checks.load()
        bad = json.loads(json.dumps(doc))
        for c in bad["cases"]:
            c["request"]["event"]["siem"]["score"] = 90 if c["label"] == "true_positive" else 40
        bad["cases"][0]["input"][0]["raw"] = {"host": "attacker-01"}
        bad["cases"][1]["request"]["event"] = old["cases"][0]["request"]["event"]
        text = "\n".join(checks.analyse(bad, old["cases"], context["cases"])["problems"])
        for expected in ("label word `attacker`", "score alone reaches", "single rule reaches", "(old set)"):
            self.assertIn(expected, text)

    def test_every_rule_has_a_case_or_a_reason(self):
        stems = {yaml.safe_load(p.read_text(encoding="utf-8"))["id"]: p.stem
                 for p in (build_unseen.ROOT / "contracts" / "rules").glob("*.yml")}
        covered = {stems[r] for c in CASES for r in c["rules"] if r in stems}
        self.assertEqual(covered & set(scenarios.LEFT_OUT), set())
        readme = (HERE / "README.md").read_text(encoding="utf-8")
        for rule, reason in scenarios.LEFT_OUT.items():
            self.assertTrue(reason)
            self.assertIn(f"`{rule}`", readme)


class _Fake(BaseHTTPRequestHandler):
    """Answers like Ollama with a fixed verdict. It is not a model."""
    verdict = "malicious"
    calls = 0

    def log_message(self, *a):
        pass

    def _send(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send({"models": [{"name": "fake:1b"}, {"name": "other:latest"}]})

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        type(self).calls += 1
        self._send({"response": json.dumps({"verdict": self.verdict, "level": "high", "summary": "x"}), "done": True})


class Runner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), _Fake)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_port}"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()
        cls.srv.server_close()

    def setUp(self):
        self.dir = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.dir, True)
        self.results = self.dir / "results"
        patch = mock.patch.object(run_eval, "UNSEEN_RESULTS", self.results)
        patch.start()
        self.addCleanup(patch.stop)
        _Fake.calls = 0

    def run_it(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = run_eval.main(["--set", "unseen", *args])
        return code, out.getvalue(), err.getvalue()

    def files(self):
        return sorted(p.name for p in self.results.glob("*")) if self.results.exists() else []

    def test_stub_alone_reads_the_new_set_and_does_not_pass(self):
        target = self.dir / "stub.json"
        code, _out, _err = self.run_it("--out", str(target))
        self.assertEqual(code, 0)
        res = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual((res["set"], res["labelled_set_sha256"]), ("unseen", MANIFEST["sha256"]))
        self.assertEqual(res["runs"][0]["metrics"]["n"], len(CASES))
        self.assertEqual(res["reading"]["verdict"], "does not pass the bar")
        self.assertLessEqual(res["reading"]["accuracy"], 0.5, "partners share the score, so the stub cannot beat a coin")
        self.assertEqual(self.files(), [], "a stub run is not a scored run")

    def test_one_scored_run_per_model(self):
        code, _out, err = self.run_it("--ollama-url", self.url, "--model", "fake:1b")
        self.assertEqual((code, len(self.files())), (0, 1), err)
        self.assertEqual(_Fake.calls, len(CASES), "every case is asked exactly once")
        res = json.loads((self.results / self.files()[0]).read_text(encoding="utf-8"))
        self.assertEqual([r["label"] for r in res["runs"]], ["stub", "ollama:fake:1b:direct"])
        self.assertEqual(res["runs"][1]["timeout_seconds"], "120.0")
        self.assertEqual(res["models_run_before"], [])
        reading = res["reading"]
        self.assertEqual((reading["accuracy"], reading["pairs_both_right"], reading["pairs"]), (0.5, 0, len(CASES) // 2))
        self.assertFalse(reading["bar"]["better_than_always_malicious"])
        self.assertTrue(reading["bar"]["no_stub_answers"])
        self.assertEqual(reading["without_arguable"]["n"], sum(c["arguable"] is None for c in CASES))

        _Fake.calls = 0
        for spelling in ("fake:1b", "FAKE:1b"):
            code, _out, err = self.run_it("--ollama-url", self.url, "--model", spelling)
            self.assertEqual((code, _Fake.calls, len(self.files())), (2, 0, 1))
            self.assertIn("already had its one scored run", err)
        code, _out, err = self.run_it("--ollama-url", self.url, "--model", "other")
        self.assertEqual((code, len(self.files())), (0, 2), err)
        self.assertEqual(self.run_it("--ollama-url", self.url, "--model", "other:latest")[0], 2)
        latest = json.loads(next(self.results.glob("*other*")).read_text(encoding="utf-8"))
        self.assertEqual(latest["models_run_before"], ["fake:1b"])

    def test_refusals_ask_no_model_and_write_nothing(self):
        for args in (["--ollama-url", self.url, "--all-local"], ["--ollama-url", self.url, "--model", "a", "--model", "b"],
                     ["--ollama-url", self.url], ["--model", "fake:1b"], ["--ollama-url", self.url, "--model", "missing:7b"],
                     ["--ollama-url", self.url, "--model", "fake:1b", "--out", str(self.dir / "x.json")]):
            code, _out, err = self.run_it(*args)
            self.assertEqual((code, _Fake.calls, self.files()), (2, 0, []), args)
            self.assertIn("refused", err)

    def test_unreachable_server_does_not_cost_the_run(self):
        code, _out, err = self.run_it("--ollama-url", "http://127.0.0.1:9", "--model", "fake:1b")
        self.assertEqual((code, self.files()), (1, []))
        self.assertIn("nothing was run", err)

    def test_changed_set_is_refused(self):
        other = self.dir / "unseen_cases.json"
        other.write_bytes(TEXT + b" ")
        with mock.patch.object(run_eval, "UNSEEN", other):
            code, _out, err = self.run_it()
        self.assertEqual(code, 2)
        self.assertIn("not the frozen file", err)

    def test_old_set_stays_the_default(self):
        target = self.dir / "old.json"
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run_eval.main(["--out", str(target)]), 0)
        res = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual(res["labelled_set_sha256"], run_eval.cases_sha(run_eval.CASES))
        self.assertEqual(res["runs"][0]["metrics"]["n"], 54)
        self.assertEqual(sorted(res), ["date", "hardware", "labelled_set_counts", "labelled_set_sha256", "ollama_blocked",
                                       "provenance", "runs", "schema_version"])


class Reading(unittest.TestCase):
    def test_bar_and_reading_aids(self):
        def run(right):
            rows = [{"case_id": c["case_id"], "label": c["label"], "expected_level": "low", "prod_tier": "llm", "level": None,
                     "engine": "ollama", "error": None, "latency_ms": 1.0,
                     "verdict": "malicious" if (c["label"] == "true_positive") == (i < right) else "benign"}
                    for i, c in enumerate(CASES)]
            return {"direct": True, "metrics": run_eval.score(rows), "rows": rows}
        stub = {"metrics": {"accuracy": 0.4}}
        half = len(CASES) // 2
        need = next(k for k in range(len(CASES)) if run_eval.wilson(k, len(CASES))[0] > 0.5)
        self.assertIn(f"from {need} of {len(CASES)} right", (HERE / "README.md").read_text(encoding="utf-8"))
        for right, verdict in ((half, "does not pass the bar"), (half + 1, "passes the bar, cannot be told from guessing"),
                               (need - 1, "passes the bar, cannot be told from guessing"), (need, "passes the bar")):
            self.assertEqual(run_eval.read_unseen(run(right), stub, DOC)["verdict"], verdict, right)
        full = run_eval.read_unseen(run(len(CASES)), stub, DOC)
        self.assertEqual((full["pairs_both_right"], full["without_arguable"]["accuracy"]), (half, 1.0))


if __name__ == "__main__":
    unittest.main(verbosity=1)
