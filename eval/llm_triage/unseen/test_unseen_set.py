"""Gate test for the frozen unseen set and for `run_eval.py --set unseen`. Stub and a fake server only.

No model may run on these cases here or anywhere else outside the one scored run per model (PROTOCOL.md).
"""
from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
import py_compile
import shutil
import subprocess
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
# 2026-12-29: class and activity now say only what the record says (changelog.d/fix-ocsf-activity-values.*). The rules,
# scores and tiers of these cases are unchanged; only the fields named here differ from what the models were shown.
_CORRECTED = {
    ("u010", "u106"): ("a Sysmon connection is Open, not Accept", ("activity_id", "type_uid")),
    ("u020", "u100"): ("a new device is Device Inventory Info, not an opened connection",
                       ("activity_id", "type_uid", "category_uid", "class_uid")),
    ("u015", "u031", "u036", "u044", "u050", "u063", "u074", "u077", "u084", "u101", "u102", "u109"): (
        "a tool with an unknown effect is Other, not Read", ("activity_id", "type_uid", "message")),
}
ACCEPTED_DRIFT.update({f"{case}:event.{field}": why for cases, (why, fields) in _CORRECTED.items()
                       for case in cases for field in fields})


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
    models = [{"name": "fake:1b", "digest": "sha256:AA11"}, {"name": "other:latest", "digest": "bb22"},
              {"name": "copy-of-fake:latest", "digest": "aa11"}, {"name": "nodigest:1b"}]

    def log_message(self, *a):
        pass

    def _send(self, obj):
        body = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send({"models": self.models})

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
        self.extra_code: list | None = []
        self.git = {"git_head": "0" * 40, "git_dirty": False}  # the tree under test is often dirty
        for patch in (mock.patch.object(run_eval, "UNSEEN_RESULTS", self.results),
                      mock.patch.object(run_eval, "git_state", lambda *a: dict(self.git)),
                      mock.patch.object(run_eval, "code_not_in_commit", lambda *a: self.extra_code),
                      mock.patch.object(run_eval, "ignore_bytecode_caches")):
            patch.start()
            self.addCleanup(patch.stop)
        _Fake.calls = 0

    def run_it(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = run_eval.main(["--set", "unseen", *args])
        return code, out.getvalue(), err.getvalue()

    def files(self):
        return sorted(p.name for p in self.results.glob("*.json"))

    def started(self):
        log = self.results / run_eval.UNSEEN_STARTED
        return [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []

    def test_stub_alone_reads_the_new_set_and_does_not_pass(self):
        target = self.dir / "stub.json"
        code, _out, _err = self.run_it("--out", str(target))
        self.assertEqual(code, 0)
        res = json.loads(target.read_text(encoding="utf-8"))
        self.assertEqual((res["set"], res["labelled_set_sha256"]), ("unseen", MANIFEST["sha256"]))
        self.assertEqual(res["runs"][0]["metrics"]["n"], len(CASES))
        self.assertEqual(res["reading"]["verdict"], "FAIL")
        self.assertLessEqual(res["reading"]["accuracy"], 0.5, "partners share the score, so the stub cannot beat a coin")
        self.assertEqual((self.files(), self.started()), ([], []), "a stub run is not a scored run")

    def test_one_scored_run_per_model(self):
        code, out, err = self.run_it("--ollama-url", self.url, "--model", "fake:1b")
        self.assertEqual((code, len(self.files())), (0, 1), err)
        self.assertIn("FAIL: 56 of 112 right (needs 80), both partners right in 0 of 56 pairs (needs 32)", out)
        self.assertEqual(_Fake.calls, len(CASES), "every case is asked exactly once")
        res = json.loads((self.results / self.files()[0]).read_text(encoding="utf-8"))
        self.assertEqual([r["label"] for r in res["runs"]], ["stub", "ollama:fake:1b:direct"])
        self.assertEqual(res["runs"][1]["timeout_seconds"], "120.0")
        self.assertEqual((res["models_run_before"], res["earlier_unfinished_starts"]), ([], []))
        self.assertEqual(res["model_digest"], "aa11")
        import llm_adapter
        self.assertEqual(res["prompt_sha256"], hashlib.sha256(llm_adapter.PROMPT_TEMPLATE.encode()).hexdigest())
        self.assertEqual([(x["model"], x["started_at"]) for x in self.started()], [("fake:1b", res["started_at"])])
        reading = res["reading"]
        self.assertEqual((reading["accuracy"], reading["pairs_both_right"], reading["pairs"]), (0.5, 0, len(CASES) // 2))
        self.assertFalse(reading["bar"]["better_than_always_malicious"])
        self.assertTrue(reading["bar"]["no_stub_answers"])
        self.assertEqual(reading["without_arguable"]["n"], sum(c["arguable"] is None for c in CASES))

        _Fake.calls = 0
        for spelling in ("fake:1b", "FAKE:1b", "copy-of-fake"):
            code, _out, err = self.run_it("--ollama-url", self.url, "--model", spelling)
            self.assertEqual((code, _Fake.calls, len(self.files())), (2, 0, 1))
            self.assertIn("already had its one scored run", err)
        code, _out, err = self.run_it("--ollama-url", self.url, "--model", "other")
        self.assertEqual((code, len(self.files())), (0, 2), err)
        self.assertEqual(self.run_it("--ollama-url", self.url, "--model", "other:latest")[0], 2)
        latest = json.loads(next(self.results.glob("*other*")).read_text(encoding="utf-8"))
        self.assertEqual(latest["models_run_before"], ["fake:1b"])

    def test_same_name_with_another_digest_is_refused_too(self):
        self.assertEqual(self.run_it("--ollama-url", self.url, "--model", "fake:1b")[0], 0)
        with mock.patch.object(_Fake, "models", [{"name": "fake:1b", "digest": "cc33"}]):
            self.assertEqual(self.run_it("--ollama-url", self.url, "--model", "fake:1b")[0], 2)

    def test_dirty_tree_or_unknown_state_is_refused(self):
        for dirty in (True, None):
            self.git["git_dirty"] = dirty
            code, _out, err = self.run_it("--ollama-url", self.url, "--model", "fake:1b")
            self.assertEqual((code, _Fake.calls, self.files(), self.started()), (2, 0, [], []))
            self.assertIn("clean commit", err)
            self.assertEqual(self.run_it()[0], 0, "the stub may run on any tree")

    def test_code_outside_the_commit_is_refused(self):
        for extra in (["services/ws5-ai/llm_adapter/__init__.py"], None):
            self.extra_code = extra
            code, _out, err = self.run_it("--ollama-url", self.url, "--model", "fake:1b")
            self.assertEqual((code, _Fake.calls, self.files(), self.started()), (2, 0, [], []))
            self.assertIn("refused", err)
            self.assertEqual(self.run_it()[0], 0, "the stub may run on any tree")

    def test_a_stopped_run_leaves_a_trace(self):
        real = run_eval.run_backend

        def stopped(label, **kw):
            if kw["model"]:
                raise KeyboardInterrupt
            return real(label, **kw)
        with mock.patch.object(run_eval, "run_backend", stopped), self.assertRaises(KeyboardInterrupt):
            self.run_it("--ollama-url", self.url, "--model", "fake:1b")
        self.assertEqual((self.files(), len(self.started())), ([], 1))
        first = self.started()[0]
        self.assertEqual((first["model"], first["model_digest"], first["git_head"]), ("fake:1b", "aa11", "0" * 40))
        code, _out, err = self.run_it("--ollama-url", self.url, "--model", "copy-of-fake")
        self.assertEqual(code, 0, err)
        res = json.loads((self.results / self.files()[0]).read_text(encoding="utf-8"))
        self.assertEqual(res["earlier_unfinished_starts"], [first])
        self.assertEqual(len(self.started()), 2)

    def test_refusals_ask_no_model_and_write_nothing(self):
        for args in (["--ollama-url", self.url, "--all-local"], ["--ollama-url", self.url, "--model", "a", "--model", "b"],
                     ["--ollama-url", self.url], ["--model", "fake:1b"], ["--ollama-url", self.url, "--model", "missing:7b"],
                     ["--ollama-url", self.url, "--model", "nodigest:1b"],
                     ["--ollama-url", self.url, "--model", "fake:1b", "--out", str(self.dir / "x.json")]):
            code, _out, err = self.run_it(*args)
            self.assertEqual((code, _Fake.calls, self.files(), self.started()), (2, 0, [], []), args)
            self.assertIn("refused", err)

    def test_unreachable_server_does_not_cost_the_run(self):
        code, _out, err = self.run_it("--ollama-url", "http://127.0.0.1:9", "--model", "fake:1b")
        self.assertEqual((code, self.files(), self.started()), (1, [], []))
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


class CommittedCodeOnly(unittest.TestCase):
    """The real command in a small real checkout: nothing outside the commit may replace what runs."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp())
        cls.addClassCleanup(shutil.rmtree, cls.tmp, True)
        cls.repo = cls.tmp / "repo"
        skip = shutil.ignore_patterns("__pycache__", "results")
        for part in ("services/ws5-ai", "services/shared", "eval/llm_triage"):
            shutil.copytree(run_eval.ROOT / part, cls.repo / part, ignore=skip)
        shutil.copy(run_eval.ROOT / ".gitignore", cls.repo / ".gitignore")
        cls.git("init", "-q")
        cls.git("add", "-A")
        cls.git("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "x")
        cls.srv = HTTPServer(("127.0.0.1", 0), _Fake)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.addClassCleanup(cls.srv.server_close)
        cls.addClassCleanup(cls.srv.shutdown)
        cls.results = cls.repo / "eval/llm_triage/unseen/results"
        cls.adapter = cls.repo / "services/ws5-ai/llm_adapter.py"
        cls.other_prompt = cls.adapter.read_text(encoding="utf-8").replace("You are a SIEM", "You are a kind SIEM", 1)

    @classmethod
    def git(cls, *args):
        subprocess.run(["git", "-C", str(cls.repo), *args], check=True, capture_output=True)

    def setUp(self):
        _Fake.calls = 0

    def start(self, model="fake:1b", **env):
        return subprocess.run([sys.executable, str(self.repo / "eval/llm_triage/run_eval.py"), "--set", "unseen", "--ollama-url",
                               f"http://127.0.0.1:{self.srv.server_port}", "--model", model],
                              capture_output=True, text=True, timeout=120, env={**os.environ, **env})

    def add(self, path, text):
        target = self.repo / path
        made = next((p for p in reversed(target.parents) if not p.exists()), target)
        self.addCleanup(lambda: shutil.rmtree(made) if made.is_dir() else made.unlink())
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        return target

    def assert_refused(self, name, **env):
        self.assertIs(run_eval.git_state(self.repo)["git_dirty"], False, "git_state alone does not see it")
        done = self.start(**env)
        self.assertEqual((done.returncode, _Fake.calls, self.results.exists()), (2, 0, False), done.stdout + done.stderr)
        self.assertIn(name, done.stderr)

    def test_untracked_package_in_place_of_the_adapter(self):
        self.add("services/ws5-ai/llm_adapter/__init__.py", self.other_prompt)
        self.assert_refused("llm_adapter/__init__.py")

    def test_ignored_package_in_place_of_the_adapter(self):
        source = self.tmp / "other.py"
        source.write_text(self.other_prompt, encoding="utf-8")
        target = self.add("services/ws5-ai/llm_adapter/__init__.pyc", "")
        py_compile.compile(str(source), cfile=str(target), doraise=True)
        self.assertEqual(subprocess.run(["git", "-C", str(self.repo), "status", "--porcelain"], capture_output=True).stdout,
                         b"", "git status shows nothing at all")
        self.assert_refused("llm_adapter/__init__.pyc")

    def test_any_other_untracked_file(self):
        self.add("notes.txt", "x")
        self.assert_refused("notes.txt")

    def test_change_that_git_was_told_to_overlook(self):
        original = self.adapter.read_bytes()
        self.git("update-index", "--assume-unchanged", "services/ws5-ai/llm_adapter.py")
        try:
            self.adapter.write_text(self.other_prompt, encoding="utf-8")
            self.assert_refused("llm_adapter.py")
        finally:
            self.adapter.write_bytes(original)
            self.git("update-index", "--no-assume-unchanged", "services/ws5-ai/llm_adapter.py")

    def test_shared_package_from_another_folder(self):
        other = self.tmp / "elsewhere"  # `shared` has no __init__.py, so a real package anywhere on the path wins
        shutil.copytree(self.repo / "services/shared", other / "shared", ignore=shutil.ignore_patterns("__pycache__"))
        (other / "shared" / "__init__.py").write_text("", encoding="utf-8")
        self.assert_refused("outside this checkout", PYTHONPATH=str(other))

    def test_which_ignored_files_count(self):
        for path, counts in (("services/ws5-ai/llm_adapter.pyd", True), ("services/shared/log.pyc", True),
                             ("services/json/__init__.pyc", True), ("eval/llm_triage/stats/", True),
                             ("services/ws5-ai/__pycache__/main.cpython-313.pyc", False), ("services/ws5-ai/x.log", False),
                             ("services/ws7-dashboard/node_modules/gyp/a.py", False), (".venv/lib/a.py", False)):
            self.assertEqual(run_eval._importable(path), counts, path)

    def test_clean_commit_runs_and_ignores_a_doctored_cache(self):
        source = self.tmp / "cached.py"
        source.write_text(self.other_prompt, encoding="utf-8")
        cache = Path(importlib.util.cache_from_source(str(self.adapter)))
        self.add(cache.relative_to(self.repo).as_posix(), "")
        py_compile.compile(str(source), cfile=str(cache), doraise=True,
                           invalidation_mode=py_compile.PycInvalidationMode.UNCHECKED_HASH)
        done = self.start()
        self.assertEqual((done.returncode, _Fake.calls), (0, len(CASES)), done.stdout + done.stderr)
        self.addCleanup(shutil.rmtree, self.results)
        res = json.loads(next(self.results.glob("*.json")).read_text(encoding="utf-8"))
        self.assertEqual(res["prompt_sha256"], run_eval.prompt_sha())
        again = self.start("other")
        self.assertEqual(again.returncode, 0, "files in results/ do not block the next model: " + again.stderr)


class Reading(unittest.TestCase):
    """The bar: at least 80 of 112 right AND both partners right in at least 32 of 56 pairs."""

    def read(self, both, one, **change):
        """`both` pairs fully right, `one` pairs half right, the rest wrong."""
        order = sorted({c["pair"] for c in CASES})
        rows = []
        for c in CASES:
            place, malicious = order.index(c["pair"]), c["label"] == "true_positive"
            right = place < both or (place < both + one and malicious)
            rows.append({"case_id": c["case_id"], "label": c["label"], "expected_level": "low", "prod_tier": "llm",
                         "level": None, "engine": "ollama", "error": None, "latency_ms": 1.0,
                         "verdict": "malicious" if malicious == right else "benign", **change})
        run = {"direct": True, "metrics": run_eval.score(rows), "rows": rows}
        return run_eval.read_unseen(run, {"metrics": {"accuracy": 0.4}}, DOC)

    def test_both_numbers_decide(self):
        self.assertEqual((run_eval.UNSEEN_MIN_RIGHT, run_eval.UNSEEN_MIN_PAIRS), (80, 32))
        self.assertEqual((len(CASES), len({c["pair"] for c in CASES})), (112, 56))
        for both, one, right, verdict in ((32, 16, 80, "PASS"), (32, 15, 79, "FAIL"), (31, 18, 80, "FAIL"),
                                          (31, 25, 87, "FAIL"), (39, 1, 79, "FAIL"), (40, 0, 80, "PASS"), (56, 0, 112, "PASS")):
            got = self.read(both, one)
            self.assertEqual((got["right"], got["pairs_both_right"], got["verdict"]), (right, both, verdict))
            self.assertEqual(got["bar"]["at_least_80_of_112_right"], right >= 80)
            self.assertEqual(got["bar"]["at_least_32_of_56_pairs_both_right"], both >= 32)

    def test_old_conditions_still_count(self):
        self.assertEqual(self.read(56, 0, engine="stub")["verdict"], "FAIL", "stub answers")

    def test_readme_states_the_bar_and_the_levels_without_ai(self):
        readme = (HERE / "README.md").read_text(encoding="utf-8")
        doc, old, _context = checks.load()
        words, n = checks.word_counting(CASES, old["cases"]), len(CASES)
        rule = round(checks.single_rules(doc["cases"])[0][0] * n)
        need = next(k for k in range(n) if run_eval.wilson(k, n)[0] > 0.5)
        for text in (f"| {rule} of {n} |", f"| {need} of {n} |",
                     f"| {words['new_left_out']} of {n}, {words['new_pairs']} of 56 pairs |",
                     "**80 of 112, 32 of 56 pairs**", "proves nothing about real traffic"):
            self.assertIn(text, readme)


if __name__ == "__main__":
    unittest.main(verbosity=1)
