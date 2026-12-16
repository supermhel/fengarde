"""tools/gate_timing.py: stanza durations from header timestamps, and the
wrapper keeps the gate's exit code (a timing wrapper that turned a red gate
green would be a gate that passes when it should fail)."""
from __future__ import annotations

import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import gate_timing as gt  # noqa: E402


class TestStanzaDurations(unittest.TestCase):
    def test_each_stanza_runs_to_the_next_header(self):
        lines = [(0.0, "== a ==\n"), (1.0, "ok\n"), (5.0, "== b ==\n"), (6.0, "[OK]\n")]
        self.assertEqual(gt.stanza_durations(lines, end=20.0),
                         [("== a ==", 5.0), ("== b ==", 15.0)])

    def test_output_before_the_first_header_is_a_preamble(self):
        lines = [(0.0, "setup\n"), (2.0, "== a ==\n")]
        self.assertEqual(gt.stanza_durations(lines, end=3.0),
                         [("(preamble)", 2.0), ("== a ==", 1.0)])

    def test_no_output(self):
        self.assertEqual(gt.stanza_durations([], end=1.0), [])

    def test_report_ranks_slowest_first(self):
        text = gt.report([("== fast ==", 1.0), ("== slow ==", 9.0)], top=1)
        self.assertIn("2 stanza(s)", text)
        self.assertIn("== slow ==", text)
        self.assertNotIn("== fast ==", text)


class TestWrapperKeepsExitCode(unittest.TestCase):
    def _run(self, code: str) -> int:
        with redirect_stdout(io.StringIO()):
            return gt.main(["--", sys.executable, "-c", code])

    def test_red_gate_stays_red(self):
        self.assertEqual(self._run("print('== s =='); raise SystemExit(1)"), 1)

    def test_green_gate_stays_green(self):
        self.assertEqual(self._run("print('== s ==')"), 0)


if __name__ == "__main__":
    unittest.main()
