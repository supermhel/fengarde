"""Contract tests for tools/capacity_envelope.py (CI capacity lane, roadmap S4)."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capacity_envelope as ce  # noqa: E402

SPECS = {"vcpu": 4, "ram_gib": 15.6, "cpu_model": "AMD EPYC 7763 64-Core Processor",
         "os": "Ubuntu 24.04.1 LTS", "kernel": "6.8.0", "loadavg_1_5_15": [0.5, 0.4, 0.3],
         "docker": {"ncpu": 4, "mem_gib": 15.6}, "runner": {"image_os": "ubuntu24", "image_version": "20261201.1"},
         "git_sha": "0123456789abcdef"}


def sample(t, phase, backlog, read=0):
    return {"t": t, "phase": phase, "produced": 0,
            "streams": {"alerts": {"groups": {"cg-correlate": {"lag": backlog, "pending": 0, "read": read}}}}}


def soak_samples(slope_per_s, n=40, dt=3.0):
    return [sample(1000 + i * dt, "soak", int(100 + slope_per_s * i * dt), read=int(i * dt * 125)) for i in range(n)]


class Envelope(unittest.TestCase):
    def test_label_is_exact_and_names_runner_specs(self):
        md, v = ce.build_report(SPECS, {"steps": []}, [], "WS-2 x2, WS-4 x3")
        self.assertEqual(v["label"], "CI runner envelope (GitHub-hosted runner, 4 vCPU, 15.6 GiB RAM, "
                                     "AMD EPYC 7763 64-Core Processor, Ubuntu 24.04.1 LTS), not server hardware")
        self.assertIn(v["label"], md)

    def test_ws8_flat_backlog_kept_up(self):
        v = ce.ws8_soak_verdict(soak_samples(0.0), {"offered_eps": 500, "minutes": 2, "post_drain_seconds": 4.0})
        self.assertEqual(v["verdict"], "KEPT UP")
        self.assertAlmostEqual(v["ws8_alert_msgs_per_s"], 125.0, delta=1)

    def test_ws8_growing_backlog_fell_behind(self):
        # ~1,150 messages/min, the laptop soak in benchmark/loadtest.md section 7a
        v = ce.ws8_soak_verdict(soak_samples(1150 / 60), {"offered_eps": 500, "minutes": 2, "post_drain_seconds": 54})
        self.assertEqual(v["verdict"], "FELL BEHIND")
        self.assertGreater(v["slope_second_half_per_min"], 1000)

    def test_ws8_no_drain_is_not_kept_up(self):
        v = ce.ws8_soak_verdict(soak_samples(0.0), {"offered_eps": 500, "minutes": 2, "post_drain_seconds": None})
        self.assertEqual(v["verdict"], "FELL BEHIND")

    def test_ws8_without_soak_samples_is_no_data(self):
        self.assertEqual(ce.ws8_soak_verdict([], None)["verdict"], "NO DATA")

    def test_step_held_rule(self):
        self.assertTrue(ce.step_held({"offered_eps": 500, "os_events_docs_per_s": 498.0, "raw_lag_end": 10, "norm_lag_end": 40}))
        self.assertFalse(ce.step_held({"offered_eps": 500, "os_events_docs_per_s": 460.0, "raw_lag_end": 0, "norm_lag_end": 0}))
        self.assertFalse(ce.step_held({"offered_eps": 500, "os_events_docs_per_s": 499.0, "raw_lag_end": 3000, "norm_lag_end": 0}))

    def test_report_cli_fails_when_loadtest_skipped(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "specs.json").write_text(json.dumps(SPECS))
            rc = ce.main(["report", "--specs", str(p / "specs.json"), "--run", str(p / "missing"),
                          "--md", str(p / "e.md"), "--json", str(p / "e.json")])
            self.assertEqual(rc, 1)

    def test_report_cli_writes_table_and_verdict(self):
        summary = {"date_utc": "2026-12-03T10:00:00Z",
                   "steps": [{"offered_eps": 300, "os_events_docs_per_s": 300.0, "ws2_normalize_eps": 300.0,
                              "ws4_detect_eps": 300.0, "lag_end": 20, "raw_lag_end": 0, "norm_lag_end": 5,
                              "container_cpu_pct": {"redis": {"mean": 40.0, "max": 60.0}}},
                             {"offered_eps": 800, "os_events_docs_per_s": 600.0, "lag_end": 9000,
                              "raw_lag_end": 3000, "norm_lag_end": 4000}],
                   "drain": {"backlog_msgs_at_stop": 9000, "drain_seconds": 30.0},
                   "soak": {"offered_eps": 500, "minutes": 2, "events_sent": 60000, "post_drain_seconds": 3.0}}
        with tempfile.TemporaryDirectory() as d:
            p = Path(d)
            (p / "specs.json").write_text(json.dumps(SPECS))
            (p / "run.json").write_text(json.dumps(summary))
            (p / "run.samples.jsonl").write_text("\n".join(json.dumps(s) for s in soak_samples(0.0)))
            rc = ce.main(["report", "--specs", str(p / "specs.json"), "--run", str(p / "run"),
                          "--md", str(p / "e.md"), "--json", str(p / "e.json")])
            self.assertEqual(rc, 0)
            v = json.loads((p / "e.json").read_text())
            md = (p / "e.md").read_text()
        self.assertEqual(v["held_rates"], [300])
        self.assertEqual(v["max_held_rate"], 300)
        self.assertEqual(v["ws8_soak"]["verdict"], "KEPT UP")
        self.assertIn("| 300 | 300 | 300 | 300 | 20 | 40% | yes |", md)
        self.assertIn("| 800 |", md)

    def test_max_held_rate_stops_at_first_failure(self):
        ok = {"os_events_docs_per_s": None, "raw_lag_end": 0, "norm_lag_end": 0}
        steps = [{**ok, "offered_eps": r, "os_events_docs_per_s": float(r)} for r in (100, 200)]
        steps.append({**ok, "offered_eps": 400, "os_events_docs_per_s": 100.0})
        steps.append({**ok, "offered_eps": 800, "os_events_docs_per_s": 800.0})  # held again after a failure
        self.assertEqual(ce.max_held_before_failure(steps), 200)
        self.assertIsNone(ce.max_held_before_failure([]))

    def test_committed_raw_runs_reproduce_their_envelope_json(self):
        raw = Path(__file__).resolve().parents[1] / "benchmark" / "raw"
        runs = sorted(raw.glob("ci-envelope-*-run*.envelope.json"))
        self.assertGreaterEqual(len(runs), 2)
        for env in runs:
            stem = str(env)[: -len(".envelope.json")]
            committed = json.loads(env.read_text(encoding="utf-8"))
            specs = json.loads(Path(f"{stem}.runner-specs.json").read_text(encoding="utf-8"))
            summary = json.loads(Path(f"{stem}.json").read_text(encoding="utf-8"))
            _, again = ce.build_report(specs, summary, ce.load_samples(Path(f"{stem}.samples.jsonl")),
                                       committed["config"])
            self.assertEqual(again, committed, env.name)

    def test_specs_reads_this_machine(self):
        s = ce.collect_specs()
        self.assertIsInstance(s["vcpu"], int)
        self.assertIn("runner", s)


if __name__ == "__main__":
    unittest.main(verbosity=2)
