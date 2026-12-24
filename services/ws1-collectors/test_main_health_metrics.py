"""WS-1 main.py health + metrics wiring regressions (gap-hunt round 4).

Covers the three main.py fixes:

- #70: main() used to call ``serve({}, ...)`` with an EMPTY handler map, so
  zero runner worker threads started and the runner's HealthState (only ever
  flipped by those workers) stayed permanently "ok" -- /health was a hardcoded
  200 forever, even with the bus unreachable and the UDP ingest daemon dead.
  Fix: WS-1 now passes a REAL handler map (``build_health_handlers``), so the
  runner starts a worker; a bus outage now reports 503. Tests assert the map is
  non-empty, and that serve() with a healthy bus reports 200 while a broken
  bus reports 503.
- #71/#76: ``_syslog_metrics`` nested everything under ``{"syslog_udp": {...}}``
  and render_prometheus only renders top-level NUMERIC leaves, so /metrics/prom
  emitted ZERO WS-1 gauges (structurally valid, simply empty). Fix: the metrics
  dict is now FLAT; tests assert the flat keys exist and that
  render_prometheus() emits real gauge lines for them.

- Review M2b of PR #245 (follow-up): a liveness handler exception is absorbed by the runner's worker loop, so
  /health stayed 200 with the syslog UDP listener dead (seen with a UDP bind failure). Fix: serve() takes a
  ``health_check`` and ws1 passes ``listener_health_check``. Tests: the check itself, serve() answering 503 with the
  reason (200 positive control), and the REAL daemon (subprocess) whose UDP bind fails answering /health 503, while
  the same daemon with a bindable address answers 200.

Standalone unittest script, zero infra (memory bus), run from the service dir.
"""
from __future__ import annotations

import json
import os
import queue
import socket
import sys
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(SERVICES))
sys.path.insert(0, str(HERE))
os.environ["BUS_BACKEND"] = "memory"

import main as ws1  # noqa: E402
from shared.bus import Bus  # noqa: E402
from shared import runner  # noqa: E402


class _FakeUDP:
    """Minimal stand-in for SyslogUDPServer exposing just what
    build_health_handlers() / _syslog_metrics() touch."""

    def __init__(self, is_running=True):
        self._running = is_running
        self.events_produced = 10
        self.events_dropped = 2
        self.events_shed = 3
        self.events_spooled = 1
        self.events_lost = 0
        self.events_queue_full = 0
        self.events_empty = 4
        self.recv_oserror_total = 1

    def is_running(self):
        return self._running

    def per_source_metrics(self):
        return {"10.0.0.1": {"produced": 10, "dropped": 2, "shed": 3, "empty": 0}}

    def sender_load_metrics(self):
        return {"syslog_senders": 1, "syslog_top_sender_share": 1.0, "syslog_senders_throttled": 1}

    def seconds_since_last_event(self):
        return 1.5


class TestBuildHealthHandlers(unittest.TestCase):
    """#70: WS-1 must hand the runner a REAL handler map, not serve({})."""

    def test_map_is_non_empty(self):
        handlers = ws1.build_health_handlers(_FakeUDP(is_running=True))
        self.assertTrue(handlers, "serve() must no longer be given an empty handler map")
        self.assertEqual(len(handlers), 1)
        topic, (group, handler) = next(iter(handlers.items()))
        self.assertEqual(group, ws1._HEALTH_GROUP)
        self.assertTrue(callable(handler))

    def test_handler_passes_when_udp_alive(self):
        _, (_, handler) = next(iter(ws1.build_health_handlers(_FakeUDP(is_running=True)).items()))
        self.assertIsNone(handler({"probe": 1}))

    def test_handler_raises_when_udp_down(self):
        _, (_, handler) = next(iter(ws1.build_health_handlers(_FakeUDP(is_running=False)).items()))
        with self.assertRaises(RuntimeError):
            handler({"probe": 1})

    def test_handler_raises_when_udp_none(self):
        _, (_, handler) = next(iter(ws1.build_health_handlers(None).items()))
        with self.assertRaises(RuntimeError):
            handler({"probe": 1})


def _start_serve(handlers, **kwargs):
    """Start runner.serve on an OS-assigned health port (health_port=0) and
    return (port, shutdown, thread) once the port is known: no probe-then-bind
    race, so concurrent gate runs on one machine cannot collide."""
    shutdown = threading.Event()
    bound = queue.Queue()
    t = threading.Thread(
        target=runner.serve, args=(handlers,),
        kwargs=dict(health_port=0, shutdown=shutdown, service_name="ws1-test", idle_sleep_s=0.05,
                    install_signal_handlers=False, on_health_bound=bound.put, **kwargs),
        daemon=True)
    t.start()
    return bound.get(timeout=5), shutdown, t


def _run_serve(handlers, bus_factory):
    return _start_serve(handlers, bus_factory=bus_factory)


def _http_status(url, timeout=3):
    # Both submodules imported locally, together: `urllib.request` isn't
    # otherwise referenced at module scope (ruff's F401 correctly flags a
    # bare top-level `import urllib.request` as unused there), but dropping
    # it entirely breaks urlopen() below at runtime -- `import urllib.error`
    # alone does not register `request` as an attribute of the `urllib`
    # package, so `urllib.request.urlopen` raises AttributeError, silently
    # swallowed by the bare except below (status always came back None).
    import urllib.error
    import urllib.request
    try:
        with urllib.request.urlopen(url, timeout=timeout) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()
    except Exception:
        return None, ""


def _poll_status(url, expect, timeout=4.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        status, _ = _http_status(url)
        if status == expect:
            return status, True
        time.sleep(0.05)
    status, _ = _http_status(url)
    return status, status == expect


class TestServeHealthRealWorker(unittest.TestCase):
    """#70: with a REAL worker in the map, /health is driven by that worker's
    ability to reach the bus -- a broken bus now reports 503 instead of the old
    hardcoded 200 (which an empty handler map forced)."""

    def test_health_ok_on_healthy_bus(self):
        bus = Bus()
        port, shutdown, t = _run_serve(ws1.build_health_handlers(_FakeUDP(True)),
                                       lambda: bus)
        try:
            status, ok = _poll_status(f"http://127.0.0.1:{port}/health", 200)
            self.assertTrue(ok, f"healthy serve() should report 200, got {status}")
        finally:
            shutdown.set()
            t.join(timeout=5)

    def test_health_503_when_bus_unreachable(self):
        class _BrokenBus:
            def consume(self, *a, **k):
                raise RuntimeError("bus unreachable (test)")

            def claim_pending(self, *a, **k):
                raise RuntimeError("no bus")

            def depth(self, *a, **k):
                raise RuntimeError("no bus")

            def lag(self, *a, **k):
                raise RuntimeError("no bus")

        port, shutdown, t = _run_serve(ws1.build_health_handlers(_FakeUDP(True)),
                                       lambda: _BrokenBus())
        try:
            status, ok = _poll_status(f"http://127.0.0.1:{port}/health", 503)
            self.assertTrue(ok,
                            "a bus outage must now report 503 (not the old hardcoded "
                            f"200); got {status}")
        finally:
            shutdown.set()
            t.join(timeout=5)


class _FakeListener:
    def __init__(self, running):
        self._running = running

    def is_running(self):
        return self._running


class TestListenerHealthCheck(unittest.TestCase):
    """M2b follow-up: /health itself reports a dead ingest listener (not only the liveness worker's PEL)."""

    def test_check_reasons(self):
        self.assertIsNone(ws1.listener_health_check(_FakeUDP(True))())
        self.assertEqual(ws1.listener_health_check(_FakeUDP(False))(), "syslog UDP ingest daemon is not running")
        self.assertEqual(ws1.listener_health_check(None)(), "syslog UDP ingest daemon is not running")
        self.assertEqual(ws1.listener_health_check(_FakeUDP(True), http=_FakeListener(False))(),
                         "HTTP/JSON ingest daemon is not running")
        self.assertEqual(ws1.listener_health_check(_FakeUDP(True), tcp=_FakeListener(False))(),
                         "syslog TCP ingest daemon is not running")
        self.assertIsNone(ws1.listener_health_check(_FakeUDP(True), _FakeListener(True), _FakeListener(True))())

    def _serve_status(self, udp, check=True):
        bus = Bus()
        port, shutdown, t = _start_serve(ws1.build_health_handlers(udp), bus_factory=lambda: bus,
                                         health_check=ws1.listener_health_check(udp) if check else None)
        try:
            want = 200 if udp.is_running() else 503
            status, _ok = _poll_status(f"http://127.0.0.1:{port}/health", want)
            time.sleep(0.3)  # let the liveness worker run a heartbeat or two
            return _http_status(f"http://127.0.0.1:{port}/health")
        finally:
            shutdown.set()
            t.join(timeout=5)

    def test_serve_503_when_udp_down(self):
        status, body = self._serve_status(_FakeUDP(False))
        self.assertEqual(status, 503, f"a dead UDP listener must make /health 503, got {status} {body}")
        self.assertIn("syslog UDP ingest daemon is not running", body)

    def test_serve_200_when_udp_up(self):
        status, body = self._serve_status(_FakeUDP(True))
        self.assertEqual(status, 200, f"positive control: live listeners -> 200, got {status} {body}")

    def test_without_check_the_old_gap_is_visible(self):
        # Control: the same dead listener WITHOUT health_check reads 200 (the handler exception never reaches
        # /health), which is exactly the gap the check closes.
        status, _ = self._serve_status(_FakeUDP(False), check=False)
        self.assertEqual(status, 200)

    def test_broken_check_is_503(self):
        def boom():
            # Review R3 of PR #271: an exception message can carry an address; it must not reach /health.
            raise ValueError("redis 10.9.8.7:6379 refused")
        handler = runner._make_health_handler("svc", runner.HealthState(), None, None, boom)
        from http.server import ThreadingHTTPServer
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            status, body = _http_status(f"http://127.0.0.1:{srv.server_address[1]}/health")
            self.assertEqual(status, 503, body)
            self.assertIn("health check failed: ValueError", body)
            self.assertNotIn("10.9.8.7", body, "the exception message (an address) must stay out of /health")
            self.assertNotIn("6379", body)
        finally:
            srv.shutdown()
            srv.server_close()


def _run_real_daemon(udp_host, timeout=60.0, tcp_host="127.0.0.1", extra_env=None, on_up=None):
    """Real ws1 main.py (subprocess, memory bus, loopback): return the /health status and body once it answers.
    ``on_up(base_url, log_tail)`` runs before the daemon is stopped."""
    import subprocess  # noqa: PLC0415
    from testkit_daemon import LogTail, stop  # noqa: PLC0415
    # PORT=0: the OS picks the health port, read back from the daemon's "serving" log line (concurrent gate runs);
    # FENGARDE_LOG_LEVEL=info so a quieter level in the caller's shell cannot hide that line.
    env = {**os.environ, "BUS_BACKEND": "memory", "WS1_SEED_MOCK": "0", "PYTHONUNBUFFERED": "1",
           "FENGARDE_LOG_LEVEL": "info", "PORT": "0",
           "SYSLOG_UDP_HOST": udp_host, "SYSLOG_UDP_PORT": "0", "SYSLOG_TCP_HOST": tcp_host,
           "SYSLOG_TCP_PORT": "0", "INGEST_HTTP_HOST": "127.0.0.1", "INGEST_HTTP_PORT": "0"}
    for k in ("FENGARDE_INGEST_TOKEN", "FENGARDE_INGEST_DEV_LOOPBACK", "FENGARDE_PROFILE",
              "FENGARDE_INGEST_SENDER_TOKENS_FILE"):
        env.pop(k, None)
    env.update(extra_env or {})
    proc = subprocess.Popen([sys.executable, str(HERE / "main.py")], env=env, cwd=str(HERE),
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8",
                            errors="replace")
    tail = LogTail(proc)
    status, body = None, ""
    try:
        deadline = time.monotonic() + timeout
        port = tail.port("serving", "health_port", timeout=timeout)
        while port is not None and time.monotonic() < deadline and proc.poll() is None:
            status, body = _http_status(f"http://127.0.0.1:{port}/health", timeout=2)
            if status is not None:
                time.sleep(1.0)  # well past the first liveness heartbeat
                status, body = _http_status(f"http://127.0.0.1:{port}/health", timeout=2)
                if on_up is not None:
                    on_up(f"http://127.0.0.1:{port}", tail)
                break
            time.sleep(0.3)
    finally:
        out = stop(proc, tail)
    try:
        body = json.loads(body) if body else {}
    except ValueError:
        pass
    return status, body, out


class TestRealDaemonHealth(unittest.TestCase):
    """M2b follow-up through the REAL daemon: a failed syslog UDP bind makes /health 503 (it used to stay 200)."""

    def test_udp_bind_failure_is_503(self):
        # 203.0.113.1 (TEST-NET-3) is not a local address, so the UDP bind fails on every OS.
        status, body, out = _run_real_daemon("203.0.113.1")
        self.assertIn("syslog UDP bind failed", out)
        self.assertEqual(status, 503, f"UDP bind failed -> /health must be 503, got {status} {body}: {out[-800:]}")
        self.assertEqual(body.get("error"), "syslog UDP ingest daemon is not running")

    def test_udp_bound_is_200(self):
        status, body, out = _run_real_daemon("127.0.0.1")
        self.assertEqual(status, 200, f"positive control: bound listeners -> 200, got {status} {body}: {out[-800:]}")

    def test_tcp_bind_failure_is_503(self):
        # Review SF1 of PR #271: SyslogTCPServer binds in __init__, so a failed bind used to leave tcp=None, which
        # read as "not configured" (200). UDP binds fine here; only TCP fails.
        status, body, out = _run_real_daemon("127.0.0.1", tcp_host="203.0.113.1")
        self.assertIn("syslog TCP listener not started", out)
        self.assertEqual(status, 503, f"TCP bind failed -> /health must be 503, got {status} {body}: {out[-800:]}")
        self.assertEqual(body.get("error"), "syslog TCP ingest daemon is not running")

    def test_http_bind_failure_is_503(self):
        # Review M2 of PR #271: with a token the HTTP listener is constructed and binds in start(); a failed bind must
        # reach /health, so main() must wire http into the check (dropping that argument fails this test).
        status, body, out = _run_real_daemon("127.0.0.1", extra_env={
            "FENGARDE_INGEST_TOKEN": "health-test-ingest-token-0123456789abcdef",
            "INGEST_HTTP_HOST": "203.0.113.1"})
        self.assertIn("HTTP/JSON ingest not started", out)
        self.assertEqual(status, 503, f"HTTP bind failed -> /health must be 503, got {status} {body}: {out[-800:]}")
        self.assertEqual(body.get("error"), "HTTP/JSON ingest daemon is not running")

    def test_http_construction_failure_is_503(self):
        # Review N3 of PR #271: a REQUESTED HTTP listener (token set) whose construction fails -- here the spool path
        # is a directory, refused by BoundedSpool on every OS -- used to leave http=None ("not configured", 200).
        import tempfile  # noqa: PLC0415
        with tempfile.TemporaryDirectory() as d:
            status, body, out = _run_real_daemon("127.0.0.1", extra_env={
                "FENGARDE_INGEST_TOKEN": "health-test-ingest-token-0123456789abcdef",
                "INGEST_HTTP_SPOOL_PATH": d})
        self.assertIn("HTTP/JSON ingest not started", out)
        self.assertEqual(status, 503, f"HTTP construction failed -> /health must be 503, got {status} {body}: "
                                      f"{out[-800:]}")
        self.assertEqual(body.get("error"), "HTTP/JSON ingest daemon is not running")

    def test_http_dev_loopback_construction_failure_is_503(self):
        # Same as above, requested by FENGARDE_INGEST_DEV_LOOPBACK instead of a token (no token set).
        import tempfile  # noqa: PLC0415
        with tempfile.TemporaryDirectory() as d:
            status, body, out = _run_real_daemon("127.0.0.1", extra_env={
                "FENGARDE_INGEST_DEV_LOOPBACK": "1", "INGEST_HTTP_SPOOL_PATH": d})
        self.assertIn("HTTP/JSON ingest not started", out)
        self.assertEqual(status, 503, f"dev-loopback HTTP construction failed -> /health must be 503, got {status} "
                                      f"{body}: {out[-800:]}")
        self.assertEqual(body.get("error"), "HTTP/JSON ingest daemon is not running")

    def test_http_not_requested_is_not_configured(self):
        # Control for N3: no token and no dev loopback is the deliberate refusal; it stays "not configured" (200).
        status, body, out = _run_real_daemon("127.0.0.1")
        self.assertIn("HTTP/JSON ingest not started", out)
        self.assertEqual(status, 200, f"no token -> HTTP not configured, /health 200, got {status} {body}")


class _RaisingSock:
    """Wraps the real UDP socket; recvfrom raises a non-OSError, which ends the recv thread (review SF1 of #271)."""

    def __init__(self, real):
        self._real = real

    def recvfrom(self, _n):
        raise RuntimeError("recv thread crash (test)")

    def close(self):
        self._real.close()


class TestUdpRecvThreadDeath(unittest.TestCase):
    """Review SF1 of PR #271: the UDP recv thread dying on a non-OSError used to leave is_running() True (flag only),
    so /health stayed 200. Real SyslogUDPServer, in process."""

    def _serve(self, udp):
        bus = Bus()
        return _start_serve(ws1.build_health_handlers(udp), bus_factory=lambda: bus,
                            health_check=ws1.listener_health_check(udp))

    def test_recv_thread_death_is_503(self):
        from collectors.syslog_udp_server import SyslogUDPServer  # noqa: PLC0415
        udp = SyslogUDPServer(Bus(), host="127.0.0.1", port=0)
        udp._sock = _RaisingSock(udp._sock)
        udp.start()
        try:
            deadline = time.monotonic() + 5
            while udp._recv_thread is not None and udp._recv_thread.is_alive() and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(udp._running.is_set(), "precondition: the running flag is still set")
            self.assertFalse(udp.is_running(), "a dead recv thread must make is_running() False")
            port, shutdown, t = self._serve(udp)
            try:
                status, ok = _poll_status(f"http://127.0.0.1:{port}/health", 503)
                self.assertTrue(ok, f"dead recv thread -> /health 503, got {status}")
                self.assertIn("syslog UDP ingest daemon is not running", _http_status(
                    f"http://127.0.0.1:{port}/health")[1])
            finally:
                shutdown.set()
                t.join(timeout=5)
        finally:
            udp.stop()

    def test_live_server_is_200(self):
        from collectors.syslog_udp_server import SyslogUDPServer  # noqa: PLC0415
        udp = SyslogUDPServer(Bus(), host="127.0.0.1", port=0)
        udp.start()
        try:
            self.assertTrue(udp.is_running(), "positive control: a live server is running")
            port, shutdown, t = self._serve(udp)
            try:
                status, ok = _poll_status(f"http://127.0.0.1:{port}/health", 200)
                self.assertTrue(ok, f"positive control: live UDP -> 200, got {status}")
            finally:
                shutdown.set()
                t.join(timeout=5)
        finally:
            udp.stop()
        self.assertFalse(udp.is_running(), "after stop() the server is not running")

    def test_worker_death_reads_down(self):
        from collectors.syslog_udp_server import SyslogUDPServer  # noqa: PLC0415
        udp = SyslogUDPServer(Bus(), host="127.0.0.1", port=0, workers=2)
        udp.start()
        try:
            self.assertTrue(udp.is_running(), "precondition: live")
            udp._queue.put(None)  # one worker leaves its loop while the server is still running
            deadline = time.monotonic() + 5
            while all(t.is_alive() for t in udp._worker_threads) and time.monotonic() < deadline:
                time.sleep(0.05)
            self.assertTrue(udp._running.is_set() and udp._recv_thread.is_alive(), "precondition: flag + recv alive")
            self.assertFalse(udp.is_running(), "a dead worker thread must make is_running() False")
        finally:
            udp.stop()

    def test_failed_listener_reads_down(self):
        self.assertEqual(ws1.listener_health_check(_FakeUDP(True), tcp=ws1.FailedListener())(),
                         "syslog TCP ingest daemon is not running")
        self.assertEqual(ws1.FailedListener().metrics(), {})


class TestSyslogMetricsFlattened(unittest.TestCase):
    """#71/#76: _syslog_metrics must be FLAT so render_prometheus emits real
    gauges for the ingest-edge counters -- a nested {"syslog_udp": {...}}
    wrapper silenced them all (structurally valid, simply empty)."""

    def test_metrics_are_flat_not_nested(self):
        m = ws1._syslog_metrics(_FakeUDP())
        self.assertNotIn("syslog_udp", m,
                         "metrics must be flat, not wrapped under a syslog_udp "
                         "dict that render_prometheus skips")
        for key in ("events_produced", "events_dropped", "events_shed",
                    "events_spooled", "events_lost", "events_queue_full",
                    "events_empty", "recv_oserror_total",
                    "seconds_since_last_event"):
            self.assertIn(key, m, f"flat metric {key} missing")
        self.assertIsInstance(m["events_produced"], int)

    def test_udp_none_returns_empty(self):
        self.assertEqual(ws1._syslog_metrics(None), {})

    def test_render_prometheus_emits_gauges_for_flat_keys(self):
        m = ws1._syslog_metrics(_FakeUDP())
        text = runner.render_prometheus("ws1-collectors", {}, extra=m)
        for key in ("events_produced", "events_dropped", "events_shed",
                    "events_spooled", "events_lost", "events_queue_full",
                    "events_empty", "recv_oserror_total"):
            self.assertIn(f'field="{key}"', text,
                          f"render_prometheus must emit a gauge for flat key {key}")
            self.assertIn("fengarde_extra", text)
        for key in ("syslog_senders", "syslog_top_sender_share", "syslog_senders_throttled"):
            self.assertIn(f'field="{key}"', text)
        # The per-source breakdown is a dict leaf -> intentionally NOT a gauge.
        self.assertNotIn('field="per_source"', runner.render_prometheus(
            "ws1-collectors", {}, extra=ws1._syslog_metrics(_FakeUDP(), per_source=True)))


class TestNoSenderAddressWithoutLogin(unittest.TestCase):
    """/metrics and /metrics/prom ask for no login, so they carry numbers about the senders and no address."""

    def _real_daemon_metrics(self, **env):
        """Both metrics bodies of a real main.py that has received a datagram from this host, and its log."""
        got = {}

        def on_up(base, tail):
            udp_port = tail.port("syslog UDP listening")
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and not got.get("extra", {}).get("events_produced"):
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.sendto(b"<13>Dec 24 10:00:00 host app: hello", ("127.0.0.1", udp_port))
                time.sleep(0.2)
                got["body"] = _http_status(base + "/metrics")[1]
                got["extra"] = json.loads(got["body"])["extra"]
            got["prom"] = _http_status(base + "/metrics/prom")[1]

        _, _, out = _run_real_daemon("127.0.0.1", extra_env={"SYSLOG_METRICS_PER_SOURCE": "", **env}, on_up=on_up)
        self.assertTrue(got.get("extra", {}).get("events_produced"), f"control: one event arrived: {out[-800:]}")
        return got["extra"], got["body"], got["prom"], out

    def test_default_names_no_sender(self):
        extra, body, prom, _ = self._real_daemon_metrics()
        self.assertEqual((extra["syslog_senders"], extra["syslog_top_sender_share"]), (1, 1.0))
        self.assertNotIn("per_source", extra)
        self.assertNotIn("127.0.0.1", body + prom)

    def test_setting_adds_the_addresses(self):
        extra, _, prom, out = self._real_daemon_metrics(SYSLOG_METRICS_PER_SOURCE="1")
        self.assertIn("127.0.0.1", extra["per_source"])
        self.assertNotIn("127.0.0.1", prom)
        self.assertIn("SYSLOG_METRICS_PER_SOURCE is on", out)

    def test_setting_is_off_unless_clearly_on(self):
        log = mock.Mock()
        for value, on in ((None, False), ("", False), ("0", False), ("no", False), ("maybe", False),
                          ("1", True), ("TRUE", True), (" yes ", True), ("on", True)):
            with self.subTest(value=value), mock.patch.dict(os.environ):
                os.environ.pop("SYSLOG_METRICS_PER_SOURCE", None)
                if value is not None:
                    os.environ["SYSLOG_METRICS_PER_SOURCE"] = value
                log.reset_mock()
                self.assertIs(ws1._per_source_metrics_enabled(log), on)
                self.assertEqual(log.warn.called, on or value == "maybe")


if __name__ == "__main__":
    unittest.main(verbosity=2)
