#!/usr/bin/env python3
"""Run real log senders against ws1 and check what comes out of WS-2 and WS-4.

    python tools/real_sender_check.py                 # every case, about 5 minutes
    python tools/real_sender_check.py --list          # the cases
    python tools/real_sender_check.py --only rsyslog  # cases whose name starts with this
    python tools/real_sender_check.py --spool --raised-limits   # ws1 with its spools and larger HTTP requests
    python tools/real_sender_check.py --json out.json # full results with sample lines

Needs Docker on Linux, openssl, and the ws1/ws2/ws4 Python packages. Not part of `make test`: it pulls images.

How it works
* An empty Docker network with the gateway 192.0.2.10 gives this host the placeholder address of the shipping guides.
  ws1's own listeners run in this process on that address, with the compose defaults, so the configuration files of
  the guides are mounted byte for byte.
* Each case starts one sender (images pinned by digest) and two real sshd containers (Debian 13 / OpenSSH 10.0 and
  Debian 12 / OpenSSH 9.2) whose /dev/log is the sender's. Wrong-password logins are made with the real ssh client,
  other messages with logger(1).
* What reaches the bus goes through WS-2's normalize_one and WS-4's Detector, as in tools/integration_e2e.py.

Every check that fails and is not listed in the case's ``known`` makes the exit status 1. ``known`` failures are
explained in docs/reports/real-syslog-senders-2026-12-24.md.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Callable, Optional

ROOT = Path(__file__).resolve().parents[1]
SERVICES = ROOT / "services"
CONFIGS = ROOT / "docs" / "guides" / "shipping" / "configs"

IMAGES = {
    "rsyslog": ("rsyslog 8.2610.0", "rsyslog/rsyslog-collector:2026-10",
                "rsyslog/rsyslog-collector@sha256:d94de0a13a02bd243423808bdc85ba256814ee0edaace4b0fb1498ca70966341"),
    "syslog-ng": ("syslog-ng 4.13.1", "balabit/syslog-ng:4.13.1",
                  "balabit/syslog-ng@sha256:2538ac28268ed64b9593bbe9f5d6b7d8c92228f32d254780c6903dab34303ab0"),
    "fluent-bit": ("Fluent Bit 5.2.2", "fluent/fluent-bit:5.2.2",
                   "fluent/fluent-bit@sha256:eea52a2acac36efb36a1c19b14adce3b739ac2fe75aaa1a2cb6947a314db4caa"),
    "vector": ("Vector 0.64.0", "timberio/vector:0.64.0-debian",
               "timberio/vector@sha256:7082f74b3b403057f75fdde4233a61e91c665b3c94106cd1792b86c2a5042a63"),
    "ssh13": ("OpenSSH 10.0p2 (Debian 13)", "jenkins/ssh-agent:trixie-jdk21",
              "jenkins/ssh-agent@sha256:6e60dfb5955791ce10d735465eea81d75a352cff11133faf18ca44c30752a837"),
    "ssh12": ("OpenSSH 9.2p1 (Debian 12)", "jenkins/ssh-agent:bookworm-jdk21",
              "jenkins/ssh-agent@sha256:0965faef3eb2fae77b97982b1f357e34224dfd7b1b6d0c8a810adea1280f5fa6"),
}

WS1_IP = "192.0.2.10"  # the guides' placeholder; a small network whose gateway it is gives this host the address
WS1_NET = "192.0.2.8/29"
WS1_NAME = "ws1.example.internal"
OCTET_PORT = 5525  # a second TCP listener with SYSLOG_TCP_FRAMING=octet-counting (a real install has one or the other)
BRUTEFORCE_RULE = "6f1c8a2e-0d3b-4c11-9a21-7b5e2f9a1c01"
BURST = 5000
LOGINS = 12  # 4 connections x 3 wrong passwords per sshd

ORDINARY = "job finished with 3 warnings"
MULTI = ("line one", "line two", "  at line three")
UNICODE = "Grüße aus Köln – 日本語 Ωμέγα"
LONG_LEN = 10_003

# A main configuration as distributions ship it: local socket plus the drop-in directory the guides name.
RSYSLOG_MAIN = 'module(load="imuxsock")\n$IncludeConfig /etc/rsyslog.d/fengarde*.conf\n'
SYSLOGNG_MAIN = '@version: 4.13\n@include "scl.conf"\n@include "/etc/syslog-ng/conf.d/*.conf"\n'
#: Debian and Ubuntu ship a syslog-ng.conf that already reads the local sources.
SYSLOGNG_DISTRO_MAIN = ('@version: 4.13\n@include "scl.conf"\nsource s_src { system(); internal(); };\n'
                        'destination d_syslog { file("/var/log/syslog"); };\n'
                        'log { source(s_src); destination(d_syslog); };\n@include "/etc/syslog-ng/conf.d/*.conf"\n')

WORKLOAD = r"""
until [ -s /run/sshd.pid ] || [ $((n = n + 1)) -gt 100 ]; do sleep 0.2; done
ip=$(hostname -i | awk '{print $1}'); printf '#!/bin/sh\necho wrong\n' > /tmp/ap; chmod +x /tmp/ap
export SSH_ASKPASS=/tmp/ap SSH_ASKPASS_REQUIRE=force
for k in /etc/ssh/ssh_host_*_key.pub; do echo "$ip $(cat "$k")"; done > /tmp/known_hosts
for i in 1 2 3 4; do
  ssh -o UserKnownHostsFile=/tmp/known_hosts -o PreferredAuthentications=password \
      -o NumberOfPasswordPrompts=3 "$1$i@$ip" true >/dev/null 2>&1 &
done
wait
"""


@dataclass(frozen=True)
class Case:
    name: str
    image: str
    kind: str                       # devlog | journald | docker | relay
    wire: str                       # what the table calls the transport
    source: str                     # where the configuration comes from
    files: dict[str, Any]           # path in the container -> repo config file (Path) or text
    known: tuple[str, ...] = ()     # checks that are known to fail
    env: dict[str, str] = field(default_factory=dict)
    certs: str = "certs"            # "certs-wrong-ca": the sender trusts another CA, so nothing may arrive


def guide(name: str) -> Path:
    return CONFIGS / name


def swap(name: str, *pairs: tuple[str, str]) -> str:
    """A guide's configuration with the named strings replaced (each must be there)."""
    text = (CONFIGS / name).read_text(encoding="utf-8")
    for old, new in pairs:
        if old not in text:
            raise SystemExit(f"{name}: {old!r} not found")
        text = text.replace(old, new)
    return text


#: ws1 without a spool sheds what goes over 2000 events per second (compose default); see --spool.
SHED = ("burst-complete",)
#: Fluent Bit puts thousands of records into one request; ws1's default limits refuse it. See --raised-limits.
BODY_CAP = ("burst-complete",)
#: rsyslog cuts a message at 8 KB unless maxMessageSize is raised.
RSYSLOG_8K = ("long-complete", *SHED)
#: A container's sshd writes to stderr without the sshd tag, and Docker logs each line of a message on its own.
DOCKER_TEXT = ("ssh13-parsed", "ssh13-alert", "ssh12-parsed", "ssh12-alert", "multi-line-one-event", *SHED)


def rsyslog(name: str, wire: str, source: str, conf: Any, main: str = RSYSLOG_MAIN, **kw) -> Case:
    return Case(name, "rsyslog", kw.pop("kind", "devlog"), wire, source,
                {"/etc/rsyslog.conf": main, "/etc/rsyslog.d/fengarde.conf": conf}, kw.pop("known", RSYSLOG_8K), **kw)


def syslog_ng(name: str, wire: str, source: str, conf: Any, main: str = SYSLOGNG_MAIN, **kw) -> Case:
    return Case(name, "syslog-ng", kw.pop("kind", "devlog"), wire, source,
                {"/etc/syslog-ng/syslog-ng.conf": main, "/etc/syslog-ng/conf.d/fengarde.conf": conf},
                kw.pop("known", SHED), **kw)


def wrong_ca(case: Case) -> Case:
    """The same sender with a server-ca.pem that did not issue ws1's certificate."""
    return replace(case, name=case.name + "-wrong-ca", wire=case.wire + ", another server CA", certs="certs-wrong-ca", known=())


def build_cases() -> list[Case]:
    ng_rfc = 'network("192.0.2.10" port(5515) transport("tcp") flags(syslog-protocol) time-reopen(5))'
    cases = [
        rsyslog("rsyslog-tcp-3164", "TCP, RFC 3164", "configs/rsyslog-forward.conf", guide("rsyslog-forward.conf")),
        rsyslog("rsyslog-udp-3164", "UDP, RFC 3164", "same, Protocol udp, port 5514",
                swap("rsyslog-forward.conf", ('Port="5515" Protocol="tcp"', 'Port="5514" Protocol="udp"'),
                     ('\n          TCP_Framing="traditional"', ""))),
        rsyslog("rsyslog-tcp-5424", "TCP, RFC 5424", "configs/rsyslog-forward-rfc5424.conf",
                guide("rsyslog-forward-rfc5424.conf")),
        rsyslog("rsyslog-udp-5424", "UDP, RFC 5424", "same, Protocol udp, port 5514",
                swap("rsyslog-forward-rfc5424.conf", ('Port="5515" Protocol="tcp"', 'Port="5514" Protocol="udp"'),
                     ('TCP_Framing="traditional" ', ""))),
        rsyslog("rsyslog-octet-3164", "TCP octet-counted, RFC 3164", "syslog-tcp.md, TCP_Framing=octet-counted",
                swap("rsyslog-forward.conf", ('"5515"', f'"{OCTET_PORT}"'), ('"traditional"', '"octet-counted"'))),
        rsyslog("rsyslog-tls-5424", "TLS, RFC 5424", "configs/rsyslog-tls.conf", guide("rsyslog-tls.conf")),
        rsyslog("rsyslog-long", "TCP, RFC 5424, maxMessageSize 64k", "configs/rsyslog-forward-rfc5424.conf, syslog-tcp.md",
                guide("rsyslog-forward-rfc5424.conf"), main='global(maxMessageSize="64k")\n' + RSYSLOG_MAIN, known=SHED),
        rsyslog("rsyslog-relay", "UDP 514 -> relay -> TCP, RFC 3164", "configs/rsyslog-relay.conf",
                guide("rsyslog-relay.conf"), kind="relay"),
        rsyslog("rsyslog-tz-3164", "TCP, RFC 3164, host in Asia/Tokyo", "configs/rsyslog-forward.conf",
                guide("rsyslog-forward.conf"), env={"TZ": "Asia/Tokyo"}, known=("time", *RSYSLOG_8K)),
        rsyslog("rsyslog-tz-5424", "TCP, RFC 5424, host in Asia/Tokyo", "configs/rsyslog-forward-rfc5424.conf",
                guide("rsyslog-forward-rfc5424.conf"), env={"TZ": "Asia/Tokyo"}),
        syslog_ng("syslog-ng-tcp-3164", "TCP, RFC 3164", "configs/syslog-ng-forward.conf",
                  guide("syslog-ng-forward.conf")),
        syslog_ng("syslog-ng-distro-main", "TCP, RFC 3164, next to a distribution's own local source",
                  "configs/syslog-ng-forward.conf, using that source",
                  swap("syslog-ng-forward.conf", ("source s_local { system(); internal(); };\n", ""),
                       ("source(s_local)", "source(s_src)")), main=SYSLOGNG_DISTRO_MAIN),
        syslog_ng("syslog-ng-udp-3164", "UDP, RFC 3164", "same, transport udp, port 5514",
                  swap("syslog-ng-forward.conf", ('port(5515) transport("tcp") time-reopen(5)',
                                                  'port(5514) transport("udp")'))),
        syslog_ng("syslog-ng-tcp-5424", "TCP, RFC 5424", "configs/syslog-ng-forward-rfc5424.conf",
                  guide("syslog-ng-forward-rfc5424.conf")),
        syslog_ng("syslog-ng-driver-newline", "TCP, syslog() driver into the default listener", "not in a guide",
                  swap("syslog-ng-forward-rfc5424.conf", (ng_rfc, 'syslog("192.0.2.10" port(5515) transport("tcp"))')),
                  known=("ssh13-parsed", "ssh13-alert", "ssh12-parsed", "ssh12-alert", "multi-line-one-event", "unicode",
                         "long-complete", "no-dead-letters", *SHED)),
        syslog_ng("syslog-ng-driver-octet", "TCP, syslog() driver into an octet-counting listener", "not in a guide",
                  swap("syslog-ng-forward-rfc5424.conf",
                       (ng_rfc, f'syslog("192.0.2.10" port({OCTET_PORT}) transport("tcp"))'))),
        syslog_ng("syslog-ng-udp-5424", "UDP, RFC 5424 (syslog() driver)", "not in a guide",
                  swap("syslog-ng-forward-rfc5424.conf", (ng_rfc, 'syslog("192.0.2.10" port(5514) transport("udp"))'))),
        syslog_ng("syslog-ng-tls-5424", "TLS, RFC 5424", "configs/syslog-ng-tls.conf", guide("syslog-ng-tls.conf")),
        syslog_ng("syslog-ng-relay", "UDP 514 -> relay -> TCP, RFC 3164", "configs/syslog-ng-relay.conf",
                  guide("syslog-ng-relay.conf"), kind="relay"),
        Case("fluent-bit-journald", "fluent-bit", "journald", "HTTP, journald records",
             "configs/fluent-bit-journald.conf", {"/cfg/fluent-bit.conf": guide("fluent-bit-journald.conf")}, BODY_CAP),
        Case("fluent-bit-mtls", "fluent-bit", "journald", "HTTPS with client certificate, journald records",
             "configs/fluent-bit-journald-tls.conf", {"/cfg/fluent-bit.conf": guide("fluent-bit-journald-tls.conf")},
             BODY_CAP),
        Case("fluent-bit-docker", "fluent-bit", "docker", "HTTP, docker json-file records",
             "configs/fluent-bit-docker.conf",
             {"/cfg/fluent-bit.conf": guide("fluent-bit-docker.conf"), "/cfg/docker_ids.lua": guide("docker_ids.lua"),
              "/cfg/fluent-bit-docker-parsers.conf": guide("fluent-bit-docker-parsers.conf")}, DOCKER_TEXT),
        Case("vector-journald", "vector", "journald", "TCP, RFC 3164 built by the remap",
             "configs/vector-journald.toml", {"/cfg/vector.toml": guide("vector-journald.toml")}, SHED),
        Case("vector-mtls", "vector", "journald", "HTTPS with client certificate, RFC 3164 built by the remap",
             "configs/vector-journald-tls.toml", {"/cfg/vector.toml": guide("vector-journald-tls.toml")}),
        Case("vector-docker", "vector", "docker", "TCP, RFC 3164 built by the remap",
             "configs/vector-docker.toml", {"/cfg/vector.toml": guide("vector-docker.toml")}, DOCKER_TEXT),
    ]
    return cases + [wrong_ca(c) for c in cases if c.name.endswith(("-mtls", "-tls-5424"))]


# ---------------------------------------------------------------------------------------------------- docker


def run(*args: str, check: bool = True, timeout: float = 120) -> subprocess.CompletedProcess:
    p = subprocess.run(list(args), capture_output=True, text=True, timeout=timeout)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(args[:6])} ...: {p.stderr.strip()[-600:]}")
    return p


class Lab:
    """The network, the containers and the scratch files of one run; ``close`` removes all of them."""

    def __init__(self) -> None:
        self.prefix = "fgrs-" + secrets.token_hex(3)
        self.dir = Path(tempfile.mkdtemp(prefix=self.prefix))
        self.names: list[str] = []
        self.volumes: list[str] = []

    def open(self) -> None:
        run("docker", "network", "create", "--subnet", WS1_NET, "--gateway", WS1_IP, self.prefix + "-ws1")
        run("docker", "network", "create", self.prefix)

    def start(self, name: str, image: str, args: list[str], *options: str) -> str:
        full = f"{self.prefix}-{name}"
        self.names.append(full)
        run("docker", "run", "-d", "--name", full, "--network", self.prefix, *options, IMAGES[image][2], *args)
        return full

    def volume(self, name: str) -> str:
        full = f"{self.prefix}-{name}"
        run("docker", "volume", "create", full)
        self.volumes.append(full)
        return full

    def ip(self, container: str) -> str:
        fmt = f'{{{{(index .NetworkSettings.Networks "{self.prefix}").IPAddress}}}}'
        return run("docker", "inspect", "-f", fmt, container).stdout.strip()

    def sh(self, container: str, script: str, *args: str, timeout: float = 120) -> str:
        p = run("docker", "exec", container, "bash", "-c", script, "sh", *args, check=False, timeout=timeout)
        return p.stdout + p.stderr

    def running(self, container: str) -> bool:
        return run("docker", "inspect", "-f", "{{.State.Running}}", container, check=False).stdout.strip() == "true"

    def logs(self, container: str) -> str:
        p = run("docker", "logs", "--tail", "30", container, check=False)
        return (p.stdout + p.stderr).strip()

    def mounts(self, case: str, files: dict[str, Any]) -> list[str]:
        out: list[str] = []
        for i, (target, content) in enumerate(files.items()):
            path = self.dir / f"{case}-{i}"
            data = content.read_bytes() if isinstance(content, Path) else content.encode("utf-8")
            path.write_bytes(data)
            path.chmod(0o644)
            out += ["-v", f"{path}:{target}:ro"]
        return out

    def drop(self) -> None:
        if self.names:
            run("docker", "rm", "-f", "-v", *self.names, check=False)
            self.names.clear()
        if self.volumes:
            run("docker", "volume", "rm", *self.volumes, check=False)
            self.volumes.clear()

    def close(self) -> None:
        self.drop()
        run("docker", "network", "rm", self.prefix, self.prefix + "-ws1", check=False)
        shutil.rmtree(self.dir, ignore_errors=True)


def make_certs(d: Path) -> None:
    """Two CAs, ws1's server certificate and one sender certificate, with the commands of tls-senders.md."""
    text = (ROOT / "docs" / "guides" / "shipping" / "tls-senders.md").read_text(encoding="utf-8")
    script = re.search(r"```sh\n(.*?)```", text, re.DOTALL)
    if script is None:
        raise SystemExit("tls-senders.md: no `sh` block")
    d.mkdir()
    subprocess.run(["sh", "-e", "-c", script.group(1)], cwd=d, check=True, capture_output=True)
    for p in d.iterdir():
        p.chmod(0o644)  # read by the container's user; throwaway keys
    wrong = d.with_name("certs-wrong-ca")
    shutil.copytree(d, wrong)
    shutil.copy(d / "client-ca.pem", wrong / "server-ca.pem")


# ---------------------------------------------------------------------------------------------------- ws1


class Ws1:
    """ws1's listeners on 192.0.2.10 with the compose defaults, on a memory bus."""

    def __init__(self, certs: Path, spool_dir: Optional[Path], raised: bool) -> None:
        sys.path.insert(0, str(SERVICES))
        sys.path.insert(0, str(SERVICES / "ws1-collectors"))
        from collectors.http_json_collector import DEFAULT_MAX_BODY_BYTES, HttpJsonCollector
        from collectors.spool import BoundedSpool
        from collectors.syslog_tcp_server import FRAMING_OCTET, SyslogTCPServer
        from collectors.syslog_udp_server import DEFAULT_MAX_EVENTS_PER_SEC, SyslogUDPServer
        from shared.bus import Bus
        from shared.log import get_logger
        import main as ws1_main

        max_body, http_rate, parallel = (8_388_608, 20_000, 4) if raised else (
            DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_EVENTS_PER_SEC, 16)
        os.environ.update(INGEST_HTTP_MAX_BODY_BYTES=str(max_body), INGEST_HTTP_MAX_EVENTS_PER_SEC=str(http_rate),
                          INGEST_HTTP_MAX_CONCURRENT=str(parallel))
        self.bus = Bus()
        self.seen: list[tuple[float, str, dict]] = []  # (arrival, sender address, raw event)
        produce = self.bus.produce

        def spy(topic, key=None, payload=None):
            if topic == "raw.events":
                self.seen.append((time.time(), payload["meta"].get("shipper_ip") or key, payload))
            return produce(topic, key=key, payload=payload)

        self.bus.produce = spy
        self.token = secrets.token_hex(32)
        rate = DEFAULT_MAX_EVENTS_PER_SEC
        log = get_logger("ws1-collectors")
        spool = BoundedSpool(str(spool_dir / "syslog.jsonl"), logger=log) if spool_dir else None
        http_spool = BoundedSpool(str(spool_dir / "http.jsonl"), logger=log) if spool_dir else None
        self.udp = SyslogUDPServer(self.bus, host=WS1_IP, port=5514, max_events_per_sec=rate, spool=spool, logger=log)
        self.udp.start()
        self.tcp = SyslogTCPServer(self.bus, host=WS1_IP, port=5515, dispatcher=self.udp.dispatcher, logger=log)
        self.octet = SyslogTCPServer(self.bus, host=WS1_IP, port=OCTET_PORT, framing=FRAMING_OCTET,
                                     dispatcher=self.udp.dispatcher, logger=log)
        self.http = HttpJsonCollector(self.bus, ingest_token=self.token, host=WS1_IP, port=8554, spool=http_spool,
                                      max_body_bytes=max_body, max_events_per_sec=http_rate, max_concurrent=parallel,
                                      logger=log)
        for listener in (self.tcp, self.octet, self.http):
            listener.start()
        os.environ.update({
            "FENGARDE_SENDER_AUTH_KEY": secrets.token_hex(32),
            "SYSLOG_TLS_HOST": WS1_IP, "SYSLOG_TLS_CERT_FILE": str(certs / "server.pem"),
            "SYSLOG_TLS_KEY_FILE": str(certs / "server.key"),
            "SYSLOG_TLS_CLIENT_CA_FILE": str(certs / "client-ca.pem"),
            "INGEST_MTLS_HOST": WS1_IP, "INGEST_MTLS_CERT_FILE": str(certs / "server.pem"),
            "INGEST_MTLS_KEY_FILE": str(certs / "server.key"),
            "INGEST_MTLS_CLIENT_CA_FILE": str(certs / "client-ca.pem")})
        self.cert_listeners = ws1_main.start_client_cert_listeners(self.bus, log, spool=spool, max_events_per_sec=rate)

    def of(self, ip: str, since: int) -> list[tuple[float, dict]]:
        return [(t, p) for t, peer, p in self.seen[since:] if peer == ip]

    def metrics(self, ip: str) -> dict[str, float]:
        """This sender's syslog counters, and the HTTP listeners' (which have no per-sender ones)."""
        out: dict[str, float] = {}
        certs = [x for _, x in self.cert_listeners]
        for server in (self.udp, *(x for x in certs if hasattr(x, "dispatcher"))):
            for k, v in (server.per_source_metrics() if server is self.udp
                         else server.dispatcher.per_source_metrics()).get(ip, {}).items():
                out[k] = out.get(k, 0) + v
        for listener in (self.http, *(x for x in certs if not hasattr(x, "dispatcher"))):
            out.update({k: v for k, v in listener.metrics().items() if isinstance(v, (int, float))})
        return out

    def stop(self) -> None:
        for listener in (self.tcp, self.octet, self.http, *(x for _, x in self.cert_listeners), self.udp):
            listener.stop()


# ---------------------------------------------------------------------------------------------------- one case


def text_of(payload: dict) -> str:
    raw = payload["raw"]
    if isinstance(raw, dict):
        for key in ("MESSAGE", "log", "message"):
            if isinstance(raw.get(key), str):
                return raw[key]
        return json.dumps(raw, ensure_ascii=False)
    return str(raw)


class Runner:
    def __init__(self, lab: Lab, ws1: Ws1, case: Case) -> None:
        self.lab, self.ws1, self.case = lab, ws1, case
        self.ssh: dict[str, str] = {}
        self.sender = ""
        self.failed_start = ""
        self.sent: dict[str, float] = {}
        self.idle: dict[str, Optional[float]] = {}
        self.metric_delta: dict[str, float] = {}
        self.main = ""
        self.ip = ""
        self.base = len(ws1.seen)  # Docker reuses addresses: only what arrived since this case started counts
        self.ssh_ip: dict[str, str] = {}

    # -- start
    def _sender(self, *options: str) -> str:
        c = self.case
        args = {"rsyslog": ["-n", "-f", "/etc/rsyslog.conf"], "syslog-ng": ["-F", "--no-caps"],
                "fluent-bit": ["-c", "/cfg/fluent-bit.conf"], "vector": ["--config", "/cfg/vector.toml"]}[c.image]
        entry = {"rsyslog": "rsyslogd", "syslog-ng": "syslog-ng", "fluent-bit": "/fluent-bit/bin/fluent-bit",
                 "vector": "/usr/bin/vector"}[c.image]
        envs = [x for k, v in c.env.items() for x in ("-e", f"{k}={v}")]
        return self.lab.start(c.name, c.image, args, "--hostname", c.name, "--user", "0", "--entrypoint", entry,
                              *envs, "-e", f"FENGARDE_INGEST_TOKEN={self.ws1.token}",
                              "-v", f"{self.lab.dir / c.certs}:/etc/fengarde-tls:ro",
                              *self.lab.mounts(c.name, c.files), *options)

    def _sshd(self, daemon: Optional[str], devlog: str) -> None:
        for key in ("ssh13", "ssh12"):
            if daemon is None:  # docker: sshd logs to stderr, i.e. to the container's log
                script = "mkdir -p /run/sshd; ssh-keygen -A >/dev/null; exec /usr/sbin/sshd -D -e"
                options: list[str] = ["--hostname", f"{self.case.name}-{key}"]
            else:
                script = (f"ln -sf /proc/1/root{devlog} /dev/log; mkdir -p /run/sshd; ssh-keygen -A >/dev/null; "
                          "exec /usr/sbin/sshd -D")
                options = [f"--pid=container:{daemon}", "--cap-add", "SYS_PTRACE"]
            self.ssh[key] = self.lab.start(f"{self.case.name}-{key}", key,
                                           ["-c", script + " -o PasswordAuthentication=yes"],
                                           "--user", "0", "--entrypoint", "sh", *options)

    def start(self) -> None:
        kind = self.case.kind
        if kind == "devlog":
            self.sender = self.main = self._sender()
            time.sleep(1.5)
            if self.lab.running(self.sender):
                self._sshd(self.sender, "/dev/log")
        elif kind == "relay":
            self.sender = self._sender()
            relay = self.lab.ip(self.sender)
            self.main = self.lab.start(self.case.name + "-edge", "rsyslog", ["-n", "-f", "/etc/rsyslog.conf"],
                                       "--hostname", "fw01", "--user", "0", "--entrypoint", "rsyslogd",
                                       *self.lab.mounts(self.case.name + "-edge", {
                                           "/etc/rsyslog.conf": 'global(maxMessageSize="64k")\n' + RSYSLOG_MAIN
                                           + f"*.* @{relay}:514\n"}))
            time.sleep(1.5)
            self._sshd(self.main, "/dev/log")
        elif kind == "journald":
            vol = self.lab.volume(self.case.name)
            machine_id = {"/etc/machine-id": secrets.token_hex(16) + "\n"}
            self.main = self.lab.start(
                self.case.name + "-journal", "vector",
                # the flag file is what systemd-journal-flush.service leaves: write to /var/log/journal from the start
                ["-c", "mkdir -p /run/systemd/journal && touch /run/systemd/journal/flushed "
                       "&& exec /usr/lib/systemd/systemd-journald"],
                "--hostname", self.case.name, "--user", "0", "--entrypoint", "sh", "-v", f"{vol}:/var/log/journal",
                *self.lab.mounts(self.case.name + "-journal", machine_id))
            time.sleep(1.5)
            self._sshd(self.main, "/run/systemd/journal/dev-log")
            state = self.lab.volume(self.case.name + "-state")
            self.sender = self._sender("-v", f"{vol}:/var/log/journal:ro", "-v", f"{state}:/var/lib/fluent-bit",
                                       *self.lab.mounts(self.case.name + "-id", machine_id))
        elif kind == "docker":
            self._sshd(None, "")
            options: list[str] = []
            if self.case.image == "vector":
                options = ["-v", "/var/run/docker.sock:/var/run/docker.sock"]
            else:
                state = self.lab.volume(self.case.name + "-state")
                options = ["-v", f"{state}:/var/lib/fluent-bit"]
                for c in self.ssh.values():
                    d = "/var/lib/docker/containers/" + run("docker", "inspect", "-f", "{{.Id}}", c).stdout.strip()
                    options += ["-v", f"{d}:{d}:ro"]
            self.sender = self._sender(*options)
        time.sleep(3)
        if not self.lab.running(self.sender):
            self.failed_start = self.lab.logs(self.sender)
            return
        self.ip = self.lab.ip(self.sender)
        self.ssh_ip = {k: self.lab.ip(c) for k, c in self.ssh.items()}

    # -- workload
    def _log(self, message: str, *options: str, container: str = "ssh13") -> None:
        box = self.ssh[container]
        if self.case.kind == "docker":
            self.lab.sh(box, 'printf "%s\\n" "$1" > /proc/1/fd/1', message)
            return
        tag = "sshd" if self.case.kind == "journald" else "app"  # the journald recipes select the sshd identifiers
        self.lab.sh(box, 'm="$1"; shift; logger --size 20000 "$@" "$m"', message, *(options or ("-t", tag)))

    def messages(self) -> None:
        with ThreadPoolExecutor(2) as pool:
            list(pool.map(lambda kv: self.lab.sh(kv[1], WORKLOAD, "op" + kv[0][-2:] + "x"), self.ssh.items()))
        self.sent["ordinary"] = time.time()
        if self.case.kind == "journald":
            self._log(ORDINARY, "-i", "-t", "sshd", "-p", "daemon.warning")
        else:
            self._log(ORDINARY, "-i", "-t", "backup", "-p", "daemon.warning")
        self._log("\n".join(MULTI))
        self._log(UNICODE)
        self._log("x" * (LONG_LEN - 3) + "END")
        self.settle(quiet=2.0, at_most=20)

    def settle(self, quiet: float, at_most: float, want: Optional[Callable[[], bool]] = None) -> None:
        end = time.time() + at_most
        last, since = -1, time.time()
        while time.time() < end:
            n = len(self.ws1.of(self.ip, self.base))
            if n != last:
                last, since = n, time.time()
            elif time.time() - since > quiet and (want is None or want()):
                return
            time.sleep(0.2)

    def burst(self, spool: bool) -> None:
        before = self.ws1.metrics(self.ip)
        box = self.ssh["ssh13"]
        tag = "sshd" if self.case.kind == "journald" else "burst"
        sink = "cat > /proc/1/fd/1" if self.case.kind == "docker" else f"logger -t {tag}"
        if "HTTP" in self.case.wire:  # over about 3 s: a journal written all at once lets Fluent Bit send small requests
            sink = "awk '{print} NR % 100 == 0 {fflush(); system(\"sleep 0.05\")}' | " + sink
        self.sent["burst"] = time.time()
        self.lab.sh(box, f"seq -f 'burst-%05g' 1 {BURST} | {sink}")
        self.settle(quiet=8.0 if self.case.image == "fluent-bit" or spool else 2.5, at_most=60)
        after = self.ws1.metrics(self.ip)
        self.metric_delta = {k: v - before.get(k, 0) for k, v in after.items() if v != before.get(k, 0)}

    def after_idle(self) -> None:
        """Quiet for longer than SYSLOG_TCP_IDLE_TIMEOUT_S (30 s), then two messages three seconds apart."""
        time.sleep(36)
        at: dict[str, float] = {}
        for name in ("after-idle-1", "after-idle-2"):
            at[name] = time.time()
            self._log(name)
            time.sleep(3)
        end = time.time() + 100
        while time.time() < end:
            for name in at:
                hit = [t for t, p in self.ws1.of(self.ip, self.base) if name in text_of(p)]
                if hit and name not in self.idle:
                    self.idle[name] = round(hit[0] - at[name], 1)
            if len(self.idle) == 2:
                break
            time.sleep(0.5)
        for name in at:
            self.idle.setdefault(name, None)


# ---------------------------------------------------------------------------------------------------- evaluation


class Pipeline:
    """WS-2 and WS-4 on what arrived."""

    def __init__(self) -> None:
        def load(service: str):
            for name in ("main", "engine", "scoring", "parsers", "adapters"):
                sys.modules.pop(name, None)
            sys.path.insert(0, str(SERVICES / service))
            import importlib
            return importlib.import_module("main")

        self.ws2 = load("ws2-normalization")
        self.normalize_one = self.ws2.normalize_one
        self.ws4 = load("ws4-detection")

    def alerts(self, events: list[dict]) -> set[str]:
        """Source addresses the brute-force rule raised an alert for."""
        from shared.bus import Bus
        bus = Bus()
        for event in events:
            bus.produce("normalized.events", key="k", payload=event)
        self.ws4.run(bus, self.ws4.Detector())
        out = set()
        for msg in bus.consume("alerts", group="check"):
            if msg.payload.get("rule_id") == BRUTEFORCE_RULE or \
                    (msg.payload.get("rule") or {}).get("id") == BRUTEFORCE_RULE:
                out.update(re.findall(r"\d+\.\d+\.\d+\.\d+", json.dumps(msg.payload)))
        return out


def evaluate(r: Runner, pipe: Pipeline) -> dict[str, Any]:
    c = r.case
    result: dict[str, Any] = {"case": c.name, "sender": IMAGES[c.image][0], "wire": c.wire, "config": c.source,
                              "checks": {}, "facts": {}, "samples": {}, "known": list(c.known)}
    checks, facts, samples = result["checks"], result["facts"], result["samples"]
    if r.failed_start:
        checks["starts"] = False
        facts["log"] = r.failed_start[-1500:]
        return result
    checks["starts"] = True
    if c.certs != "certs":
        facts["arrived"] = len(r.ws1.of(r.ip, r.base))
        checks["nothing-arrives"] = facts["arrived"] == 0
        return result
    rows = []
    for arrived, payload in r.ws1.of(r.ip, r.base):
        event, errors = pipe.normalize_one(json.loads(json.dumps(payload)))
        rows.append((arrived, payload, text_of(payload), event if not errors else None, errors))
    facts["arrived"] = len(rows)

    def product(event: Optional[dict]) -> str:
        return ((event or {}).get("metadata") or {}).get("product", {}).get("name", "dead letter")

    # -- failed logins and the alert, per OpenSSH version
    alerts = pipe.alerts([e for _, _, t, e, _ in rows if e is not None and "burst-" not in t])
    for key, ip in r.ssh_ip.items():
        user = "op" + key[-2:] + "x"
        lines = [x for x in rows if f"Failed password for invalid user {user}" in x[2]]
        read = [x for x in lines if x[3] is not None and x[3]["class_uid"] == 3002 and x[3]["activity_id"] == 4
                and re.fullmatch(user + r"\d", (x[3].get("actor") or {}).get("user", {}).get("name", ""))
                and (x[3].get("src_endpoint") or {}).get("ip") == ip]
        checks[f"{key}-arrives"] = len(lines) == LOGINS
        checks[f"{key}-parsed"] = len(lines) > 0 and len(read) == len(lines)
        checks[f"{key}-alert"] = ip in alerts
        facts[f"{key}-logins"] = f"{len(lines)}/{LOGINS} arrived, {len(read)} as failed logon"
        sshd_lines = [x for x in rows if re.search(user + r"\d|sshd", x[2]) and "burst-" not in x[2]
                      and (ip in x[2] or user in x[2])]
        facts[f"{key}-lines"] = dict(Counter(product(x[3]) for x in sshd_lines))
        if lines:
            samples[f"{key}-failed"] = lines[0][1]["raw"]

    # -- the ordinary message
    hits = [x for x in rows if ORDINARY in x[2]]
    checks["ordinary-arrives"] = len(hits) == 1
    if hits:
        event = hits[0][3]
        samples["ordinary"] = hits[0][1]["raw"]
        facts["ordinary-parser"] = product(event)
        if event is not None:
            off = event["time"] / 1000 - r.sent["ordinary"]
            facts["ordinary-time-off-s"] = round(off, 1)
            checks["time"] = abs(off) < 15
            host = (event.get("src_endpoint") or {}).get("hostname")
            facts["ordinary-host"] = host
            want = {"relay": "fw01", "docker": r.ssh["ssh13"]}.get(c.kind, c.name)
            ids = run("docker", "inspect", "-f", "{{.Id}}", r.ssh["ssh13"], check=False).stdout.strip()
            checks["host"] = host == want or (c.kind == "docker" and bool(host) and ids.startswith(str(host)))
            facts["ordinary-process"] = (event.get("actor") or {}).get("process")

    # -- several lines, other scripts, long
    parts = [x for x in rows if any(m.strip() in x[2] for m in MULTI)]
    facts["multi-line"] = [(product(x[3]), x[2][-60:]) for x in parts]
    checks["multi-line-one-event"] = len(parts) == 1 and parts[0][3] is not None \
        and all(m.strip() in x[2] for x in parts for m in MULTI)
    samples["multi-line"] = [x[1]["raw"] for x in parts]
    hits = [x for x in rows if "aus K" in x[2]]
    checks["unicode"] = len(hits) == 1 and hits[0][3] is not None and UNICODE in hits[0][3].get("message", "")
    samples["unicode"] = [x[1]["raw"] for x in hits]
    hits = [x for x in rows if "xxxxxxxx" in x[2]]
    facts["long"] = [(product(x[3]), len(x[2]), x[2].count("x"), x[2].endswith("END")) for x in hits]
    checks["long-complete"] = len(hits) == 1 and hits[0][3] is not None and "x" * (LONG_LEN - 3) + "END" in hits[0][2]

    # -- burst
    numbers = [m for x in rows for m in re.findall(r"burst-(\d{5})", x[2])]
    facts["burst"] = f"{len(set(numbers))}/{BURST}" + (f" (+{len(numbers) - len(set(numbers))} twice)"
                                                       if len(numbers) != len(set(numbers)) else "")
    facts["burst-dead"] = sum(1 for x in rows if "burst-" in x[2] and x[3] is None)
    checks["burst-complete"] = len(set(numbers)) == BURST
    checks["burst-no-duplicates"] = len(numbers) == len(set(numbers))
    if r.sent.get("burst") and numbers:
        facts["burst-seconds"] = round(max(x[0] for x in rows if "burst-" in x[2]) - r.sent["burst"], 1)
    facts["ws1-counters"] = {k: v for k, v in r.metric_delta.items() if not re.search("conn|drain", k)}
    if r.idle:
        facts["idle-delay-s"] = r.idle
        checks["after-idle"] = all(v is not None for v in r.idle.values())

    # -- the error pile
    dead = [x for x in rows if x[3] is None and "burst-" not in x[2]]
    facts["dead-letters"] = len(dead)
    checks["no-dead-letters"] = not dead
    samples["dead"] = [{"error": x[4][:1], "raw": str(x[1]["raw"])[:300]} for x in dead[:8]]
    others = [x for x in rows if x[3] is not None and x[3]["class_uid"] == 1002 and "sshd" not in x[2]
              and not any(m in x[2] for m in ("burst-", ORDINARY, "aus K", "xxxx", *MULTI, "after-idle"))]
    samples["other"] = [str(x[1]["raw"])[:250] for x in others[:6]]
    return result


# ---------------------------------------------------------------------------------------------------- main


def main() -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    ap.add_argument("--only", action="append", default=[], help="run cases whose name starts with this (repeatable)")
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--json", type=Path)
    ap.add_argument("--dump", type=Path, help="write what each case put on raw.events to DIR/<case>.jsonl")
    ap.add_argument("--spool", action="store_true", help="give ws1 its on-disk spools")
    ap.add_argument("--raised-limits", action="store_true", help="the HTTP request limits as ingest-http.md sets them")
    ap.add_argument("--no-idle", action="store_true", help="skip the idle-timeout check (about 100 s per batch)")
    ap.add_argument("--no-burst", action="store_true")
    ap.add_argument("--batch", type=int, default=12, help="cases that run at the same time")
    args = ap.parse_args()
    cases = [c for c in build_cases() if not args.only or any(c.name.startswith(o) for o in args.only)]
    if args.list:
        for c in cases:
            print(f"{c.name:26} {c.wire}  [{c.source}]")
        return 0
    if not cases:
        print("no such case", file=sys.stderr)
        return 2
    if run("docker", "info", check=False).returncode:
        print("Docker is not running", file=sys.stderr)
        return 2
    os.environ["BUS_BACKEND"] = "memory"
    os.environ.setdefault("FENGARDE_LOG_LEVEL", "error")
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))  # so that the containers go away then too
    lab = Lab()
    results: list[dict] = []
    ws1: Optional[Ws1] = None
    try:
        lab.open()
        make_certs(lab.dir / "certs")
        if args.spool:
            (lab.dir / "spool").mkdir()
        ws1 = Ws1(lab.dir / "certs", lab.dir / "spool" if args.spool else None, args.raised_limits)
        pipe = Pipeline()
        for i in range(0, len(cases), args.batch):
            runners = [Runner(lab, ws1, c) for c in cases[i:i + args.batch]]
            print(f"[{time.strftime('%H:%M:%S')}] {', '.join(r.case.name for r in runners)}", flush=True)
            with ThreadPoolExecutor(len(runners)) as pool:
                list(pool.map(Runner.start, runners))
                live = [r for r in runners if not r.failed_start]
                list(pool.map(Runner.messages, live))
                live = [r for r in live if r.case.certs == "certs"]
                if not args.no_burst:  # HTTP senders alone (one shared counter set), the others four at a time
                    http = [r for r in live if "HTTP" in r.case.wire]
                    rest = [r for r in live if r not in http]
                    for group in [rest[n:n + 4] for n in range(0, len(rest), 4)] + [[r] for r in http]:
                        list(pool.map(lambda r: r.burst(args.spool), group))
                if not args.no_idle:
                    list(pool.map(Runner.after_idle, live))
            for r in runners:
                results.append(evaluate(r, pipe))
                if args.dump:
                    args.dump.mkdir(parents=True, exist_ok=True)
                    (args.dump / f"{r.case.name}.jsonl").write_text("".join(
                        json.dumps(p, ensure_ascii=False) + "\n" for _, p in ws1.of(r.ip, r.base)), encoding="utf-8")
                results[-1]["sender-log"] = "" if r.failed_start else lab.logs(r.sender)[-1500:]
            lab.drop()
    finally:
        if ws1 is not None:
            ws1.stop()
        lab.close()
    if args.json:
        args.json.write_text(json.dumps(results, ensure_ascii=False, indent=1), encoding="utf-8")
    bad = 0
    for res in results:
        failed = [k for k, ok in res["checks"].items() if not ok]
        new = [k for k in failed if k not in res["known"]]
        gone = [k for k in res["known"] if res["checks"].get(k)]
        bad += bool(new)
        print(f"{'FAIL' if new else 'ok  '} {res['case']:26} "
              + (f"fails: {', '.join(new)} " if new else "")
              + (f"known: {', '.join(k for k in failed if k in res['known'])} " if set(failed) - set(new) else "")
              + (f"(listed as known, passed: {', '.join(gone)})" if gone else ""))
    print(f"{len(results) - bad} of {len(results)} cases as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
