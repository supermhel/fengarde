#!/usr/bin/env python3
"""Run the shipping recipes with the shippers' own images and keep the raw output.

    python tools/shipping_proof.py recipes          # every committed Linux config -> its parser, about 2 minutes
    python tools/shipping_proof.py outage-refused   # ws1 stopped for 60 s (connection refused), about 6 minutes
    python tools/shipping_proof.py outage-dropped   # the same with every packet dropped (iptables, needs root), 6 minutes
    python tools/shipping_proof.py relay            # bind addresses and host name through the UDP relays, 1 minute
    python tools/shipping_proof.py docker-streams   # Vector's Docker source, one or two output streams, no outage, 5 minutes
    python tools/shipping_proof.py tables           # the count tables of the report, from the committed output
    options: --out DIR (default docs/reports/shipping-proof), --only A,B (cases that start with A or B),
             --idle-timeout S (ws1's SYSLOG_TCP_IDLE_TIMEOUT_S), --image vector=REF (another image), --label NAME (file name)

Needs Docker on Linux and this repository's ws1/ws2 Python packages. Not part of `make test`: it pulls images.
tools/test_shipping_proof.py (in the gate) checks the committed output against the committed configs.

An empty Docker network with the gateway 192.0.2.10 gives this host the placeholder address of the recipes, and ws1's
own listener classes run in this process on that address, on a memory bus. So the committed config files are mounted
byte for byte; a case that changes one says so in `config`. What arrives goes through WS-2's normalize_one.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Optional

ROOT = Path(__file__).resolve().parents[1]
CONFIGS = ROOT / "docs" / "guides" / "shipping" / "configs"
SAMPLES = ROOT / "docs" / "guides" / "shipping" / "samples"
OUT = ROOT / "docs" / "reports" / "shipping-proof"
IMAGES = {
    "fluent-bit": "fluent/fluent-bit:5.2.2@sha256:eea52a2acac36efb36a1c19b14adce3b739ac2fe75aaa1a2cb6947a314db4caa",
    "vector": "timberio/vector:0.64.0-debian@sha256:7082f74b3b403057f75fdde4233a61e91c665b3c94106cd1792b86c2a5042a63",
    "rsyslog": "rsyslog/rsyslog:2026-10@sha256:cac80b5513d78de76c301151e4d248547bcf2b5161d9c891a4b10c302f76dd56",
    "syslog-ng": "balabit/syslog-ng:4.13.1@sha256:2538ac28268ed64b9593bbe9f5d6b7d8c92228f32d254780c6903dab34303ab0",
    "sshd": "jenkins/ssh-agent:trixie-jdk21@sha256:6e60dfb5955791ce10d735465eea81d75a352cff11133faf18ca44c30752a837",
    "systemd": "geerlingguy/docker-debian13-ansible@sha256:8c2ffbd54a202e5e94e391796354fc1b0d0cfa0c13ad3bc95bc1755efd653135",
    "alpine": "alpine:3@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e",
}
WS1_IP, WS1_NET, LAB_NET = "192.0.2.10", "192.0.2.8/29", "10.99.0.0/24"
OUTAGE_S, WATCH_S = 60, 240
UDP_514 = "grep -q ':0202 ' /proc/net/udp"  # a listener on UDP port 514
MARK = re.compile(r"p\d{2}r\dn\d{3}e")
RSYSLOG_MAIN = 'module(load="imuxsock")\n$IncludeConfig /etc/rsyslog.d/fengarde*.conf\n'
SYSLOGNG_MAIN = '@version: 4.13\n@include "scl.conf"\n@include "/etc/syslog-ng/conf.d/*.conf"\n'


def committed(name: str) -> str:
    return (CONFIGS / name).read_text(encoding="utf-8")


def swap(text: str, *pairs: tuple[str, str]) -> str:
    for old, new in pairs:
        if text.count(old) != 1:
            raise SystemExit(f"cannot build a variant: {old!r} is {text.count(old)} times in the config")
        text = text.replace(old, new)
    return text


def settings(text: str) -> str:
    """What a config sets: comments, indentation and blank lines do not count."""
    lines = [" ".join(ln.split()) for ln in text.splitlines()]
    return "\n".join(ln for ln in lines if ln and not ln.startswith(("#", "--")))


def settings_hash(name: str) -> str:
    return hashlib.sha256(settings(committed(name)).encode()).hexdigest()


def support_hashes(name: str) -> dict[str, str]:
    """The same hash of every other committed file the config loads (Lua script, parsers file): they are the recipe, too."""
    words = set(settings(committed(name)).replace('"', " ").split())
    return {p.name: settings_hash(p.name) for p in sorted(CONFIGS.iterdir()) if p.name in words and p.name != name}


# ---------------------------------------------------------------------------------------------------- docker and ws1


def run(*args: str, check: bool = True, timeout: float = 300, stdin: Optional[str] = None) -> str:
    p = subprocess.run(list(args), capture_output=True, text=True, timeout=timeout, input=stdin)
    if check and p.returncode:
        raise RuntimeError(f"{' '.join(args[:7])} ...: {(p.stderr or p.stdout).strip()[-800:]}")
    return p.stdout + p.stderr


class Lab:
    def __init__(self) -> None:
        self.prefix = "ship-" + secrets.token_hex(3)
        self.dir = Path(tempfile.mkdtemp(prefix=self.prefix))
        self.names: list[str] = []
        self.dropping = False

    def open(self) -> None:
        run("docker", "network", "create", "--subnet", WS1_NET, "--gateway", WS1_IP, self.prefix + "-ws1")
        run("docker", "network", "create", "--subnet", LAB_NET, self.prefix)

    def start(self, name: str, image: str, entry: str, args: list[str], *options: str) -> str:
        full = f"{self.prefix}-{name}"
        self.names.append(full)
        run("docker", "run", "-d", "--name", full, "--network", self.prefix, "--user", "0", "--entrypoint", entry,
            *options, IMAGES.get(image, image), *args)
        return full

    def sh(self, container: str, script: str, *args: str) -> str:
        return run("docker", "exec", container, "sh", "-c", script, "sh", *args, check=False)

    def folder(self, name: str) -> Path:
        d = self.dir / name
        d.mkdir(parents=True, exist_ok=True)
        d.chmod(0o777)
        return d

    def mounts(self, case: str, files: dict[str, str]) -> list[str]:
        out: list[str] = []
        for i, (target, text) in enumerate(files.items()):
            path = self.dir / f"{case}-{i}"
            path.write_text(text, encoding="utf-8")
            path.chmod(0o644)
            out += ["-v", f"{path}:{target}:ro"]
        return out

    def drop_packets(self, on: bool) -> None:
        """Black hole: no reset, no answer."""
        for chain, side in (("INPUT", "-d"), ("OUTPUT", "-s")):
            run(*([] if os.geteuid() == 0 else ["sudo", "-n"]), "iptables", "-I" if on else "-D", chain, side, WS1_IP,
                "-p", "tcp", "-j", "DROP")
        self.dropping = on

    def close(self) -> None:
        if self.dropping:
            self.drop_packets(False)
        if self.names:
            run("docker", "rm", "-f", "-v", *self.names, check=False)
        run("docker", "run", "--rm", "-v", f"{self.dir}:/d", IMAGES["alpine"], "sh", "-c", "rm -rf /d/*", check=False)
        run("docker", "network", "rm", self.prefix, self.prefix + "-ws1", check=False)
        run("docker", "rmi", "-f", self.prefix + "-systemd", check=False)
        shutil.rmtree(self.dir, ignore_errors=True)


class Ws1:
    """ws1's TCP syslog and HTTP listeners on 192.0.2.10 with their code defaults."""

    def __init__(self, idle_timeout: Optional[float]) -> None:
        self.idle = {} if idle_timeout is None else {"idle_timeout_s": idle_timeout}
        for p in ("ws1-collectors", "", "ws2-normalization"):  # `main` must be WS-2's
            sys.path.insert(0, str(ROOT / "services" / p))
        from shared.bus import Bus
        self.bus = Bus()
        self.seen: list[tuple[float, dict]] = []
        self.token = secrets.token_hex(32)
        produce = self.bus.produce

        def spy(topic, key=None, payload=None):
            if topic == "raw.events":
                self.seen.append((time.time(), payload))
            return produce(topic, key=key, payload=payload)

        self.bus.produce = spy
        self.start()

    def start(self) -> None:
        from collectors.http_json_collector import HttpJsonCollector
        from collectors.syslog_tcp_server import SyslogTCPServer
        self.tcp = SyslogTCPServer(self.bus, host=WS1_IP, port=5515, **self.idle)
        self.http = HttpJsonCollector(self.bus, ingest_token=self.token, host=WS1_IP, port=8554)
        self.tcp.start()
        self.http.start()

    def stop(self) -> None:
        self.tcp.stop()
        self.http.stop()

    def settle(self, quiet: float = 5, at_most: float = 60, at_least: int = 1) -> None:
        end, last, since = time.time() + at_most, -1, time.time()
        while time.time() < end:
            if len(self.seen) != last:
                last, since = len(self.seen), time.time()
            elif time.time() - since > quiet and last >= at_least:
                return
            time.sleep(0.2)


def ws2(payload: dict) -> dict[str, Any]:
    """What WS-2 makes of one raw event."""
    import main as ws2_main
    if not hasattr(ws2_main, "normalize_one"):
        raise SystemExit("wrong `main` module: ws2-normalization must come first on sys.path")
    event, errors = ws2_main.normalize_one(json.loads(json.dumps(payload)))
    if event is None:
        return {"parser": None, "class_uid": None, "error": str(errors[:1])}
    return {"parser": event["siem"]["source_type"], "class_uid": event["class_uid"], "message": event.get("message", "")}


# ---------------------------------------------------------------------------------------------------- the shippers

ENTRY = {"rsyslog": ("rsyslogd", ["-n", "-f", "/etc/rsyslog.conf"]), "syslog-ng": ("syslog-ng", ["-F", "--no-caps"]),
         "fluent-bit": ("/fluent-bit/bin/fluent-bit", ["-c", "/cfg/fluent-bit.conf"]),
         "vector": ("/usr/bin/vector", ["--config", "/cfg/vector.toml"])}


def files_for(image: str, text: str) -> dict[str, str]:
    if image == "rsyslog":
        return {"/etc/rsyslog.conf": RSYSLOG_MAIN, "/etc/rsyslog.d/fengarde.conf": text}
    if image == "syslog-ng":
        return {"/etc/syslog-ng/syslog-ng.conf": SYSLOGNG_MAIN, "/etc/syslog-ng/conf.d/fengarde.conf": text}
    if image == "vector":
        return {"/cfg/vector.toml": text}
    support = [p.name for p in sorted(CONFIGS.iterdir()) if p.suffix == ".lua" or "-parsers" in p.name]
    return {"/cfg/fluent-bit.conf": text, **{f"/cfg/{n}": committed(n) for n in support}}


def start_shipper(lab: Lab, ws1: Ws1, name: str, image: str, text: str, *options: str) -> str:
    entry, args = ENTRY[image]
    env = ["-e", f"FENGARDE_INGEST_TOKEN={ws1.token}"]
    if image == "vector":  # n8n.md: needed since Vector 0.5x to read the token from the environment
        env += ["-e", "VECTOR_DANGEROUSLY_ALLOW_ENV_VAR_INTERPOLATION=true"]
    if image == "fluent-bit":  # the recipes: this folder must exist
        env += ["-v", f"{lab.folder(name + '-state')}:/var/lib/fluent-bit"]
    return lab.start(name, image, entry, args, "--hostname", name, *env, *lab.mounts(name, files_for(image, text)), *options)


def alive(container: str) -> bool:
    return run("docker", "inspect", "-f", "{{.State.Running}}", container, check=False).strip() == "true"


def wait_for(lab: Lab, container: str, test: str) -> None:
    """Until a shell test holds in the container, 30 s at most (syslog-ng needs about 5 s to open its sockets)."""
    for _ in range(60):
        if lab.sh(container, f"{test} && echo yes").strip() == "yes":
            return
        time.sleep(0.5)
    raise RuntimeError(f"{container}: not ready ({test}): {shipper_log(container)}")


def shipper_log(container: str, n: int = 12) -> list[str]:
    lines = run("docker", "logs", container, check=False).splitlines()
    return [re.sub(r"\x1b\[[0-9;]*m", "", ln)[:240] for ln in lines[-n:]]


# ---------------------------------------------------------------------------------------------------- recipes

SSHD_IMAGE = f"""FROM {IMAGES['sshd']} AS ssh
FROM {IMAGES['systemd']}
COPY --from=ssh /usr/sbin/sshd /usr/sbin/sshd
COPY --from=ssh /usr/lib/openssh /usr/lib/openssh
COPY --from=ssh /etc/pam.d/sshd /etc/pam.d/sshd
COPY --from=ssh /usr/lib/systemd/system/ssh.service /usr/lib/systemd/system/ssh.socket /usr/lib/systemd/system/
COPY --from=ssh /usr/lib/systemd/system/sshd-keygen.service /usr/lib/systemd/system/
COPY --from=ssh /usr/lib/sysusers.d/openssh-server.conf /usr/lib/sysusers.d/
COPY --from=ssh /usr/bin/ssh-keygen /usr/bin/
COPY --from=ssh /usr/lib/x86_64-linux-gnu/libwrap.so.0 /usr/lib/x86_64-linux-gnu/libwtmpdb.so.0 /usr/lib/x86_64-linux-gnu/
RUN mkdir -p /etc/ssh && printf 'UsePAM yes\\nPasswordAuthentication yes\\n' > /etc/ssh/sshd_config \\
 && systemd-sysusers && useradd -m lab && echo lab:right | chpasswd \\
 && printf '[Unit]\\nDescription=noise\\n[Service]\\nExecStart=/bin/sh -c "while :; do echo noise; sleep 1; done"\\n' \\
    > /etc/systemd/system/noise.service
"""
PER_CONNECTION = r"""
systemctl stop ssh.socket ssh.service
mkdir -p /etc/systemd/system/ssh.socket.d /run/sshd
printf '[Socket]\nAccept=yes\n' > /etc/systemd/system/ssh.socket.d/accept.conf
printf '[Service]\nExecStart=-/usr/sbin/sshd -i\nStandardInput=socket\nRuntimeDirectory=sshd\nRuntimeDirectoryPreserve=yes\n' \
  > '/etc/systemd/system/ssh@.service'
systemctl daemon-reload; systemctl start ssh.socket; systemctl is-active ssh.socket
"""
LOGINS = r"""
printf '#!/bin/sh\necho "$PW"\n' > /tmp/ap; chmod +x /tmp/ap; export SSH_ASKPASS=/tmp/ap SSH_ASKPASS_REQUIRE=force
go() { PW=$1 ssh -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=/tmp/kh$$ -o NumberOfPasswordPrompts=1 \
       -o PreferredAuthentications=password "$2@$3" true 2>&1 | tail -1; }
go wrong lab "$1"; go wrong nobody-here "$1"; go right lab "$1"
"""
JOURNAL_FIELDS = ("SYSLOG_IDENTIFIER", "_SYSTEMD_UNIT", "_TRANSPORT", "MESSAGE")


BEFORE_START = '{"eventType": "written-before-start"}\n'  # is an old line of the file shipped too?


@dataclass
class Recipe:
    name: str
    image: str
    config: str                       # committed file
    feed: str                         # file | docker | journal | devlog | relay
    expect: Callable[[list[dict], dict], dict[str, bool]]
    changed: str = ""                 # what differs from the committed file, if anything
    pairs: tuple[tuple[str, str], ...] = ()


def parsers_of(rows: list[dict], needle: str) -> set:
    return {(r["parser"], r["class_uid"]) for r in rows if needle in r["text"]}


def expect_journal(rows: list[dict], fact: dict) -> dict[str, bool]:
    logins = [r for r in rows if re.search(r"(Failed|Accepted) password for", r["text"])]
    return {"every sshd entry of the journal arrived once": len(rows) == fact["journal_sshd_entries"] > 0,
            "nothing else arrived": not any("noise" in r["text"] for r in rows),
            "6 logins, all linux_ssh / 3002": len(logins) == 6 and all(r["parser"] == "linux_ssh" and r["class_uid"] == 3002
                                                                       for r in logins)}


def expect_docker(rows: list[dict], fact: dict) -> dict[str, bool]:
    return {"ordinary line: generic_syslog / 1002": parsers_of(rows, "order 4711 stored") == {("generic_syslog", 1002)},
            "line with `sshd[pid]:`: linux_ssh / 3002": parsers_of(rows, "for prefixed from") == {("linux_ssh", 3002)},
            "a real sshd's own line: generic_syslog / 1002": parsers_of(rows, "Failed password for invalid user realone")
            == {("generic_syslog", 1002)}}


def expect_n8n(rows: list[dict], fact: dict) -> dict[str, bool]:
    return {"webhook.created: n8n_audit / 6003": parsers_of(rows, "webhook.created") == {("n8n_audit", 6003)},
            "user.login: n8n_audit / 3002": parsers_of(rows, "user.login") == {("n8n_audit", 3002)}}


def expect_dns(rest: tuple) -> Callable[[list[dict], dict], dict[str, bool]]:
    def f(rows: list[dict], fact: dict) -> dict[str, bool]:
        query = [r for r in rows if re.search(r"dnsmasq\[\d+\]: query\[", r["text"])]
        other = [r for r in rows if r not in query and "written-before-start" not in r["text"]]
        return {"25 query lines: dns_query / 4002": len(query) == 25 and all((r["parser"], r["class_uid"]) == ("dns_query", 4002)
                                                                             for r in query),
                f"every other line: {rest[0] or 'dead letter'}": len(other) == 56
                and all((r["parser"], r["class_uid"]) == rest for r in other)}
    return f


def expect_sshd(rows: list[dict], fact: dict) -> dict[str, bool]:
    return {"sshd line: linux_ssh / 3002": parsers_of(rows, "Failed password for") == {("linux_ssh", 3002)}}


RECIPES = [
    Recipe("fluent-bit-docker", "fluent-bit", "fluent-bit-docker.conf", "docker", expect_docker),
    Recipe("vector-docker", "vector", "vector-docker.toml", "docker", expect_docker),
    Recipe("fluent-bit-n8n", "fluent-bit", "fluent-bit-n8n.conf", "n8n", expect_n8n),
    Recipe("vector-n8n", "vector", "vector-n8n.toml", "n8n", expect_n8n),
    Recipe("fluent-bit-dnsmasq", "fluent-bit", "fluent-bit-dnsmasq.conf", "dns", expect_dns(("generic_syslog", 1002))),
    Recipe("vector-dnsmasq", "vector", "vector-dnsmasq.toml", "dns", expect_dns((None, None))),
    Recipe("fluent-bit-journald", "fluent-bit", "fluent-bit-journald.conf", "journal", expect_journal),
    Recipe("vector-journald", "vector", "vector-journald.toml", "journal", expect_journal),
    Recipe("vector-journald-by-unit", "vector", "vector-journald.toml", "journal", lambda rows, fact: {
        "misses sshd entries (why the shipped file matches SYSLOG_IDENTIFIER)": 0 < len(rows) < fact["journal_sshd_entries"]},
        'include_units = ["ssh", "sshd"] in place of the SYSLOG_IDENTIFIER match',
        (('type = "journald"\n', 'type = "journald"\ninclude_units = ["ssh", "sshd"]\n'),
         ('[sources.journal.include_matches]\nSYSLOG_IDENTIFIER = ["sshd", "sshd-session", "sshd-auth"]\n', ""))),
    Recipe("rsyslog-forward", "rsyslog", "rsyslog-forward.conf", "devlog", expect_sshd),
    Recipe("syslog-ng-forward", "syslog-ng", "syslog-ng-forward.conf", "devlog", expect_sshd),
    Recipe("rsyslog-relay", "rsyslog", "rsyslog-relay.conf", "relay", expect_sshd),
    Recipe("syslog-ng-relay", "syslog-ng", "syslog-ng-relay.conf", "relay", expect_sshd),
]


def lab_ip(lab: Lab, container: str) -> str:
    fmt = f'{{{{(index .NetworkSettings.Networks "{lab.prefix}").IPAddress}}}}'
    return run("docker", "inspect", "-f", fmt, container).strip()


def container_dir(container: str) -> str:
    return "/var/lib/docker/containers/" + run("docker", "inspect", "-f", "{{.Id}}", container).strip()


def make_journal(lab: Lab) -> tuple[list[str], dict[str, Any]]:
    """A Debian 13 with systemd and socket-activated sshd, six real logins and a noisy service."""
    tag = lab.prefix + "-systemd"
    run("docker", "build", "-q", "-t", tag, "-", stdin=SSHD_IMAGE, timeout=600)
    # systemd 257 refuses cgroup v1, so the container mounts cgroup2 over whatever the host gives it
    journal, machine = lab.folder("journal"), lab.mounts("machine", {"/etc/machine-id": secrets.token_hex(16) + "\n"})
    box = lab.start("systemd", tag, "sh", ["-c", "mount -t cgroup2 none /sys/fs/cgroup && exec /lib/systemd/systemd"],
                    "--privileged", "--cgroupns=host", "--hostname", "web01", "--tmpfs", "/run", "--tmpfs", "/tmp",
                    "-v", f"{journal}:/var/log/journal", *machine)
    for _ in range(40):
        if lab.sh(box, "systemctl is-system-running").strip() in ("running", "degraded"):
            break
        time.sleep(0.5)
    lab.sh(box, "ssh-keygen -A; systemctl start noise ssh.socket")
    client = lab.start("client", "sshd", "sleep", ["infinity"])
    ip = lab_ip(lab, box)
    facts: dict[str, Any] = {}
    facts["logins_accept_no"] = lab.sh(client, LOGINS, ip).splitlines()
    facts["per_connection"] = lab.sh(box, PER_CONNECTION).split()
    facts["logins_accept_yes"] = lab.sh(client, LOGINS, ip).splitlines()
    time.sleep(2)
    lab.sh(box, "systemctl stop ssh.socket noise; journalctl --sync")
    entries = [json.loads(ln) for ln in lab.sh(box, "journalctl --no-pager -o json").splitlines() if ln.startswith("{")]
    ours = [e for e in entries if e.get("SYSLOG_IDENTIFIER") in ("sshd", "sshd-session", "sshd-auth")]
    unit = lambda e: re.sub(r"(ssh@)\d.*(\.service)", r"\1<n>\2", re.sub(r"-c?\d+\.scope", "-<n>.scope", str(e.get("_SYSTEMD_UNIT"))))  # noqa: E731,E501
    facts.update(journal_entries=len(entries), journal_sshd_entries=len(ours),
                 identifiers=dict(Counter(e["SYSLOG_IDENTIFIER"] for e in ours)), units=dict(Counter(unit(e) for e in ours)),
                 sshd_entries=[{k: e.get(k) for k in JOURNAL_FIELDS} for e in ours],
                 openssh=lab.sh(client, "ssh -V").strip())
    return ["-v", f"{journal}:/var/log/journal:ro", *machine], facts


def text_of(raw: Any) -> str:
    return raw if isinstance(raw, str) else json.dumps(raw, ensure_ascii=False, sort_keys=True)


def one_recipe(lab: Lab, ws1: Ws1, r: Recipe, journal: Optional[tuple[list[str], dict]]) -> dict[str, Any]:
    text, options = swap(committed(r.config), *r.pairs), []  # type: str, list[str]
    fact: dict[str, Any] = {}
    relay_line = "<38>Nov  5 10:00:01 FWHOST sshd[77]: Failed password for root from 198.51.100.23 port 51234 ssh2"
    if r.feed == "n8n":
        d = lab.folder(r.name)
        sample = json.loads((SAMPLES / "n8n-audit.json").read_text(encoding="utf-8"))
        login = {**sample, "eventType": "user.login"}
        log, lines = d / "fengarde-audit.log", json.dumps(sample) + "\n" + json.dumps(login) + "\n"
        options = ["-v", f"{d}:/home/node/.n8n"]
    elif r.feed == "dns":
        d = lab.folder(r.name)
        log, lines = d / "pihole.log", (SAMPLES / "pihole-v6.dnsmasq.txt").read_text(encoding="utf-8")
        options = ["-v", f"{d}:/var/log/pihole"]
    elif r.feed == "journal":
        assert journal is not None
        options, fact = journal
    elif r.feed == "docker":
        app = lab.start(r.name + "-app", "sshd", "sh", ["-c", "mkdir -p /run/sshd; ssh-keygen -A >/dev/null; "
                                                        "exec /usr/sbin/sshd -D -e -o PasswordAuthentication=yes"])
        options = (["-v", "/var/run/docker.sock:/var/run/docker.sock"] if r.image == "vector" else
                   ["-v", f"{container_dir(app)}:{container_dir(app)}:ro"])
    if r.feed in ("n8n", "dns"):
        log.write_text(BEFORE_START, encoding="utf-8")
    base = len(ws1.seen)
    box = start_shipper(lab, ws1, r.name, r.image, text, *options)
    if r.feed in ("devlog", "relay"):
        wait_for(lab, box, "test -S /dev/log" if r.feed == "devlog" else UDP_514)
    else:
        time.sleep(4)
    if r.feed == "docker":
        lab.sh(app, "echo 'order 4711 stored' > /proc/1/fd/1; echo 'sshd[731]: Failed password for prefixed from "
                    "198.51.100.23 port 51234 ssh2' > /proc/1/fd/2")
        lab.sh(app, LOGINS.replace("go wrong lab \"$1\"; go wrong nobody-here \"$1\"; go right lab \"$1\"", "go wrong realone \"$1\""),
               "127.0.0.1")
    elif r.feed in ("n8n", "dns"):
        with log.open("a", encoding="utf-8") as fh:
            fh.write(lines)
    elif r.feed == "devlog":
        lab.sh(box, "logger -t 'sshd[77]' -p auth.info 'Failed password for root from 198.51.100.23 port 51234 ssh2'")
    elif r.feed == "relay":
        run("docker", "exec", box, "bash", "-c", 'printf %s "$1" > /dev/udp/127.0.0.1/514', "sh", relay_line)
    ws1.settle(at_least=base + 1, at_most=45)
    rows = []
    for _, p in ws1.seen[base:]:
        rows.append({"text": text_of(p["raw"]), "declared": p["source_type"], "shipper": p["meta"].get("shipper"), "raw": p["raw"],
                     **ws2(p)})
    checks = r.expect(rows, fact) if rows else {"any record arrived": False}
    return {"recipe": r.name, "image": IMAGES[r.image], "config": r.config, "changed": r.changed or "nothing",
            "reads_what_was_there_before_it_started": (
                any("written-before-start" in x["text"] for x in rows) if r.feed in ("n8n", "dns") else None),
            "settings_sha256": settings_hash(r.config), "support_sha256": support_hashes(r.config),
            "running": alive(box), "records": len(rows),
            "parsers": dict(Counter(f"{x['parser']}/{x['class_uid']}" for x in rows)), "checks": checks,
            "journal": {k: v for k, v in fact.items() if k != "sshd_entries"}, "journal_sshd_entries": fact.get("sshd_entries", []),
            "arrived": [{k: v for k, v in x.items() if k != "text"} for x in rows], "shipper_log": shipper_log(box)}


def recipes(lab: Lab, ws1: Ws1, only: str) -> list[dict]:
    chosen = [r for r in RECIPES if r.name.startswith(tuple(only.split(",")))]
    journal = make_journal(lab) if any(r.feed == "journal" for r in chosen) else None
    out = []
    for r in chosen:  # one at a time: Vector's docker_logs source reads every container
        res = one_recipe(lab, ws1, r, journal)
        run("docker", "rm", "-f", "-v", *[n for n in lab.names if n.startswith(f"{lab.prefix}-{r.name}")], check=False)
        lab.names = [n for n in lab.names if not n.startswith(f"{lab.prefix}-{r.name}")]
        ok = all(res["checks"].values())
        print(f"{'ok  ' if ok else 'FAIL'} {r.name:26} {res['records']:4} records {res['parsers']}"
              + "".join(f"\n       not met: {k}" for k, v in res["checks"].items() if not v), flush=True)
        out.append(res)
    return out


# ---------------------------------------------------------------------------------------------------- outages


@dataclass
class Shipper:
    name: str
    image: str
    config: str
    feed: str                         # n8n | dns (files), docker, journal, devlog
    changed: str = ""
    pairs: tuple[tuple[str, str], ...] = ()


FB_DISK = ("    storage.type  filesystem\n", "")
FB_PATH = ("    storage.path  /var/lib/fluent-bit/storage/\n", "")
FB_RETRY = ("    Retry_Limit      no_limits\n", "")
FB_DB = ("    DB            /var/lib/fluent-bit/n8n.db\n", "")
VEC_DISK = '\n[sinks.fengarde.buffer]\ntype = "disk"\nmax_size = 268435488\n'
SHIPPERS = [
    Shipper("fluent-bit-n8n-plain", "fluent-bit", "fluent-bit-n8n.conf", "n8n",
            "without Retry_Limit, storage and DB (the recipe before 2026-11-11)", (FB_DISK, FB_PATH, FB_RETRY, FB_DB)),
    Shipper("fluent-bit-n8n-retry-only", "fluent-bit", "fluent-bit-n8n.conf", "n8n",
            "Retry_Limit no_limits, without storage and DB", (FB_DISK, FB_PATH, FB_DB)),
    Shipper("fluent-bit-n8n", "fluent-bit", "fluent-bit-n8n.conf", "n8n"),
    Shipper("fluent-bit-docker", "fluent-bit", "fluent-bit-docker.conf", "docker"),
    Shipper("fluent-bit-journald", "fluent-bit", "fluent-bit-journald.conf", "journal"),
    Shipper("fluent-bit-dnsmasq", "fluent-bit", "fluent-bit-dnsmasq.conf", "dns"),
    Shipper("vector-dnsmasq", "vector", "vector-dnsmasq.toml", "dns"),
    Shipper("vector-docker", "vector", "vector-docker.toml", "docker",
            "include_containers names the test container",
            (('type = "docker_logs"\n', 'type = "docker_logs"\ninclude_containers = ["@APP@"]\n'),)),
    Shipper("vector-journald", "vector", "vector-journald.toml", "journal"),
    Shipper("vector-dnsmasq-disk", "vector", "vector-dnsmasq.toml", "dns", "disk buffer added"),
    Shipper("vector-n8n", "vector", "vector-n8n.toml", "n8n"),
    Shipper("vector-n8n-disk", "vector", "vector-n8n.toml", "n8n", "disk buffer added"),
    Shipper("rsyslog-forward", "rsyslog", "rsyslog-forward.conf", "devlog"),
    Shipper("rsyslog-forward-queue", "rsyslog", "rsyslog-forward.conf", "devlog", "disk-assisted queue and endless retry added", (
        ('*.* action(', 'global(workDirectory="/var/spool/rsyslog")\n*.* action('),
        ('TCP_Framing="traditional"', 'TCP_Framing="traditional" action.resumeRetryCount="-1" action.resumeInterval="5" '
         'queue.type="LinkedList" queue.filename="fgq" queue.maxDiskSpace="100m" queue.saveOnShutdown="on" queue.size="10000"'))),
    Shipper("syslog-ng-forward", "syslog-ng", "syslog-ng-forward.conf", "devlog"),
    Shipper("syslog-ng-forward-disk", "syslog-ng", "syslog-ng-forward.conf", "devlog", "reliable disk-buffer added", (
        ('port(5515) transport("tcp")', 'port(5515) transport("tcp") disk-buffer(reliable(yes) mem-buf-size(1000000) '
         'disk-buf-size(50000000) dir("/tmp/ngdb"))'),)),
]


class OutageCase:
    """One shipper through one outage; ``restart`` also stops it half way, for a few seconds."""

    def __init__(self, lab: Lab, ws1: Ws1, index: int, s: Shipper, restart: bool) -> None:
        self.lab, self.ws1, self.s, self.restart = lab, ws1, s, restart
        self.id = f"p{index:02}r{int(restart)}"
        self.name = f"{s.name}{'-restart' if restart else ''}"
        self.sent: list[tuple[str, str, float]] = []  # phase, marker, time written
        self.pipe: Optional[subprocess.Popen] = None
        self.side = self.file = self.box = None  # type: Any

    def start(self) -> None:
        lab, s, options, pairs = self.lab, self.s, [], list(self.s.pairs)
        if s.feed in ("n8n", "dns"):
            d = lab.folder(self.name)
            self.file = d / ("fengarde-audit.log" if s.feed == "n8n" else "pihole.log")
            self.file.touch()
            options = ["-v", f"{d}:{'/home/node/.n8n' if s.feed == 'n8n' else '/var/log/pihole'}"]
        elif s.feed == "docker":
            self.side = lab.start(self.name + "-app", "rsyslog", "sleep", ["infinity"])
            pairs = [(a, b.replace("@APP@", self.side)) for a, b in pairs]
            options = (["-v", "/var/run/docker.sock:/var/run/docker.sock"] if s.image == "vector" else
                       ["-v", f"{container_dir(self.side)}:{container_dir(self.side)}:ro"])
        elif s.feed == "journal":
            j = lab.folder(self.name + "-journal")
            options = ["-v", f"{j}:/var/log/journal",
                       *lab.mounts(self.name + "-id", {"/etc/machine-id": secrets.token_hex(16) + "\n"})]
            self.side = lab.start(self.name + "-journald", "vector", "sh",
                                  ["-c", "mkdir -p /run/systemd/journal && touch /run/systemd/journal/flushed "
                                         "&& ln -sf /run/systemd/journal/dev-log /dev/log "
                                         "&& exec /usr/lib/systemd/systemd-journald"], "--hostname", "web01", *options)
        text = swap(committed(s.config), *pairs)
        if s.changed.startswith("disk buffer"):
            text = 'data_dir = "/var/lib/vector"\n' + text + VEC_DISK
        self.box = start_shipper(lab, self.ws1, self.name, s.image, text, *options)
        if s.feed == "devlog":
            wait_for(lab, self.box, "test -S /dev/log")

    def write(self, phase: str) -> None:
        mark = f"{self.id}n{len(self.sent):03}e"
        if self.s.feed == "n8n":
            line = json.dumps({"eventType": "webhook.created", "user": mark, "ip": "203.0.113.9", "workflowId": "wf-42",
                               "path": "/webhook/x", "ts": int(time.time() * 1000)})
        elif self.s.feed == "dns":
            line = f"{time.strftime('%b %e %H:%M:%S')} dnsmasq[62]: query[A] {mark}.example.com from 192.0.2.50"
        else:
            line = f"Failed password for {mark} from 192.0.2.50 port 22 ssh2"
        self.sent.append((phase, mark, time.time()))
        if self.file is not None:
            with self.file.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            return
        if self.pipe is None or self.pipe.poll() is not None:
            sink = 'printf "%s\\n" "$l" > /proc/1/fd/1' if self.s.feed == "docker" else 'logger -i -t sshd -p auth.info "$l"'
            self.pipe = subprocess.Popen(["docker", "exec", "-i", self.side or self.box, "bash", "-c",
                                          f"while IFS= read -r l; do {sink}; done"], stdin=subprocess.PIPE, text=True,
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        assert self.pipe.stdin is not None
        self.pipe.stdin.write(line + "\n")
        self.pipe.stdin.flush()

    def play(self, t0: float) -> None:
        """t0 = start of the outage. A record every 2 s: ten before it (the last 1 s before), 30 during it, ten after.
        Then one every 10 s for two more minutes ("later"): does a sender that lost its connection come back at all?"""
        def until(t: float) -> None:
            time.sleep(max(0.0, t0 + t - time.time()))
        for i in range(10):
            until(-19 + i * 2)
            self.write("before")
        t, phase = 1.0, "down"
        while t < OUTAGE_S - 0.5:
            until(t)
            if self.restart and phase == "down" and t >= OUTAGE_S / 2:
                if self.pipe is not None and self.side is None and self.pipe.stdin is not None:
                    self.pipe.stdin.close()
                    self.pipe.wait(10)
                run("docker", "stop", "-t", "5", self.box)
                if self.s.feed != "devlog":  # nobody reads /dev/log while the daemon is stopped
                    for _ in range(3):
                        self.write("stopped")
                run("docker", "start", self.box)
                time.sleep(3)
                if self.s.feed == "devlog":
                    wait_for(self.lab, self.box, "test -S /dev/log")
                phase, t = "down after restart", time.time() - t0
            self.write(phase)
            t += 2
        for i in range(10):
            until(OUTAGE_S + 2 + i * 2)
            self.write("after")
        for i in range(13):
            until(OUTAGE_S + 30 + i * 10)
            self.write("later")

    def result(self, t0: float) -> dict[str, Any]:
        got: dict[str, list[float]] = {}
        parsers: Counter = Counter()
        for t, p in self.ws1.seen:
            m = MARK.search(text_of(p["raw"]))
            if m and m.group().startswith(self.id):
                got.setdefault(m.group(), []).append(t)
                parsers[ws2(p)["parser"]] += 1
        late = [got[m][0] - w for ph, m, w in self.sent if m in got and ph not in ("before", "after", "later")]
        back = [t - t0 - OUTAGE_S for ts in got.values() for t in ts if t > t0 + OUTAGE_S]
        return {"case": self.name, "image": IMAGES[self.s.image], "config": self.s.config, "changed": self.s.changed or "nothing",
                "settings_sha256": settings_hash(self.s.config), "support_sha256": support_hashes(self.s.config),
                "restart": self.restart,
                "parsers": {str(k): v for k, v in parsers.items()},
                "first_after_restore_s": round(min(back), 1) if back else None,
                "delay_of_outage_records_s": [round(min(late), 1), round(max(late), 1)] if late else None, "running": alive(self.box),
                **pack([[ph, m, round(w - t0, 1), [round(t - t0, 1) for t in got.get(m, [])]] for ph, m, w in self.sent]),
                "shipper_log": shipper_log(self.box)}


def pack(records: list[list]) -> dict[str, Any]:
    """The records of one case, `[phase, mark, sent at, [arrived at, ...]]`, as lists of times; `records` undoes it."""
    phases: dict[str, dict[str, list]] = {}
    counts: dict[str, list[int]] = {}
    for phase, mark, at, arrivals in records:
        p = phases.setdefault(phase, {"ids": [mark, mark], "sent_s": [], "arrived_s": []})
        p["ids"][1] = mark
        p["sent_s"].append(at)
        p["arrived_s"].append(arrivals if len(arrivals) > 1 else arrivals[0] if arrivals else None)
        c = counts.setdefault(phase, [0, 0])
        c[0] += 1
        c[1] += bool(arrivals)
    out: dict[str, Any] = {"sent_and_arrived": counts}
    if missing := [r[1] for r in records if not r[3]]:
        out["missing"] = missing
    if twice := {r[1]: len(r[3]) - 1 for r in records if len(r[3]) > 1}:
        out["twice"] = twice
    return {**out, "phases": phases}


def records(result: dict) -> list[list]:
    """Every record of an outage case again; the marks between the two of `ids` are numbered through."""
    out = []
    for phase, p in result["phases"].items():
        stem, first = p["ids"][0][:-4], int(p["ids"][0][-4:-1])
        for i, (at, a) in enumerate(zip(p["sent_s"], p["arrived_s"], strict=True)):
            out.append([phase, f"{stem}{first + i:03d}e", at, a if isinstance(a, list) else [] if a is None else [a]])
    return out


def outage(lab: Lab, ws1: Ws1, only: str, dropped: bool) -> list[dict]:
    names = tuple(only.split(","))
    cases = [OutageCase(lab, ws1, i, s, r) for i, s in enumerate(SHIPPERS) if s.name.startswith(names) for r in (False, True)]
    with ThreadPoolExecutor(4) as pool:
        list(pool.map(OutageCase.start, cases))
    time.sleep(10)
    t0 = time.time() + 22
    threads = [threading.Thread(target=c.play, args=(t0,)) for c in cases]
    for th in threads:
        th.start()
    time.sleep(t0 - time.time())
    lab.drop_packets(True) if dropped else ws1.stop()
    print(f"ws1 away for {OUTAGE_S} s ({'packets dropped' if dropped else 'connection refused'}), {len(cases)} shippers", flush=True)
    time.sleep(max(0.0, t0 + OUTAGE_S - time.time()))
    lab.drop_packets(False) if dropped else ws1.start()
    for th in threads:
        th.join()
    time.sleep(max(0.0, t0 + OUTAGE_S + WATCH_S - time.time()))
    out = [c.result(t0) for c in cases]
    for r in out:
        print(f"{r['case']:36} " + ", ".join(f"{k} {b}/{a}" for k, (a, b) in r["sent_and_arrived"].items())
              + f"; twice {sum(r.get('twice', {}).values())}; first after restore {r['first_after_restore_s']} s"
              + f"; delay {r['delay_of_outage_records_s']}", flush=True)
    return out


# ---------------------------------------------------------------------------------------------------- relays

RELAYS = [  # name, image, config, replacement pairs with @IP@ = the relay's LAN address, what arrives, host name kept
    ("rsyslog", "rsyslog", "rsyslog-relay.conf", (), {"lan", "loopback"}, True),
    ("rsyslog-lan", "rsyslog", "rsyslog-relay.conf", (('port="514"', 'port="514" address="@IP@"'),), {"lan"}, True),
    ("rsyslog-loopback", "rsyslog", "rsyslog-relay.conf", (('port="514"', 'port="514" address="127.0.0.1"'),), {"loopback"}, True),
    ("syslog-ng", "syslog-ng", "syslog-ng-relay.conf", (), {"lan", "loopback"}, True),
    ("syslog-ng-lan", "syslog-ng", "syslog-ng-relay.conf", (("port(514)", 'ip("@IP@") port(514)'),), {"lan"}, True),
    ("syslog-ng-loopback", "syslog-ng", "syslog-ng-relay.conf", (("port(514)", 'ip("127.0.0.1") port(514)'),), {"loopback"}, True),
    ("syslog-ng-no-keep-hostname", "syslog-ng", "syslog-ng-relay.conf", (("options { keep-hostname(yes); };\n", ""),),
     {"lan", "loopback"}, False),
]


def relay(lab: Lab, ws1: Ws1, only: str) -> list[dict]:
    sender = lab.start("appliance", "rsyslog", "sleep", ["infinity"])
    out = []
    for i, (name, image, config, pairs, want, kept) in enumerate(RELAYS):
        if not name.startswith(tuple(only.split(","))):
            continue
        ip, base = f"10.99.0.{100 + i}", len(ws1.seen)
        text = swap(committed(config), *((a, b.replace("@IP@", ip)) for a, b in pairs))
        box = start_shipper(lab, ws1, name + "-relay", image, text, "--ip", ip)
        wait_for(lab, box, UDP_514)
        for source, container, target in (("lan", sender, ip), ("loopback", box, "127.0.0.1")):
            line = f"<38>Nov  5 10:00:01 FWHOST sshd[77]: Failed password for {source} from 198.51.100.23 port 51234 ssh2"
            for _ in range(3):
                run("docker", "exec", container, "bash", "-c", 'printf %s "$1" > "/dev/udp/$2/514"', "sh", line, target, check=False)
        ws1.settle(quiet=4, at_least=base + 1, at_most=30)
        lines = [str(p["raw"]) for _, p in ws1.seen[base:] if "Failed password" in str(p["raw"])]
        got = {s: sum(f"for {s} from" in ln for ln in lines) for s in ("lan", "loopback")}
        hosts = {s: sorted({ln.split()[3] for ln in lines if f"for {s} from" in ln}) for s in ("lan", "loopback")}
        checks = {f"only {' and '.join(sorted(want))} arrived": got == {s: 3 * (s in want) for s in ("lan", "loopback")},
                  f"host name {'kept' if kept else 'replaced'}": bool(lines) and all((" FWHOST " in ln) is kept for ln in lines)}
        out.append({"relay": name, "image": IMAGES[image], "config": config, "settings_sha256": settings_hash(config),
                    "support_sha256": support_hashes(config),
                    "changed": [b.replace("@IP@", ip) if b else "removed: " + a.strip() for a, b in pairs] or "nothing",
                    "relay_address": ip, "datagrams_sent": {"lan": 3, "loopback": 3}, "arrived": got, "host_field": hosts,
                    "checks": checks, "lines": lines, "shipper_log": shipper_log(box)})
        print(f"{'ok  ' if all(checks.values()) else 'FAIL'} {name:28} arrived {got} host field {hosts}", flush=True)
        run("docker", "rm", "-f", "-v", box)
    return out


# ---------------------------------------------------------------------------------------------------- tables

# ---------------------------------------------------------------------------------------------------- docker-streams


def docker_streams(lab: Lab, ws1: Ws1, only: str) -> list[dict]:
    """No outage: a container writes 200 pairs of lines. Both lines of a pair to stdout, or one to stdout and one to stderr."""
    box = start_shipper(lab, ws1, "vector-docker", "vector", committed("vector-docker.toml"),
                        "-v", "/var/run/docker.sock:/var/run/docker.sock")
    time.sleep(6)
    out = []
    for i, (run_no, pause, err) in enumerate((r, p, e) for r in (1, 2, 3) for p in ("0", "0.02") for e in ("", " >&2")):
        ident = f"q{i:02}"
        name = lab.start(ident, "alpine", "sh", ["-c", f'i=100; while [ $i -lt 300 ]; do echo "{ident}a$i."; echo "{ident}b$i."{err}; '
                                                 f'i=$((i+1)); sleep {pause}; done; sleep 5'])
        arrived: Counter = Counter()
        quiet = 0
        while quiet < 3:  # 3 looks, 3 s apart, without a new line, after all 400 are in Docker's own log
            time.sleep(3)
            now = Counter(m for _, p in list(ws1.seen) for m in re.findall(rf"{ident}[ab]\d{{3}}(?=\.)", text_of(p["raw"])))
            kept = set(re.findall(rf"{ident}[ab]\d{{3}}(?=\.)", run("docker", "logs", name)))
            quiet = quiet + 1 if now == arrived and len(kept) == 400 else 0
            arrived = now
        missing = sorted(kept - set(arrived))
        out.append({"case": f"{'two streams' if err else 'one stream'}, pause {pause} s, run {run_no}", "image": IMAGES["vector"],
                    "config": "vector-docker.toml", "settings_sha256": settings_hash("vector-docker.toml"),
                    "support_sha256": support_hashes("vector-docker.toml"), "streams": 2 if err else 1, "in_docker_logs": len(kept),
                    "arrived": len(arrived), "missing": missing, "twice": sorted(m for m, n in arrived.items() if n > 1),
                    "shipper_log": []})
        print(f"{out[-1]['case']:32} {len(arrived)} of {len(kept)}", flush=True)
    out[-1]["shipper_log"] = shipper_log(box)
    return out


RUNS = ("outage-refused", "outage-refused-vector-0.61.0", "outage-dropped", "outage-dropped-idle-600")


def count(result: dict, *phases: str) -> str:
    """`arrived of sent` over some phases, counted again from the times of the single records."""
    rows = [r for r in records(result) if r[0] in phases]
    return f"{sum(bool(r[3]) for r in rows)} of {len(rows)}" if rows else "-"


def tables(folder: Path = OUT) -> str:
    """The count tables of the report, from the committed output of the runs."""
    out: list[str] = []
    for name in RUNS:
        run_ = json.loads((folder / f"{name}.json").read_text(encoding="utf-8"))
        out += [f"### `{name}.json`", "", f"`{run_['command']}`, {run_['date']}, ws1 idle timeout {run_['ws1_idle_timeout_s']:g} s.",
                "",
                "| Case | Changed in the committed config | Before | Outage | Shipper stopped | After its restart "
                "| 2 to 20 s after | 30 to 150 s after | Twice | First after ws1 is back (s) |", "|" + "---|" * 10]
        for r in run_["results"]:
            cells = [count(r, "before"), count(r, "down"), count(r, "stopped"), count(r, "down after restart"), count(r, "after"),
                     count(r, "later"), str(sum(max(0, len(x[3]) - 1) for x in records(r))),
                     "never" if r["first_after_restore_s"] is None else str(r["first_after_restore_s"])]
            out.append(f"| {r['case']} | {r['changed']} | " + " | ".join(cells) + " |")
        out.append("")
    return "\n".join(out)


def dump(run_: dict) -> str:
    """The output file: JSON with one line per case, one per raw record, one for the shipper's log."""
    def line(value: Any) -> str:
        return json.dumps(value, ensure_ascii=False)
    cases = []
    for r in run_["results"]:
        lists = {k: v for k, v in r.items() if k in ("arrived", "journal_sshd_entries", "lines") and isinstance(v, list) and v}
        rows = [line({k: v for k, v in r.items() if k not in lists and k != "shipper_log"})[:-1]]
        rows += [f'  {line(k)}: [\n   ' + ",\n   ".join(map(line, v)) + "]" for k, v in lists.items()]
        cases.append(",\n".join([*rows, f'  "shipper_log": {line(r["shipper_log"])}}}']))
    head = "".join(f" {line(k)}: {line(v)},\n" for k, v in run_.items() if k != "results")
    return "{\n" + head + ' "results": [\n ' + ",\n ".join(cases) + "\n ]\n}\n"


# ---------------------------------------------------------------------------------------------------- main

MODES: dict[str, Callable[[Lab, Ws1, str], list[dict]]] = {
    "recipes": recipes, "relay": relay, "docker-streams": docker_streams,
    "outage-refused": lambda lab, ws1, only: outage(lab, ws1, only, False),
    "outage-dropped": lambda lab, ws1, only: outage(lab, ws1, only, True)}


def main() -> int:
    ap = argparse.ArgumentParser(description="Run the shipping recipes for real and keep the raw output.")
    ap.add_argument("mode", choices=[*sorted(MODES), "tables"])
    ap.add_argument("--only", default="", help="cases whose name starts with one of these, comma-separated")
    ap.add_argument("--idle-timeout", type=float, help="ws1 closes a silent TCP connection after this many seconds")
    ap.add_argument("--image", default="", help="NAME=REFERENCE, for example vector=timberio/vector:0.61.0-debian")
    ap.add_argument("--label", default="", help="name of the output file, default the mode")
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args()
    if args.mode == "tables":
        print(tables(args.out))
        return 0
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(143))
    if args.image:
        name, _, ref = args.image.partition("=")
        if name not in IMAGES or not ref:
            ap.error(f"--image: NAME must be one of {sorted(IMAGES)}")
        IMAGES[name] = ref
    for image in IMAGES.values():
        if not run("docker", "images", "-q", image, check=False).strip():
            run("docker", "pull", "-q", image, timeout=900)
    lab = Lab()
    try:
        lab.open()
        ws1 = Ws1(args.idle_timeout)
        began = time.time()
        results = MODES[args.mode](lab, ws1, args.only)
        ws1.stop()
    finally:
        lab.close()
    args.out.mkdir(parents=True, exist_ok=True)
    head = {"command": "python tools/shipping_proof.py " + " ".join(sys.argv[1:]),
            "ws1_idle_timeout_s": ws1.tcp.idle_timeout_s,
            "date": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(began)), "seconds": round(time.time() - began),
            "code": run("git", "-C", str(ROOT), "describe", "--always", "--abbrev=40", "--dirty", "--exclude=*", check=False).strip(),
            "docker": run("docker", "version", "-f", "{{.Server.Version}}", check=False).strip(), "results": results}
    path = args.out / f"{args.label or args.mode}.json"
    path.write_text(dump(head), encoding="utf-8")
    print(f"wrote {path}")
    return 0 if all(all(r.get("checks", {}).values()) for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
