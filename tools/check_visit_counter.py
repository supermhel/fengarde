"""Row visit-counter-cookies: run the pinned GoatCounter, view a page, look for a cookie and for outside traffic.

    sudo python3 tools/check_visit_counter.py [--seconds 60]     # needs docker; root to sniff the container

The image is the one infra/docker-compose.yml names (and whose version the claim states). The script creates a site,
asks for what a visitor's browser asks for (/count.js and /count), checks that no answer carries Set-Cookie, and
records every packet the container sends for the whole run. At the end it makes the container's network namespace
try one outside address itself: if that is not recorded, the recording proves nothing and the run fails.

NOT PROVEN: anything after the observed window (GoatCounter's hourly and daily jobs do not run in a minute), other
settings than the compose file's (for example e-mail), the browser side of count.js, and the dashboard: whoever
opens it gets a cookie -- the claim is about visitors. ``--self-test`` checks the judging alone, without docker.
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
import socket
import struct
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAME, PORT, HOST = "fengarde-claim-goatcounter", 18081, "stats.example.test"
CONTROL = "192.0.2.1"  # TEST-NET-1: nothing answers, the attempt itself is what must be seen
VISITOR_PATHS = ("/count.js", "/count?p=%2F&rnd=1")


def sniff(seconds: float) -> None:
    """Runs inside the container's network namespace: print the destination of every non-loopback IP packet sent."""
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.settimeout(0.5)
    seen: set = set()
    end, probed = time.time() + seconds, False
    while time.time() < end + 3:
        if not probed and time.time() > end:
            probe = socket.socket()
            probe.setblocking(False)
            probe.connect_ex((CONTROL, 9))
            probed = True
        try:
            frame, addr = s.recvfrom(2000)
        except TimeoutError:
            continue
        if addr[2] != socket.PACKET_OUTGOING or addr[0] == "lo":
            continue
        kind = struct.unpack("!H", frame[12:14])[0]
        if kind == 0x0800:
            seen.add(socket.inet_ntop(socket.AF_INET, frame[30:34]))
        elif kind == 0x86DD:
            seen.add(socket.inet_ntop(socket.AF_INET6, frame[38:54]))
    print(json.dumps(sorted(seen)))


def judge(cookies: list[str], destinations: list[str], gateway: str) -> list[str]:
    """What is wrong. ``gateway`` is the docker host: the answers to the page view go there."""
    out = [f"a visitor request got a cookie: {c}" for c in cookies]
    if CONTROL not in destinations:
        out.append("the control attempt was not recorded: the recording proves nothing")
    if gateway not in destinations:
        out.append("no answer to the page view was recorded")
    outside = [d for d in destinations if d not in (gateway, CONTROL) and not ipaddress.ip_address(d).is_multicast]
    if outside:
        out.append(f"the container sent packets to {outside}")
    return out


def self_test() -> int:
    ok = ["172.17.0.1", CONTROL, "ff02::2"]
    assert judge([], ok, "172.17.0.1") == []
    for cookies, dests in (["a=1"], ok), ([], [*ok, "8.8.8.8"]), ([], ["172.17.0.1"]), ([], [CONTROL]):
        assert judge(cookies, dests, "172.17.0.1"), (cookies, dests)
    print("[OK] visit counter judge: cookie, outside packet, missing control and missing answer each go red")
    return 0


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True).stdout.strip()


def fetch(path: str) -> list[str]:
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", headers={
        "Host": HOST, "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Firefox/130.0"})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(req, timeout=10) as res:
        assert res.status == 200 and res.read(), f"{path}: {res.status}"
        return res.headers.get_all("Set-Cookie") or []


def image() -> str:
    compose = (ROOT / "infra" / "docker-compose.yml").read_text(encoding="utf-8")
    found = re.search(r"image: (arp242/goatcounter:([\d.]+))", compose)
    assert found, "the compose file names no GoatCounter image"
    register = (ROOT / "docs" / "claims.yml").read_text(encoding="utf-8")
    assert f"GoatCounter {found.group(2)}) sets no cookie" in " ".join(register.split()), \
        f"the claim does not name the shipped version {found.group(2)}"
    return found.group(1)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n\n")[0])
    ap.add_argument("--seconds", type=float, default=60)
    ap.add_argument("--self-test", action="store_true")
    ap.add_argument("--sniff", type=float, help=argparse.SUPPRESS)
    args = ap.parse_args(argv)
    if args.sniff is not None:
        sniff(args.sniff)
        return 0
    if args.self_test:
        return self_test()
    img = image()
    docker("run", "-d", "--rm", "--name", NAME, "-e", "GOATCOUNTER_LISTEN=:8081", "-p", f"127.0.0.1:{PORT}:8081", img)
    try:
        pid = docker("inspect", NAME, "--format", "{{.State.Pid}}")
        gateway = docker("inspect", NAME, "--format", "{{.NetworkSettings.Networks.bridge.Gateway}}")
        sniffer = subprocess.Popen(["nsenter", "-t", pid, "-n", sys.executable, str(Path(__file__).resolve()),
                                    "--sniff", str(args.seconds)], stdout=subprocess.PIPE, text=True)
        time.sleep(5)
        docker("exec", NAME, "goatcounter", "db", "create", "site", f"-vhost={HOST}",
               "-user.email=nobody@example.test", "-password=not-a-secret-1")
        time.sleep(11)  # the server re-reads its sites every 10 s
        cookies = [c for p in VISITOR_PATHS for c in fetch(p)]
        out, _ = sniffer.communicate(timeout=args.seconds + 60)
        assert sniffer.returncode == 0, "the sniffer failed (root needed)"
        problems = judge(cookies, json.loads(out), gateway)
    finally:
        subprocess.run(["docker", "rm", "-f", NAME], capture_output=True)
    for p in problems:
        print(f"  - {p}")
    print(f"[FAIL] visit counter: {len(problems)} problem(s)" if problems else
          f"[OK] visit counter: {img}, {len(VISITOR_PATHS)} visitor requests without Set-Cookie, "
          f"{args.seconds:.0f} s with packets only to the docker host")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
