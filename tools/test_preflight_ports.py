#!/usr/bin/env python3
"""Zero-infra test: the port check of infra/preflight.sh.

Runs the real script with a PATH that holds only fake tools (docker, uname, and
one of netstat/ss/lsof), so the real ports of this machine play no part. Each
listing has TCP 9200 and UDP 5514 busy and an ordinary connection to port 6379,
which must not count. A tool is asked at most once per protocol, a failing tool
must not read as "ports are free", and `docker info` runs once.
"""
import os
import shutil
import stat
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPT = os.path.join(ROOT, "infra", "preflight.sh")
_sh = shutil.which("sh") or shutil.which("bash")
if not _sh:
    print("SKIP: no POSIX sh on this machine")
    sys.exit(0)
SH: str = _sh


def real(tool: str) -> str:
    return subprocess.run([SH, "-c", f"command -v {tool}"], capture_output=True, text=True,
                          check=True).stdout.strip()


GREP, CAT = real("grep"), real("cat")

# netstat -an as each system prints it
WINDOWS = """
Active Connections

  Proto  Local Address          Foreign Address        State
  TCP    0.0.0.0:9200           0.0.0.0:0              LISTENING
  TCP    [::]:135               [::]:0                 LISTENING
  TCP    127.0.0.1:50000        127.0.0.1:6379         ESTABLISHED
  UDP    0.0.0.0:5514           *:*
""".replace("\n", "\r\n").encode("ascii")
# German Windows: translated words, in the console code page (0x99 = O umlaut)
GERMAN = """
Aktive Verbindungen

  Proto  Lokale Adresse         Remoteadresse          Status
  TCP    [::]:9200              [::]:0                 ABHXREN
  TCP    0.0.0.0:135            0.0.0.0:0              ABHXREN
  TCP    127.0.0.1:50000        127.0.0.1:6379         HERGESTELLT
  UDP    0.0.0.0:5514           *:*                                    X
""".replace("\n", "\r\n").encode("ascii").replace(b"X", b"\x99")
# Chinese Windows: the "Proto" header is translated too, and the bytes are GBK
CHINESE = """
活动连接

  协议  本地地址               外部地址               状态
  TCP    0.0.0.0:9200           0.0.0.0:0              侦听
  TCP    [::]:135               [::]:0                 侦听
  TCP    127.0.0.1:50000        127.0.0.1:6379         已建立
  UDP    0.0.0.0:5514           *:*                    侦听
""".replace("\n", "\r\n").encode("gbk")
LINUX = b"""Active Internet connections (servers and established)
Proto Recv-Q Send-Q Local Address           Foreign Address         State
tcp        0      0 0.0.0.0:9200            0.0.0.0:*               LISTEN
tcp6       0      0 :::22                   :::*                    LISTEN
tcp        0      0 127.0.0.1:50000         127.0.0.1:6379          ESTABLISHED
udp        0      0 0.0.0.0:5514            0.0.0.0:*
"""
MACOS = b"""Active Internet connections (including servers)
Proto Recv-Q Send-Q  Local Address          Foreign Address        (state)
tcp4       0      0  127.0.0.1.9200         *.*                    LISTEN
tcp4       0      0  127.0.0.1.50000        127.0.0.1.6379         ESTABLISHED
udp4       0      0  *.5514                 *.*
"""
# other ports that contain 9200 or 5514: free
NEIGHBOURS = b"""Proto Recv-Q Send-Q Local Address           Foreign Address         State
tcp        0      0 0.0.0.0:19200           0.0.0.0:*               LISTEN
tcp        0      0 0.0.0.0:92001           0.0.0.0:*               LISTEN
udp        0      0 0.0.0.0:15514           0.0.0.0:*
udp        0      0 0.0.0.0:55141           0.0.0.0:*
"""
SS_TCP = b"""State  Recv-Q Send-Q Local Address:Port Peer Address:Port
LISTEN 0      4096       127.0.0.1:9200      0.0.0.0:*
"""
SS_UDP = b"""State  Recv-Q Send-Q Local Address:Port Peer Address:Port
UNCONN 0      0            0.0.0.0:5514      0.0.0.0:*
"""
LSOF_HEAD = b"COMMAND  PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
LSOF_TCP = LSOF_HEAD + b"java     10 u       5u  IPv4  1      0t0  TCP 127.0.0.1:9200 (LISTEN)\n"
LSOF_UDP = LSOF_HEAD + b"python   11 u       6u  IPv4  2      0t0  UDP *:5514\n"

DOCKER_UP = 'case "$1" in info) echo 8589934592 ;; esac'
DOCKER_DOWN = 'case "$1" in info) echo 0; exit 1 ;; esac'


def run(tools: dict, docker: str = DOCKER_UP) -> "tuple[int, str, dict]":
    """tools: name -> (tcp output, udp output, exit code). Returns (rc, text, calls per tool)."""
    with tempfile.TemporaryDirectory() as d:
        def put(name, body):
            path = os.path.join(d, name)
            with open(path, "w", newline="\n") as f:
                f.write("#!/bin/sh\n" + body + "\n")
            os.chmod(path, os.stat(path).st_mode | stat.S_IEXEC)

        here = d.replace("\\", "/")
        put("grep", f'exec "{GREP}" "$@"')
        put("uname", "echo Darwin")  # skips the Linux-only kernel check
        put("docker", f'echo "$*" >> "{here}/docker.log"\n{docker}')
        for name, (tcp, udp, code) in tools.items():
            for proto, data in (("tcp", tcp), ("udp", udp)):
                with open(os.path.join(d, f"{name}.{proto}"), "wb") as f:
                    f.write(data)
            put(name, f'echo "$*" >> "{here}/{name}.log"\n'
                      f'case "$*" in *-lun*|*UDP*) "{CAT}" "{here}/{name}.udp" ;; '
                      f'*) "{CAT}" "{here}/{name}.tcp" ;; esac\nexit {code}')
        env = dict(os.environ, PATH=d)
        env.pop("REDIS_PASSWORD", None)
        # a UTF-8 locale, as in a user's shell: only there does grep trip over a translated netstat
        env.pop("LC_ALL", None)
        env["LANG"] = "C.UTF-8"
        p = subprocess.run([SH, SCRIPT], env=env, capture_output=True, encoding="utf-8",
                           errors="replace", timeout=120)
        calls = {}
        for name in [*tools, "docker"]:
            log = os.path.join(d, f"{name}.log")
            calls[name] = open(log).read().splitlines() if os.path.exists(log) else []
        return p.returncode, p.stdout + p.stderr, calls


fails = 0


def check(name, cond, out=""):
    global fails
    print(("ok   " if cond else "FAIL ") + name)
    if not cond:
        fails += 1
        print(out)


def busy(label, tools, max_calls):
    rc, out, calls = run(tools)
    name = next(iter(tools))
    check(f"{label}: busy TCP 9200 and UDP 5514 are found",
          rc == 1 and "TCP port 9200 is already" in out and "UDP port 5514 is already" in out, out)
    check(f"{label}: the other ports pass", out.count("is already in use") == 2 and "2 blocker(s)" in out, out)
    check(f"{label}: at most {max_calls} run(s) of {name}", len(calls[name]) == max_calls, calls[name])
    check(f"{label}: one `docker info`", sum(c.startswith("info") for c in calls["docker"]) == 1, calls["docker"])


for label, data in (("netstat/Windows", WINDOWS), ("netstat/German Windows", GERMAN),
                    ("netstat/Chinese Windows", CHINESE),
                    ("netstat/Linux", LINUX), ("netstat/macOS", MACOS)):
    busy(label, {"netstat": (data, data, 0)}, 1)
busy("ss", {"ss": (SS_TCP, SS_UDP, 0)}, 2)
busy("lsof", {"lsof": (LSOF_TCP, LSOF_UDP, 0)}, 2)

rc, out, _ = run({"netstat": (NEIGHBOURS, NEIGHBOURS, 0)})
check("19200, 92001, 15514 and 55141 are not 9200 or 5514", rc == 0 and "already in use" not in out, out)

header = LINUX[:LINUX.index(b"tcp ")]
rc, out, _ = run({"netstat": (header, header, 0)})
check("netstat with an empty list (header only) passes", rc == 0 and "could not be checked" not in out, out)

rc, out, _ = run({"lsof": (b"", b"", 1)})
check("lsof with nothing listening passes", rc == 0 and "could not be checked" not in out, out)

for label, tools in (("netstat fails", {"netstat": (WINDOWS, WINDOWS, 1)}),
                     ("netstat prints nothing", {"netstat": (b"", b"", 0)}),
                     ("netstat prints no socket list", {"netstat": (b"The service is not available.\n",) * 2 + (0,)}),
                     ("ss fails", {"ss": (b"", b"", 1)}),
                     ("lsof fails", {"lsof": (b"lsof: cannot read\n", b"lsof: cannot read\n", 1)}),
                     ("lsof prints another list", {"lsof": (b"1 /sbin/init /dev/null\n",) * 2 + (0,)})):
    rc, out, _ = run(tools)
    check(f"{label}: not read as free",
          rc == 1 and "TCP ports could not be checked" in out and "UDP ports could not be checked" in out, out)

rc, out, _ = run({})
check("no tool at all is a hard FAIL", rc == 1 and "No port-checking tool found" in out, out)

rc, out, calls = run({"ss": (SS_UDP, SS_TCP, 0)}, docker=DOCKER_DOWN)
check("unreachable Docker daemon still fails", rc == 1 and "daemon is not reachable" in out, out)

sys.exit(1 if fails else 0)
