#!/bin/sh
# FENGARDE pre-flight "doctor".
#
# Checks this machine is ready to run the FENGARDE stack BEFORE Docker starts, so a
# first run fails with a plain-English remedy instead of a JVM stack trace.
#
# Checks:
#   1. vm.max_map_count >= 262144  (OpenSearch won't boot otherwise on Linux/WSL2)
#   2. Docker is installed and the daemon is reachable (+ a >= 4 GB RAM hint)
#   3. The ports FENGARDE publishes are free (TCP 6379, 9200, 5601, 8000, 8080,
#      8554 -- the WP-1.1 HTTP/JSON ingest endpoint, 5515 -- the WP-1.2 TCP
#      syslog listener; UDP 5514 -- ws1-collectors' syslog listener, easy to
#      miss since every other port here is TCP)
#
# Exits non-zero if a BLOCKER is found. POSIX sh; works on Linux, macOS, WSL2.
set -u

REQUIRED_MAP_COUNT=262144
TCP_PORTS="6379 9200 5601 8000 8080 8554 5515"
UDP_PORTS="5514"

problems=0
warnings=0

note()  { printf '  %s\n' "$1"; }
ok()    { printf '  [ OK ]   %s\n' "$1"; }
warn()  { printf '  [ WARN ] %s\n' "$1"; warnings=$((warnings + 1)); }
fail()  { printf '  [ FAIL ] %s\n' "$1"; problems=$((problems + 1)); }

# Detect OS so we can tailor remedies / skip Linux-only checks.
OS="$(uname -s 2>/dev/null || echo unknown)"

echo "FENGARDE pre-flight check"
echo "----------------------"

# --- 1. vm.max_map_count -------------------------------------------------------
echo "1. Kernel: vm.max_map_count (OpenSearch requirement)"
case "$OS" in
  Linux)
    current=""
    if [ -r /proc/sys/vm/max_map_count ]; then
      current="$(cat /proc/sys/vm/max_map_count 2>/dev/null)"
    elif command -v sysctl >/dev/null 2>&1; then
      current="$(sysctl -n vm.max_map_count 2>/dev/null)"
    fi
    if [ -z "$current" ]; then
      fail "Could not read vm.max_map_count. OpenSearch WILL crash on boot if it is"
      note "         too low. Could you check it yourself, then set:"
      note "         sudo sysctl -w vm.max_map_count=$REQUIRED_MAP_COUNT"
    elif [ "$current" -ge "$REQUIRED_MAP_COUNT" ] 2>/dev/null; then
      ok "vm.max_map_count = $current (>= $REQUIRED_MAP_COUNT)"
    else
      fail "vm.max_map_count = $current — too low; OpenSearch will crash on boot."
      note "         Fix (this boot):"
      note "           sudo sysctl -w vm.max_map_count=$REQUIRED_MAP_COUNT"
      note "         Fix (persist across reboots):"
      note "           echo 'vm.max_map_count=$REQUIRED_MAP_COUNT' | sudo tee /etc/sysctl.d/99-fengarde.conf"
    fi
    ;;
  Darwin)
    ok "macOS: vm.max_map_count is managed inside the Docker Desktop VM (skipped)."
    note "         If OpenSearch still fails to boot, ensure Docker Desktop is up to date."
    ;;
  MINGW*|MSYS*|CYGWIN*)
    # Git Bash / MSYS2 / Cygwin on Windows. There is no Linux kernel to read
    # here: the Linux containers run in Docker Desktop's WSL2 VM, which owns
    # vm.max_map_count. Check what we can (docker, memory, ports) and skip this.
    ok "Windows ($OS, Git Bash/MSYS): vm.max_map_count is managed by Docker Desktop's WSL2 VM (skipped)."
    note "         Docker Desktop's WSL2 backend usually ships >= $REQUIRED_MAP_COUNT. To verify:"
    note "           wsl -d docker-desktop sysctl vm.max_map_count"
    note "         If it is lower, OpenSearch crashes on boot; fix from PowerShell:"
    note "           wsl -d docker-desktop sysctl -w vm.max_map_count=$REQUIRED_MAP_COUNT"
    note "         (resets when the WSL VM restarts; see docs/guides/running-the-stack.md, 'Windows without make')."
    ;;
  *)
    fail "Unknown OS ($OS): cannot verify vm.max_map_count -- cannot bless this machine."
    note "         On Linux/WSL2 this must be >= $REQUIRED_MAP_COUNT:"
    note "           sudo sysctl -w vm.max_map_count=$REQUIRED_MAP_COUNT"
    ;;
esac
echo ""

# --- 2. Docker -----------------------------------------------------------------
echo "2. Docker engine + memory"
if ! command -v docker >/dev/null 2>&1; then
  fail "Docker is not installed (or not on PATH)."
  note "         Install Docker Desktop (>= 4 GB RAM) or Docker Engine + Compose v2:"
  note "           https://docs.docker.com/get-docker/"
# One `docker info` answers both "reachable?" and "how much RAM?": it takes many seconds on a
# busy Windows machine. MemTotal 0 = the daemon never answered.
elif ! mem_bytes="$(docker info --format '{{.MemTotal}}' 2>/dev/null)" || [ "$mem_bytes" = 0 ]; then
  fail "Docker is installed but the daemon is not reachable."
  note "         Start Docker Desktop (or 'sudo systemctl start docker') and retry."
else
  ok "Docker daemon is reachable."
  # Best-effort RAM check (field name varies; treat as a hint, never a blocker).
  if [ -n "$mem_bytes" ] && [ "$mem_bytes" -gt 0 ] 2>/dev/null; then
    mem_gib=$((mem_bytes / 1024 / 1024 / 1024))
    if [ "$mem_gib" -ge 4 ] 2>/dev/null; then
      ok "Docker has ~${mem_gib} GiB RAM (>= 4 GB recommended)."
    else
      warn "Docker has only ~${mem_gib} GiB RAM; FENGARDE needs >= 4 GB."
      note "         Raise it in Docker Desktop -> Settings -> Resources -> Memory."
    fi
  else
    note "         (Could not read Docker memory; ensure >= 4 GB is allocated.)"
  fi
  # Compose v2?
  if ! docker compose version >/dev/null 2>&1; then
    fail "'docker compose' (v2) is not available."
    note "         Install the Docker Compose v2 plugin: https://docs.docker.com/compose/install/"
  else
    ok "docker compose (v2) is available."
  fi
fi
echo ""

# --- 3. Port availability ------------------------------------------------------
echo "3. Required ports are free (TCP: $TCP_PORTS; UDP: $UDP_PORTS)"
# proto: "tcp" or "udp". UDP support was previously missing entirely -- this
# check only ever looked at TCP listeners, so port 5514 (ws1-collectors'
# syslog UDP listener, published on all interfaces by docker-compose.yml)
# was never verified free even though every other published port was.
#
# Gap-hunt (2026-08-26): with NONE of lsof/ss/netstat installed, every probe
# landed in the `return 2` "no tool available" branch and the script ended
# with a single WARN + exit 0 -- a pre-flight that PASSED having verified
# ZERO ports. That is the one outcome worse than failing: an operator with
# something already on :9200 got told "You're ready: run 'make demo'". This
# is now a hard FAIL -- pre-flight must not bless a machine it could not
# check. The same holds for a tool that is there but fails.
#
# Each protocol is listed ONCE and every port is tested against the kept text
# (one netstat run per port took about half a minute or more on Windows).
if ! command -v lsof >/dev/null 2>&1 && ! command -v ss >/dev/null 2>&1 && ! command -v netstat >/dev/null 2>&1; then
  fail "No port-checking tool found (lsof/ss/netstat) -- cannot verify required ports are free."
  note "         Install one of:  iproute2 (ss)  |  lsof  |  net-tools (netstat)"
  note "         Debian/Ubuntu: sudo apt install iproute2   |   RHEL: sudo dnf install iproute"
else
  if command -v lsof >/dev/null 2>&1; then tool=lsof
  elif command -v ss >/dev/null 2>&1; then tool=ss
  else tool=netstat
  fi
  # netstat's state word is translated on Windows (German: not "LISTENING"), so
  # a listening TCP line is also known by its foreign address: port 0 or *.
  # macOS shows *.* there and keeps the word LISTEN.
  LISTENING='listen|^[[:space:]]*tcp.*[[:space:]](0\.0\.0\.0:[0*]|\[::\]:[0*]|:::\*)([[:space:]]|$)'

  # list_sockets tcp|udp: sets $sockets; non-zero when the tool failed.
  list_sockets() {
    case "$tool" in
      lsof)
        if [ "$1" = udp ]; then sockets="$(lsof -w -nP -iUDP 2>&1)"
        else sockets="$(lsof -w -nP -iTCP -sTCP:LISTEN 2>&1)"
        fi
        rc=$?
        # Nothing listening = no output (exit 1). Any output must be lsof's table,
        # not an error text or another program's list (BusyBox lsof).
        if [ -z "$sockets" ]; then [ "$rc" -le 1 ]
        else printf '%s\n' "$sockets" | grep -q '^COMMAND .*PID'
        fi
        ;;
      ss)
        if [ "$1" = udp ]; then sockets="$(ss -lun 2>/dev/null)"
        else sockets="$(ss -ltn 2>/dev/null)"
        fi
        [ $? -eq 0 ] && [ -n "$sockets" ]
        ;;
      netstat)
        # one run lists both protocols
        if [ -z "${netstat_out+set}" ]; then netstat_out="$(netstat -an 2>/dev/null)"; netstat_rc=$?; fi
        # LC_ALL=C: a translated Windows netstat is not valid UTF-8
        if [ "$1" = udp ]; then
          sockets="$(printf '%s\n' "$netstat_out" | LC_ALL=C grep -i '^[[:space:]]*udp')"
        else
          sockets="$(printf '%s\n' "$netstat_out" | LC_ALL=C grep -iE "$LISTENING")"
        fi
        # A socket list has a tcp or udp line. An empty list on Linux/macOS still has the
        # "Proto" header; some Windows languages translate that word, not TCP and UDP.
        [ "$netstat_rc" -eq 0 ] && printf '%s\n' "$netstat_out" |
          LC_ALL=C grep -qiE '^[[:space:]]*((tcp|udp)[46]*|Proto)[[:space:]]'
        ;;
    esac
  }
  # shell pattern match: no process per port
  port_in_use() {
    case "$sockets" in
      *[:.]"$1"[[:space:]]* | *[:.]"$1" | *[:.]"$1->"*) return 0 ;;
    esac
    return 1
  }
  unchecked() {
    fail "$1 ports could not be checked: '$tool' failed -- cannot verify they are free."
    note "         Run '$tool' yourself to see its error, then re-run: make preflight"
  }

  if list_sockets tcp; then
    for p in $TCP_PORTS; do
      if port_in_use "$p"; then
        fail "TCP port $p is already in use — FENGARDE needs it free."
        note "         Find the process:  lsof -iTCP:$p -sTCP:LISTEN   (or: ss -ltnp | grep $p)"
        note "         Then stop it, or change the host port mapping in infra/docker-compose.yml."
      fi
    done
  else
    unchecked TCP
  fi
  if list_sockets udp; then
    for p in $UDP_PORTS; do
      if port_in_use "$p"; then
        fail "UDP port $p is already in use — ws1-collectors' syslog listener needs it free."
        note "         Find the process:  lsof -iUDP:$p   (or: ss -lunp | grep $p)"
        note "         Then stop it, or change SYSLOG_UDP_PORT / the host port mapping."
      fi
    done
  else
    unchecked UDP
  fi
fi
echo ""

# --- 4. REDIS_PASSWORD URL safety -------------------------------------------------
# R3-28: infra/docker-compose.yml interpolates the bus URL as
# redis://<user>:<password>@redis:6379/0 -- no URL-encoding. If the password
# contains one of the reserved URL characters (@ : / %), the URL is malformed:
# the password (or a split after "/") corrupts the URL and every service that
# builds its Redis client off REDIS_URL fails to authenticate, with an opaque
# "wrong number of arguments for 'auth'"-class error. Best-fail-loud: block
# REDIS_PASSWORD (when set) from containing those characters, so an operator
# finds out in the doctor, not after a green-looking `make up`.
echo "4. The Redis passwords (if set) contain no unencoded URL-reserved characters"
redis_vars=$(env | sed -n 's/^\(REDIS_[A-Z0-9_]*PASSWORD\)=..*/\1/p')
if [ -n "$redis_vars" ]; then
  redis_bad=""
  for name in $redis_vars; do
    eval "value=\${$name}"
    case "$value" in *'@'*|*':'*|*'/'*|*'%'*|*'?'*|*'#'*|*' '*) redis_bad="$redis_bad $name" ;; esac
  done
  if [ -n "$redis_bad" ]; then
    fail "these contain @, :, /, %, ?, # or a space -- those break the bus URL:$redis_bad"
    note "         (infra/docker-compose.yml uses redis://<user>:<password>@redis:6379)."
    note "         Unset them and let the tool generate them:"
    note "           python tools/hardened_env.py --redis-users infra/.env"
  else
    ok "The Redis passwords are URL-safe (no @ : / % ? # or space characters)."
  fi
else
  note "         (No Redis password in this shell; nothing to check.)"
fi
echo ""

# --- Summary -------------------------------------------------------------------
echo "----------------------"
if [ "$problems" -gt 0 ]; then
  echo "PRE-FLIGHT FAILED: $problems blocker(s), $warnings warning(s)."
  echo "Fix the [FAIL] items above, then re-run: make preflight"
  exit 1
fi
if [ "$warnings" -gt 0 ]; then
  echo "PRE-FLIGHT PASSED with $warnings warning(s). Review the [WARN] items above."
else
  echo "PRE-FLIGHT PASSED. You're ready: run 'make demo'."
fi
exit 0
