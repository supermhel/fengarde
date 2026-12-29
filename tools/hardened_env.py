"""Write the secrets file for the FENGARDE hardened profile (roadmap S3).

    python tools/hardened_env.py --write infra/hardened.env
    python tools/hardened_env.py --add-sender <id>       # per-sender HTTP ingest token (S3b h)
    python tools/hardened_env.py --revoke-sender <id>
    python tools/hardened_env.py --rotate-sender <id>    # a second token; the old one keeps working
    python tools/hardened_env.py --finish-sender <id>    # drop the old token once the shipper switched
    python tools/hardened_env.py --redis-users <file>    # one Redis password per user, for any env file

Every value comes from `secrets` (the OS random source). The file is owner-only from the moment
it exists (POSIX: created with mode 600; Windows: created with a protected access list that grants
only the current user), checked on the open handle before anything is written, written through
that same handle, and never overwritten: delete it yourself to start over, and remember that a fresh file does not
change passwords already stored by OpenSearch, Grafana or the RBAC database on existing volumes
(docs/guides/hardened-profile.md, "Known limits"). infra/hardened.env is git-ignored. Nothing is printed
except the path.

--redis-users works on any env file: infra/.env (which Compose reads by itself for the base, homelab and HA files)
or an infra/hardened.env from before 2026-12-25. It creates the file if there is none, adds the Redis passwords that are
missing (one per user of tools/redis_rights.py), gives each user that shares one its own, and leaves every other line
as it is. The first time, REDIS_PASSWORD is replaced too: until then every service had it, and from then on it is the
operator's own (user "admin"). Run again, it changes nothing. docs/guides/redis-users.md has the order of the steps.

Per-sender ingest tokens (ADR-012 amendment S2, roadmap S3b h) live in the same file, in
FENGARDE_INGEST_SENDER_TOKENS as `<id>=<token>` pairs separated by commas. --add-sender and
--revoke-sender rewrite the file: a new owner-only file is written next to it (the same checks
as --write) and then atomically replaces it. They print the sender id, never a token: the
shipper's token is read from the file. --rotate-sender adds a second token for a registered sender
(the same id listed twice, newest last; ws1 accepts up to 4 per sender), so the shipper can switch
while the old token still works, and --finish-sender then keeps only the newest. `make
rotate-hardened ROTATE_ARGS="--rotate-sender <id>"` does the same and restarts the running stack.
Compose passes the variable only to the one-shot
`ingest-sender-tokens` service, which writes it into ws1's read-only sender-tokens file.

Character set: letters, digits, '-' and '_' only, so a value is safe in an env file, in a
redis:// URL, in a curl config line and on a shell command line. The first character is a
letter or digit, never '-': OpenSearch Dashboards' entrypoint passes OPENSEARCH_PASSWORD as
`--opensearch.password=<value>`, its CLI splits that into two arguments and refuses a value that
starts with '-' ("must have a value"), so Dashboards would not start. OpenSearch passwords also
get at least one upper-case letter, lower-case letter, digit and symbol, which its demo installer
requires.
"""
from __future__ import annotations

import argparse
import contextlib
import os
import re
import secrets
import string
import sys
import time
from pathlib import Path
from typing import Iterator, NamedTuple, Protocol

sys.path.insert(0, str(Path(__file__).resolve().parent))
import redis_rights  # noqa: E402

ALPHABET = string.ascii_letters + string.digits + "-_"
# A value must not look like a command-line option (see the module docstring).
FIRST = string.ascii_letters + string.digits

REDIS_MIN = 16      # infra/redis-users.sh refuses a shorter Redis password, as the prod gate does

SENDERS_VAR = "FENGARDE_INGEST_SENDER_TOKENS"
# The same rules as infra/hardened-sender-tokens.sh, which renders the list for ws1. The id rule is ws1's
# (http_json_collector._check_pair); the token rule is a subset of ws1's (any printable ASCII, 32-512), narrowed to
# what the env file and this comma-separated list can carry. tools/test_sender_tokens_hardened.py pins all three.
SENDER_ID = re.compile(r"[A-Za-z0-9._:@-]{1,31}")
SENDER_TOKEN = re.compile(r"[A-Za-z0-9_-]{32,512}")
SENDER_TOKEN_LENGTH = 48
# ws1's own limit (http_json_collector.MAX_TOKENS_PER_SENDER): one id may hold this many tokens at once.
MAX_TOKENS_PER_SENDER = 4

# name -> (length, needs all four character classes, comment)
SECRETS = {
    "REDIS_PASSWORD": (32, False, "Redis: the operator's user `admin`; no service has it"),
    **{name: (32, False, f"Redis: only for the user `{user}` (prod gate: 16+)")
       for user, name in redis_rights.USERS if name != "REDIS_PASSWORD"},
    "FENGARDE_API_KEY": (40, False, "machine key for the WS-3 and WS-6 APIs (prod gate: 24+)"),
    "FENGARDE_API_KEY_PEPPER": (48, False, "HMAC pepper for stored WS-6 keys (SECURITY.md section 10)"),
    "FENGARDE_ADMIN_PASSWORD": (24, True, "first console admin, used only while the RBAC store is empty (prod gate: 12+)"),
    "OPENSEARCH_ADMIN_PASSWORD": (32, True, "OpenSearch superuser `admin` (provisioning, operators)"),
    "OPENSEARCH_DASHBOARDS_PASSWORD": (32, True, "OpenSearch Dashboards server user `kibanaserver`"),
    "OPENSEARCH_INDEXER_PASSWORD": (32, True, "WS-3's own OpenSearch user `fengarde_indexer`"),
    "OPENSEARCH_DASHBOARDS_COOKIE_PASSWORD": (48, False, "key that signs OpenSearch Dashboards session cookies (plugin: 32+)"),
    "GF_SECURITY_ADMIN_PASSWORD": (24, True, "Grafana admin (observability profile)"),
    "FENGARDE_INGEST_TOKEN": (40, False, "bearer token for HTTP ingest via https://ingest.internal"),
    "FENGARDE_SENDER_AUTH_KEY": (48, False, "key ws1 signs per-sender ids with and ws2 checks (ADR-012 S2); ws1 and ws2 only"),
}


def make_secret(length: int, all_classes: bool) -> str:
    while True:
        value = secrets.choice(FIRST) + "".join(secrets.choice(ALPHABET) for _ in range(length - 1))
        if not all_classes or (any(c.isupper() for c in value) and any(c.islower() for c in value)
                               and any(c.isdigit() for c in value) and any(c in "-_" for c in value)):
            return value


def render() -> str:
    lines = [
        "# FENGARDE hardened profile secrets. Generated by tools/hardened_env.py. Never commit this file.",
        "# Use: docker compose -f infra/docker-compose.yml -f infra/docker-compose.tls.yml \\",
        "#        -f infra/docker-compose.hardened.yml --env-file infra/hardened.env up -d",
        "",
    ]
    for name, (length, classes, comment) in SECRETS.items():
        lines += [f"# {comment}", f"{name}={make_secret(length, classes)}"]
    lines += [
        "",
        "# Optional: expose the TLS edge on a LAN address instead of 127.0.0.1",
        "# FENGARDE_TLS_BIND=192.0.2.10",
        "# Optional: receive unauthenticated syslog UDP on a management-segment address (SECURITY.md section 5)",
        "# FENGARDE_SYSLOG_BIND=192.0.2.10",
        "# Only for volumes from a hardened run made before the volume guard existed; never for demo volumes",
        "# (docs/guides/hardened-profile.md, 'Volumes from another profile')",
        "# FENGARDE_ADOPT_VOLUMES=hardened",
        "",
        "# Per-sender HTTP ingest tokens, <id>=<token>,... Manage them with",
        "# `python tools/hardened_env.py --add-sender <id>` / `--revoke-sender <id>`, then `make up-hardened`.",
        f"{SENDERS_VAR}=",
        "",
    ]
    return "\n".join(lines)


def parse_sender_pairs(value: str) -> list[tuple[str, str]]:
    """`id=token,id=token` -> [(id, token), ...] in list order. Raises ValueError naming the pair's position,
    never a value. Empty pairs are skipped; nothing is trimmed, because the renderer does not trim either.

    One id may be listed up to MAX_TOKENS_PER_SENDER times (ws1's own limit): that is a token rotation in
    progress (`--rotate-sender`), and every listed token authenticates as that one sender. Within one id the
    list order is the age order: the last token is the newest. A token may appear only once in the list."""
    out: list[tuple[str, str]] = []
    count: dict[str, int] = {}
    tokens: set[str] = set()
    for i, pair in enumerate((p for p in value.split(",") if p), 1):
        sid, sep, token = pair.partition("=")
        if not sep or not SENDER_ID.fullmatch(sid) or not SENDER_TOKEN.fullmatch(token):
            raise ValueError(f"{SENDERS_VAR} pair #{i} is not <id>=<token> (id: 1-31 of A-Z a-z 0-9 . _ : @ -; "
                             "token: 32-512 of A-Z a-z 0-9 _ -)")
        count[sid] = count.get(sid, 0) + 1
        if count[sid] > MAX_TOKENS_PER_SENDER:
            raise ValueError(f"{SENDERS_VAR} pair #{i}: the sender id is listed more than {MAX_TOKENS_PER_SENDER} "
                             f"times (ws1 accepts at most {MAX_TOKENS_PER_SENDER} tokens per sender)")
        if token in tokens:
            raise ValueError(f"{SENDERS_VAR} pair #{i}: the token is listed twice (it must name exactly one sender)")
        tokens.add(token)
        out.append((sid, token))
    return out


def parse_senders(value: str) -> dict[str, str]:
    """`id=token,...` -> {id: its newest token}, checked as parse_sender_pairs checks it (which see for
    every token of an id while a rotation is in progress)."""
    return dict(parse_sender_pairs(value))


class EnvLocked(Exception):
    """Another run holds the env file's lock."""


@contextlib.contextmanager
def env_lock(path: Path) -> Iterator[None]:
    """Hold `<path>.lock` (created with O_EXCL) while a run reads, changes and replaces the env file, so two
    runs (a sender change and `make rotate-hardened`, or two sender changes) cannot interleave and drop each
    other's change. Raises EnvLocked when the lock exists. A run that is killed outright leaves the lock
    behind; the message names the holder's PID and start time, so the operator can check that no run is
    active before deleting it.

    The lock holds a line unique to this run (PID, start time, random token). The release removes the file
    only while it still holds that line: if the lock was deleted by hand and another run took a new one, this
    run leaves the other run's lock alone, except in the instant between that check and the removal (only a
    manual delete at that very moment can cause it). A run whose line could not be written removes the file
    anyway: O_EXCL made it this run's own."""
    lock = lock_path(path)
    try:
        fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    except FileExistsError:
        raise EnvLocked(locked_message(path) or f"{lock} was held by another run; run again") from None
    mine = (f"pid={os.getpid()} started={time.strftime('%Y-%m-%dT%H:%M:%S%z')} "
            f"token={secrets.token_hex(8)}\n")
    written = False
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(mine)
        written = True
        yield
    finally:
        with contextlib.suppress(OSError):
            if not written or lock.read_text(encoding="utf-8") == mine:
                lock.unlink()


def lock_path(path: Path) -> Path:
    return path.with_name(path.name + ".lock")


def locked_message(path: Path) -> str | None:
    """The refusal for a held lock, naming its holder (PID and start time), or None when no lock is held."""
    lock = lock_path(path)
    try:
        held = lock.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except OSError:
        held = ""
    fields = dict(f.split("=", 1) for f in held.split() if "=" in f)
    who = (f"held by pid {fields['pid']} since {fields.get('started', '?')}" if fields.get("pid", "").isdigit()
           else "holder unknown")
    return (f"{lock} exists ({who}): another run is changing {path.name}. Wait for it to finish; if that process "
            "is no longer running (it was killed), delete the .lock file and run again")


class SenderChange(NamedTuple):
    code: int       # exit code: 0 done or nothing to do, 1 refused or failed, 2 bad id
    message: str    # names the sender id and the file, never a token
    changed: bool   # the env file was changed (with check_only: a real run would change it)


def change_senders(path: Path, add: str | None = None, revoke: str | None = None, rotate: str | None = None,
                   finish: str | None = None) -> tuple[int, str]:
    """edit_senders, as (exit code, message)."""
    r = edit_senders(path, add=add, revoke=revoke, rotate=rotate, finish=finish)
    return r.code, r.message


def edit_senders(path: Path, add: str | None = None, revoke: str | None = None, rotate: str | None = None,
                 finish: str | None = None, check_only: bool = False) -> SenderChange:
    """Add, revoke, rotate or finish rotating one sender in the env file at `path`. The new content goes to
    `<path>.new` through write_owner_only and then replaces `path` atomically, so the file is owner-only at
    every moment; the read, change and replace run under env_lock.

    rotate: append a second token for a registered sender; the old one keeps working, so its shipper can
    switch before anything is refused. finish: keep only that sender's newest token (the old ones stop
    authenticating once ws1 restarts). A sender with a rotation in progress cannot be rotated again.
    check_only: run every refusal check and stop before writing (a dry run refuses what the real run refuses,
    a held lock and a leftover .new included; only a failing write cannot be foreseen)."""
    sid = add or revoke or rotate or finish or ""
    if not SENDER_ID.fullmatch(sid):
        return SenderChange(2, "the sender id must be 1-31 characters of A-Z a-z 0-9 . _ : @ -", False)
    if check_only:  # the same refusals as a real run, in the same order: lock, content, leftover .new
        held = locked_message(path)
        if held:
            return SenderChange(1, f"{held}; nothing changed", False)
        r = _edit_senders(path, sid, add, revoke, rotate, finish, True)
        tmp = path.with_name(path.name + ".new")
        if r.changed and tmp.exists():
            return SenderChange(1, f"{tmp} exists (an interrupted run?); nothing changed. Delete it and run again", False)
        return r
    try:
        with env_lock(path):
            return _edit_senders(path, sid, add, revoke, rotate, finish, False)
    except EnvLocked as exc:
        return SenderChange(1, f"{exc}; nothing changed", False)
    except OSError as exc:  # the lock file could not be created (no such directory, no permission)
        return SenderChange(1, f"cannot lock {path}: {type(exc).__name__}; nothing changed", False)


def _edit_senders(path: Path, sid: str, add: str | None, revoke: str | None, rotate: str | None,
                  finish: str | None, check_only: bool) -> SenderChange:
    def no(code: int, message: str) -> SenderChange:
        return SenderChange(code, message, False)

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return no(1, f"cannot read {path}: {type(exc).__name__} (create it with --write)")
    idx = [i for i, line in enumerate(lines) if line.startswith(SENDERS_VAR + "=")]
    if len(idx) > 1:
        return no(1, f"{path} sets {SENDERS_VAR} more than once; fix it by hand first")
    try:
        pairs = parse_sender_pairs(lines[idx[0]].split("=", 1)[1] if idx else "")
    except ValueError as exc:
        return no(1, f"{path}: {exc}")
    held = sum(1 for k, _ in pairs if k == sid)
    verb = "add" if add else "revoke" if revoke else "rotate" if rotate else "finish the rotation of"
    if add or rotate:
        if add and held:
            return no(1, f"sender {add} is already registered; nothing changed (rotate its token with "
                         "--rotate-sender, or revoke it first)")
        if rotate and not held:
            return no(1, f"sender {rotate} is not registered; nothing changed (issue its first token with "
                         "--add-sender)")
        if rotate and held > 1:
            return no(1, f"sender {rotate} already has a rotation in progress ({held} tokens); nothing changed. "
                         "Finish it first with --finish-sender once its shipper uses the newest token")
        if check_only:
            return SenderChange(0, f"would {verb} sender {sid}", True)
        shared = next((line.split("=", 1)[1] for line in lines if line.startswith("FENGARDE_INGEST_TOKEN=")), "")
        taken = {t for _, t in pairs} | {shared}
        token = make_secret(SENDER_TOKEN_LENGTH, False)
        while token in taken:
            token = make_secret(SENDER_TOKEN_LENGTH, False)
        if rotate:  # right after the sender's current token: the newest stays last for this id
            at = max(i for i, (k, _) in enumerate(pairs) if k == sid) + 1
            pairs.insert(at, (sid, token))
        else:
            pairs.append((sid, token))
    elif revoke:
        if not held:
            return no(0, f"sender {revoke} is not registered; nothing changed")
        if check_only:
            return SenderChange(0, f"would {verb} sender {sid}", True)
        pairs = [p for p in pairs if p[0] != revoke]
    else:
        if not held:
            return no(1, f"sender {finish} is not registered; nothing changed")
        if held == 1:
            return no(0, f"sender {finish} has one token, no rotation in progress; nothing changed")
        if check_only:
            return SenderChange(0, f"would {verb} sender {sid}", True)
        newest = [p for p in pairs if p[0] == finish][-1]
        pairs = [p for p in pairs if p[0] != finish or p == newest]
    new_line = f"{SENDERS_VAR}=" + ",".join(f"{k}={v}" for k, v in pairs)
    if idx:
        lines[idx[0]] = new_line
    else:
        lines += ["", "# Per-sender HTTP ingest tokens (tools/hardened_env.py --add-sender / --revoke-sender)", new_line]
    problem = replace_owner_only(path, "\n".join(lines) + "\n")
    if problem:
        return no(1, problem)
    done = "added" if add else "revoked" if revoke else "rotated" if rotate else "finished the rotation of"
    where = (f"its token is in {path} ({SENDERS_VAR}, after '{add}=')" if add
             else f"its new token is in {path} ({SENDERS_VAR}, the last '{rotate}=' pair); the old one keeps "
                  "working until --finish-sender" if rotate
             else f"only its newest token is left in {path}; the old one stops authenticating once ws1 restarts"
             if finish else "its token no longer authenticates once ws1 restarts")
    return SenderChange(0, f"{done} sender {sid}; {where}. Apply: make up-hardened (re-renders the sender-tokens "
                           "file and restarts ws1-collectors)", True)


def _env_value(line: str) -> tuple[str, str] | None:
    """(name, value) of an env-file line as Compose reads it, or None."""
    m = re.fullmatch(r"\s*(?:export\s+)?([A-Za-z_]\w*)\s*=(.*)", line)
    if not m:
        return None
    value = m.group(2).strip()
    if len(value) > 1 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1]
    return m.group(1), value


def redis_users(path: Path) -> tuple[int, str]:
    """Give every Redis user its own password in the env file at `path` (see the module docstring). Returns
    (exit code, message); the message names variables, never a value."""
    try:
        with env_lock(path):
            return _redis_users(path)
    except EnvLocked as exc:
        return 1, f"{exc}; nothing changed"
    except (OSError, UnicodeDecodeError) as exc:
        return 1, f"cannot change {path}: {type(exc).__name__}; nothing changed"


def _redis_users(path: Path) -> tuple[int, str]:
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    names = [name for _user, name in redis_rights.USERS]
    where: dict[str, int] = {}
    have: dict[str, str] = {}
    for i, line in enumerate(lines):
        pair = _env_value(line)
        if pair and pair[0] in names:
            if pair[0] in where:
                return 1, f"{path} sets {pair[0]} more than once; fix it by hand first. Nothing changed"
            where[pair[0]], have[pair[0]] = i, pair[1]
    own = [n for n in names if n != "REDIS_PASSWORD"]
    first = not any(have.get(n) for n in own)
    new = [n for n in names if len(have.get(n, "")) < REDIS_MIN or (n != "REDIS_PASSWORD" and list(have.values()).count(have[n]) > 1)]
    if first and "REDIS_PASSWORD" not in new:
        new.insert(0, "REDIS_PASSWORD")
    if not new:
        return 0, f"every Redis user has its own password in {path}; nothing changed"
    added = []
    for name in new:
        line = f"{name}={make_secret(*SECRETS[name][:2])}"
        if name in where:
            lines[where[name]] = line
        else:
            added.append(line)
    if added:
        lines += ["", "# Redis passwords, one per user (tools/hardened_env.py --redis-users, docs/guides/redis-users.md)",
                  *added]
    problem = replace_owner_only(path, "\n".join(lines).lstrip("\n") + "\n")
    if problem:
        return 1, problem
    note = ""
    if os.environ.get("REDIS_PASSWORD"):
        note = (". Your shell sets REDIS_PASSWORD, and that wins over the file: unset it (and take it out of your "
                "shell profile) before you start the stack")
    return 0, (f"set {len(new)} Redis password(s) in {path}: {', '.join(new)}{note}. Next: docs/guides/redis-users.md, "
               "\"Update an existing installation\"")


def replace_owner_only(path: Path, text: str) -> str | None:
    """Replace `path` atomically with a new owner-only file. Returns None, or why nothing changed."""
    tmp = path.with_name(path.name + ".new")
    try:
        problem = write_owner_only(tmp, text)
    except FileExistsError:
        return f"{tmp} exists (an interrupted run?); nothing changed. Delete it and run again"
    except Exception as exc:  # noqa: BLE001 - any failure: nothing changed, never a traceback
        problem = f"{type(exc).__name__}: {exc}"
    if problem:
        return f"{path} not changed: {problem}"
    try:
        os.replace(tmp, path)
    except OSError as exc:
        _discard_path(tmp)
        return f"{path} not changed: {type(exc).__name__}: {exc}"
    return None


def _discard_path(path: Path) -> None:
    try:
        with open(path, "r+b") as fh:
            fh.truncate(0)
        path.unlink()
    except OSError:
        pass


class Win32(Protocol):
    def current_sid(self) -> str: ...
    def create_new(self, path: Path, sddl: str) -> tuple[int, int]: ...
    def sddl_of(self, handle: int | None, path: Path | None = None) -> str: ...
    def alias(self, sid: str) -> str: ...


class WinApi:
    """The few Win32 calls an owner-only file needs (ctypes, Windows only).

    The file is created with CreateFileW(CREATE_NEW) and a protected DACL that grants only the
    current user, so it is never readable by anyone else, not even for a moment, and an existing
    file (pre-planted or not) is refused. The share mode is 0, so no other handle can be opened on
    it, and it cannot be renamed or deleted, while it is being written. The DACL is read back from
    the same handle. No subprocess, so no console code page to decode."""

    def __init__(self) -> None:
        import ctypes
        from ctypes import wintypes

        self.ct, self.wt = ctypes, wintypes
        self.k32 = ctypes.WinDLL("kernel32", use_last_error=True)  # type: ignore[attr-defined]
        self.adv = ctypes.WinDLL("advapi32", use_last_error=True)  # type: ignore[attr-defined]
        self.k32.CreateFileW.restype = wintypes.HANDLE
        self.k32.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                         wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        self.k32.GetCurrentProcess.restype = wintypes.HANDLE
        self.k32.LocalFree.argtypes = [ctypes.c_void_p]
        self.k32.CloseHandle.argtypes = [wintypes.HANDLE]
        self.adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
        self.adv.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
                                                 ctypes.POINTER(wintypes.DWORD)]
        self.adv.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
        self.adv.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
        self.adv.GetSecurityInfo.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD, ctypes.c_void_p,
                                             ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p,
                                             ctypes.POINTER(ctypes.c_void_p)]
        self.adv.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
            ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR), ctypes.c_void_p]

    def _fail(self, what: str) -> OSError:
        err = self.ct.get_last_error()  # type: ignore[attr-defined]
        return OSError(err, f"{what} failed (Windows error {err})")

    def current_sid(self) -> str:
        ct, wt = self.ct, self.wt
        token = wt.HANDLE()
        if not self.adv.OpenProcessToken(self.k32.GetCurrentProcess(), 0x0008, ct.byref(token)):  # TOKEN_QUERY
            raise self._fail("OpenProcessToken")
        try:
            size = wt.DWORD()
            self.adv.GetTokenInformation(token, 1, None, 0, ct.byref(size))  # TokenUser: ask for the size
            buf = ct.create_string_buffer(size.value)
            if not self.adv.GetTokenInformation(token, 1, buf, size, ct.byref(size)):
                raise self._fail("GetTokenInformation")
            psid = ct.c_void_p.from_buffer(buf).value  # TOKEN_USER starts with the SID pointer
            text = wt.LPWSTR()
            if not self.adv.ConvertSidToStringSidW(psid, ct.byref(text)):
                raise self._fail("ConvertSidToStringSidW")
            sid = str(text.value)
            self.k32.LocalFree(text)
            return sid
        finally:
            self.k32.CloseHandle(token)

    def create_new(self, path: Path, sddl: str) -> tuple[int, int]:
        """A new file with exactly this security descriptor; returns (C runtime fd, Win32 handle)."""
        import msvcrt

        ct = self.ct
        psd = ct.c_void_p()
        if not self.adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, ct.byref(psd), None):
            raise self._fail("ConvertStringSecurityDescriptorToSecurityDescriptorW")

        class SecurityAttributes(ct.Structure):  # type: ignore[name-defined]
            _fields_ = [("nLength", self.wt.DWORD), ("lpSecurityDescriptor", ct.c_void_p),
                        ("bInheritHandle", self.wt.BOOL)]

        sa = SecurityAttributes(ct.sizeof(SecurityAttributes), psd, False)
        try:
            # GENERIC_WRITE | READ_CONTROL, share mode 0, CREATE_NEW, FILE_ATTRIBUTE_NORMAL
            h = self.k32.CreateFileW(str(path), 0x40000000 | 0x00020000, 0, ct.byref(sa), 1, 0x80, None)
            err = ct.get_last_error()  # type: ignore[attr-defined]  # before LocalFree can overwrite it
        finally:
            self.k32.LocalFree(psd)
        if h is None or h == self.wt.HANDLE(-1).value:
            if err in (80, 183):  # ERROR_FILE_EXISTS, ERROR_ALREADY_EXISTS
                raise FileExistsError(str(path))
            raise OSError(err, f"CreateFileW failed (Windows error {err})")
        return msvcrt.open_osfhandle(h, os.O_WRONLY), h  # type: ignore[attr-defined]

    def sddl_of(self, handle: int | None, path: Path | None = None) -> str:
        """Owner and DACL of the open file, read from its handle (or, for tests, of `path`)."""
        ct, wt = self.ct, self.wt
        psd = ct.c_void_p()
        info = 0x1 | 0x4  # OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
        if path is not None:
            fn = self.adv.GetNamedSecurityInfoW
            fn.argtypes = [wt.LPCWSTR, ct.c_int, wt.DWORD, ct.c_void_p, ct.c_void_p, ct.c_void_p, ct.c_void_p,
                           ct.POINTER(ct.c_void_p)]
            rc = fn(str(path), 1, info, None, None, None, None, ct.byref(psd))
        else:
            rc = self.adv.GetSecurityInfo(handle, 1, info, None, None, None, None, ct.byref(psd))  # SE_FILE_OBJECT
        if rc != 0:  # both return the Windows error code itself
            raise OSError(rc, f"reading the security descriptor failed (Windows error {rc})")
        try:
            return self._text(psd, info)
        finally:
            self.k32.LocalFree(psd)

    def _text(self, psd: object, info: int) -> str:
        text = self.wt.LPWSTR()
        if not self.adv.ConvertSecurityDescriptorToStringSecurityDescriptorW(psd, 1, info, self.ct.byref(text), None):
            raise self._fail("ConvertSecurityDescriptorToStringSecurityDescriptorW")
        out = str(text.value)
        self.k32.LocalFree(text)
        return out

    def alias(self, sid: str) -> str:
        """How SDDL text names `sid`. Windows writes well-known accounts as two-letter aliases (the
        built-in local Administrator as LA, as on GitHub's Windows runners), so the read-back is
        compared with the name Windows itself gives the current SID."""
        psd = self.ct.c_void_p()
        if not self.adv.ConvertStringSecurityDescriptorToSecurityDescriptorW(f"O:{sid}", 1, self.ct.byref(psd), None):
            raise self._fail("ConvertStringSecurityDescriptorToSecurityDescriptorW")
        try:
            text = self._text(psd, 0x1)  # OWNER_SECURITY_INFORMATION
        finally:
            self.k32.LocalFree(psd)
        return text[2:] if text.startswith("O:") and len(text) > 2 else sid


def owner_only_sddl(sid: str) -> str:
    """Owner: the current user; DACL: protected (P, nothing inherited), one entry, full access."""
    return f"O:{sid}D:P(A;;FA;;;{sid})"


def sddl_problem(sddl: str, sid: str, alias: str | None = None) -> str | None:
    """None if `sddl` is owner-only for `sid` (written as `sid` or as its SDDL alias), else what is
    wrong. The descriptor names the owner explicitly, so an elevated run owns the file too; the
    Administrators group (BA) as owner is refused like any other owner."""
    names = {sid, alias or sid}
    owner = re.search(r"O:([^:]*?)(?=[GDS]:|$)", sddl)
    dacl = re.search(r"D:([A-Z]*)((?:\([^)]*\))*)", sddl)
    if not owner or owner.group(1) not in names:
        return f"owner is {owner.group(1) if owner else 'unknown'}, not the current user"
    if not dacl or "P" not in dacl.group(1):
        return "its access list inherits from the folder"
    aces = re.findall(r"\(([^)]*)\)", dacl.group(2))
    if len(aces) != 1 or aces[0] not in {f"A;;{right};;;{n}" for right in ("FA", "0x1f01ff") for n in names}:
        return f"its access list has {len(aces)} entr(y/ies), not just the current user's full access"
    return None


def _write_all(fd: int, data: bytes) -> None:
    while data:
        data = data[os.write(fd, data):]


def write_owner_only(path: Path, text: str, windows: bool | None = None, api: Win32 | None = None) -> str | None:
    """Create `path` (refusing an existing one) readable and writable by the current user only from
    the moment it exists, then write `text` through the same handle. Returns None, or what went
    wrong; on any failure nothing secret is left behind at `path`. Raises FileExistsError.

    POSIX: O_CREAT|O_EXCL with mode 600 (fchmod in case of an odd umask), then owner and mode are
    checked on the open descriptor before anything is written. Windows: see WinApi. Both: after
    writing, `path` must still name the file that was written (same device and inode), so a file
    swapped in by someone with write access to the folder is caught."""
    nt = os.name == "nt" if windows is None else windows
    handle = None
    if nt:
        api = api or WinApi()
        sid = api.current_sid()
        fd, handle = api.create_new(path, owner_only_sddl(sid))
    else:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        if nt:
            assert api is not None and handle is not None
            problem = sddl_problem(api.sddl_of(handle), sid, api.alias(sid))
        else:
            os.fchmod(fd, 0o600)  # type: ignore[attr-defined, unused-ignore]
            st = os.fstat(fd)
            uid = os.getuid()  # type: ignore[attr-defined, unused-ignore]
            problem = (None if st.st_mode & 0o077 == 0 and st.st_uid == uid
                       else f"mode {oct(st.st_mode & 0o777)} or owner {st.st_uid} is not owner-only")
        if problem is None:
            _write_all(fd, text.encode("utf-8"))
            os.fsync(fd)
            mine, there = os.fstat(fd), os.stat(path, follow_symlinks=False)
            if (mine.st_dev, mine.st_ino) != (there.st_dev, there.st_ino):
                os.ftruncate(fd, 0)  # the secrets were written to a file no longer at `path`: wipe them
                os.close(fd)
                return f"{path} was replaced by another file while it was written; that file was left alone"
            os.close(fd)
            return None
    except BaseException:
        _discard(fd, path)
        raise
    _discard(fd, path)
    return problem


def _discard(fd: int, path: Path) -> None:
    """Close `fd` and remove `path` only if it is still the file `fd` refers to."""
    try:
        mine = os.fstat(fd)
        try:
            there = os.stat(path, follow_symlinks=False)
        except OSError:
            there = None
        os.ftruncate(fd, 0)
    finally:
        os.close(fd)
    if there is not None and (mine.st_dev, mine.st_ino) == (there.st_dev, there.st_ino):
        path.unlink()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="hardened_env", description=__doc__.split("\n\n")[0])
    what = ap.add_mutually_exclusive_group(required=True)
    what.add_argument("--write", type=Path, metavar="FILE", help="file to create (refuses to overwrite)")
    what.add_argument("--add-sender", metavar="ID", help="issue a per-sender HTTP ingest token")
    what.add_argument("--revoke-sender", metavar="ID", help="remove a sender's token")
    what.add_argument("--rotate-sender", metavar="ID", help="add a second token for a sender (the old one stays)")
    what.add_argument("--finish-sender", metavar="ID", help="keep only a sender's newest token")
    what.add_argument("--redis-users", type=Path, metavar="FILE", help="give every Redis user its own password in FILE")
    ap.add_argument("--env-file", type=Path, default=Path("infra/hardened.env"),
                    help="env file for the sender options (default: infra/hardened.env)")
    args = ap.parse_args(argv)
    if args.redis_users is not None:
        rc, msg = redis_users(args.redis_users)
        print(f"hardened_env: {msg}", file=sys.stderr if rc else sys.stdout)
        return rc
    if args.write is None:
        rc, msg = change_senders(args.env_file, add=args.add_sender, revoke=args.revoke_sender,
                                 rotate=args.rotate_sender, finish=args.finish_sender)
        print(f"hardened_env: {msg}", file=sys.stderr if rc else sys.stdout)
        return rc
    path: Path = args.write
    try:
        problem = write_owner_only(path, render())
    except FileExistsError:
        print(f"hardened_env: {path} exists; not overwriting it (delete it first to regenerate)", file=sys.stderr)
        return 1
    except Exception as exc:  # noqa: BLE001 - any failure: nothing kept, exit 1, never a traceback
        problem = f"{type(exc).__name__}: {exc}"
    if problem:
        print(f"hardened_env: {path} not written: {problem}. Nothing kept.", file=sys.stderr)
        return 1
    # Only the path: nothing derived from the generated values (or the table that holds them) is printed.
    print(f"hardened_env: wrote {path} (owner-only from creation: "
          f"{'protected DACL, current user only' if os.name == 'nt' else 'mode 600'}); "
          "the variable names are in the file's comments")
    return 0


if __name__ == "__main__":
    sys.exit(main())
