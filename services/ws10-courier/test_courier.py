"""The courier against a small S3 server in this process (ADR-013 Amendment 4,
step 4), zero infra, no download.

The production path: a real WS-10 `Sealer` with an `Ed25519Signer` writes the
store, the real `Courier` reads it, the real `S3Bucket` sends over HTTP (once
over HTTPS), and `S3Server` below answers as S3 does: it checks every signature
with code of its own, keeps versions and arrival times, honours `If-None-Match`,
and answers the question about the object lock. It shows this code, not what a
storage product does.

Proven here:
1. Every counted line arrives, the newest one first, with the message that WS-10
   publishes for it; a line that no record counts never does.
2. Stopped at each call and run again, nothing is missing and nothing is there
   twice or with other content.
3. A store that was put back, replaced or emptied gives `conflict`, the older
   history stays where it is, the other one is sent next to it, and the state
   stays until an operator removes the note. A damaged `nodes.bin` gives none.
4. A server that is down, slow, refuses, redirects or breaks off gives `behind`
   with an age and longer waits. The store is byte for byte what it was, WS-10
   goes on sealing, and afterwards everything is there.
5. The bucket's lock: none, or no default retention, stops the service; "may not
   ask" is a warning; nothing is sent before there is an answer.
6. No secret in any output; the signing key and other access are refused.

Run: python services/ws10-courier/test_courier.py
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import http.server
import importlib.util
import io
import json
import os
import random
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.parse
import urllib.request
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))
os.environ["BUS_BACKEND"] = "memory"

import bucket as storage  # noqa: E402
import courier as cr  # noqa: E402
import main as entry  # noqa: E402
import newest  # noqa: E402
from shared import seal_state, seal_tiles, sealing  # noqa: E402
from shared.ed25519_trust import TrustedKeys  # noqa: E402

FAILS: list[str] = []
T0 = 1_760_000_000_000
KEY_ID, SECRET, TOKEN = "TESTKEYID0001", "not-a-real-secret-5f1c", "not-a-real-token-77aa"
DAY_LOCK = (b'<?xml version="1.0"?><ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            b"<ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>GOVERNANCE</Mode>"
            b"<Days>400</Days></DefaultRetention></Rule></ObjectLockConfiguration>")
LOCK_ONLY = (b'<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
             b"<ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>")


def check(cond: object, msg: str) -> None:
    if not cond:
        FAILS.append(msg)


def _ws10() -> SimpleNamespace:
    """WS-10's own modules, without its `main` (this service has one too)."""
    d = str(SERVICES / "ws10-sealer")
    sys.path.insert(0, d)
    try:
        import log_store
        import service
        from ed25519_signer import Ed25519Signer
        from sealer import KeyMap, Sealer
    finally:
        sys.path.remove(d)
    return SimpleNamespace(log_store=log_store, service=service, Ed25519Signer=Ed25519Signer, KeyMap=KeyMap, Sealer=Sealer)


W = _ws10()


# --- a small S3 server -----------------------------------------------------------

class S3Server:
    """`objects`: name -> its versions, oldest first. `mode` says how it behaves."""

    def __init__(self, certificate: tuple[Path, Path] | None = None):
        self.objects: dict[str, list[bytes]] = {}
        self.arrived: list[str] = []                       # names, in the order of arrival
        self.requests: list[tuple[str, str]] = []
        self.mode = "ok"
        self.lock_answer: tuple[int, bytes] = (200, DAY_LOCK)
        self.conditional = True                            # knows If-None-Match
        self.broken: set[str] = set()                      # names that it fails on, and only on these
        self.may_list = True                               # else 403 for a name that is not there, as S3
        self.bad: list[str] = []                           # requests that are not as S3 wants them
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            timeout = 5

            def log_message(self, *_a) -> None:
                pass

            def answer(self, status: int, body: bytes = b"", headers: dict | None = None, cut: bool = False) -> None:
                self.send_response(status)
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.send_header("Content-Length", str(len(body) + (100 if cut else 0)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = True

            def error(self, status: int, code: str) -> None:
                # as S3 does: with the key id and what was signed
                self.answer(status, f"<Error><Code>{code}</Code><AWSAccessKeyId>{KEY_ID}</AWSAccessKeyId>"
                                    f"<Message>{SECRET} {self.headers.get('Authorization')}</Message></Error>".encode())

            def handle_any(self) -> None:
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
                url = urllib.parse.urlsplit(self.path)
                name = url.path.removeprefix("/seals/")
                server.requests.append((self.command, self.path))
                problem = signature_problem(self.command, url.path, url.query, self.headers, body)
                if problem:
                    server.bad.append(problem)
                    return self.error(403, "SignatureDoesNotMatch")
                if server.mode == "slow":
                    time.sleep(1.0)
                    return self.answer(200)
                if server.mode == "drip":
                    self.send_response(200)
                    self.end_headers()
                    with contextlib.suppress(OSError):
                        for _ in range(40):
                            self.wfile.write(b" ")
                            time.sleep(0.05)
                    self.close_connection = True
                    return None
                if server.mode in ("500", "503"):
                    return self.error(int(server.mode), "InternalError")
                if server.mode == "refuse":
                    return self.error(403, "AccessDenied")
                if server.mode == "redirect":
                    return self.answer(307, headers={"Location": f"{server.url}/elsewhere"})
                if name in server.broken:
                    return self.error(500, "InternalError")
                if url.query == "object-lock=":
                    return self.answer(*server.lock_answer)
                if self.command == "GET":
                    if name not in server.objects:
                        return self.error(404, "NoSuchKey") if server.may_list else self.error(403, "AccessDenied")
                    if server.mode == "cut":
                        return self.answer(200, server.objects[name][-1][:50], cut=True)
                    return self.answer(200, server.objects[name][-1])
                if self.command != "PUT" or url.query:
                    server.bad.append(f"{self.command} {self.path}")
                    return self.error(405, "MethodNotAllowed")
                import base64
                if self.headers.get("Content-MD5") != base64.b64encode(hashlib.md5(body).digest()).decode():
                    server.bad.append("a put into a bucket with object lock needs a checksum")
                    return self.error(400, "InvalidRequest")
                if [h for h in self.headers if h.lower().startswith("x-amz-object-lock") or "bypass" in h.lower()]:
                    server.bad.append("the sender sets a lock of its own")
                if self.headers.get("If-None-Match"):
                    if not server.conditional:
                        return self.error(501, "NotImplemented")
                    if name in server.objects:
                        return self.error(412, "PreconditionFailed")
                server.objects.setdefault(name, []).append(body)
                server.arrived.append(name)
                return self.answer(200)

            do_GET = do_PUT = do_POST = do_DELETE = do_HEAD = handle_any

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        scheme = "http"
        if certificate:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(*certificate)
            self.httpd.socket = context.wrap_socket(self.httpd.socket, server_side=True)
            scheme = "https"
        self.httpd.handle_error = lambda *_a: None         # type: ignore[method-assign]
        self.url = f"{scheme}://127.0.0.1:{self.httpd.server_address[1]}/seals"
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.02}, daemon=True).start()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()


def signature_problem(method: str, path: str, query: str, headers, body: bytes) -> str | None:
    """AWS Signature Version 4 as a server checks it, from the request alone. Its own
    code on purpose; the vectors of the documentation are in `test_signature`."""
    auth = headers.get("Authorization", "")
    try:
        algorithm, rest = auth.split(" ", 1)
        fields = dict(part.strip().split("=", 1) for part in rest.split(","))
        key_id, day, region, service, _ = fields["Credential"].split("/")
    except (ValueError, KeyError):
        return "no signature"
    if algorithm != "AWS4-HMAC-SHA256" or key_id != KEY_ID:
        return "another key"
    if headers.get("x-amz-content-sha256") != hashlib.sha256(body).hexdigest():
        return "the body's hash"
    names = fields["SignedHeaders"].split(";")
    if not {"host", "x-amz-date", "x-amz-content-sha256"} <= set(names):
        return "too few signed headers"
    text = f"{method}\n{path}\n{query}\n" + "".join(f"{n}:{headers.get(n, '').strip()}\n" for n in names)
    text += "\n" + fields["SignedHeaders"] + "\n" + hashlib.sha256(body).hexdigest()
    stamp = headers["x-amz-date"]
    signing = ("AWS4" + SECRET).encode()
    for step in (day, region, service, "aws4_request"):
        signing = hmac.new(signing, step.encode(), "sha256").digest()
    to_sign = f"AWS4-HMAC-SHA256\n{stamp}\n{day}/{region}/{service}/aws4_request\n" + hashlib.sha256(text.encode()).hexdigest()
    return None if hmac.new(signing, to_sign.encode(), "sha256").hexdigest() == fields["Signature"] else "a wrong signature"


# --- a store that WS-10 wrote ------------------------------------------------------

class World:
    """WS-10's store, a bucket, and the courier's own volume."""

    def __init__(self, tmp: Path, server: S3Server | None = None):
        self.tmp = Path(tempfile.mkdtemp(dir=tmp))
        self.store, self.outside = self.tmp / "store", self.tmp / "outside"
        self.outside.mkdir()
        self.signer = W.Ed25519Signer.generate()
        self.trusted = TrustedKeys([self.signer.public_key])
        self.now = [T0]
        self.docs = 0
        self.server = server or S3Server()
        self.sealer = self.open()

    def open(self):
        return W.Sealer(self.store, W.KeyMap(self.signer, self.trusted.verify))

    def seal(self, tenant: str = "acme", leaves: int = 3, checkpoint: bool = True, word: str = "") -> None:
        inputs = []
        for _ in range(leaves):
            self.docs += 1
            inputs.append(sealing.doc_leaf_input(tenant, "event", f"d-{word}{self.docs}", sealing.sha256_hex(b"%d" % self.docs)))
        self.sealer.append(tenant, inputs, self.now[0])
        if checkpoint:
            self.now[0] += 60_000
            self.sealer.checkpoint(tenant, self.now[0])

    def bucket(self, timeout: float = 5.0) -> storage.S3Bucket:
        return storage.S3Bucket(storage.parse_url(self.server.url), lambda: storage.Credentials(KEY_ID, SECRET, TOKEN),
                                timeout=timeout)

    def courier(self, bucket: storage.Bucket | None = None) -> cr.Courier:
        """A new one each time: what it knows is what is on seal-outside."""
        return cr.Courier(self.store, self.outside, bucket or self.bucket(), self.trusted.verify, clock=lambda: self.now[0])

    def dir(self, tenant: str = "acme") -> Path:
        return self.store / seal_tiles.tenant_dir_name(tenant)

    def lines(self, tenant: str = "acme") -> list[bytes]:
        return (self.dir(tenant) / "checkpoints.jsonl").read_bytes().split(b"\n")[:-1]

    def names(self, tenant: str = "acme") -> list[str]:
        """The name of each line's object: the size, and the SHA-256 of the message."""
        reader, prev, out = seal_tiles.IndexReader(self.store, tenant), None, []
        for line in self.lines(tenant):
            cp = cr.parse_line(line, tenant, self.trusted.verify)
            body = sealing.canonical_json(cr.checkpoint_message(cp, prev, reader))
            out.append(f"{seal_tiles.tenant_dir_name(tenant)}/{cp['tree_size']:020d}-{hashlib.sha256(body).hexdigest()}.json")
            prev = cp
        return out

    def put_back(self, copy: Path) -> None:
        self.sealer.close()
        shutil.rmtree(self.store)
        shutil.copytree(copy, self.store)
        self.sealer = self.open()

    def close(self) -> None:
        self.sealer.close()
        self.server.close()


@contextlib.contextmanager
def logged():
    """What this process logs meanwhile."""
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
        yield out


def files(root: Path) -> dict[str, tuple[bytes, int]]:
    return {str(p.relative_to(root)): (p.read_bytes(), p.stat().st_mtime_ns) for p in sorted(root.rglob("*")) if p.is_file()}


# --- 0. the parts -------------------------------------------------------------------

def test_tiles(tmp: Path) -> None:
    """The two new readers in shared/seal_tiles.py against the reference tree."""
    w = World(tmp)
    log = sealing.MerkleLog()
    for n in range(1, 40):
        w.seal(leaves=1, checkpoint=n % 3 == 0)
    for i in range(39):
        log.append_hash(seal_tiles.TileReader(w.store, "acme").leaf_hash_at(i))
    r = seal_tiles.IndexReader(w.store, "acme")
    bad = [(m, n) for n in range(40) for m in range(n + 1) if r.consistency_proof(m, n) != log.consistency_proof(m, n)]
    check(not bad, f"consistency_proof equals the reference for every pair of sizes: {bad[:5]}")
    for m, n in ((5, 4), (0, 40), (-1, 3), (True, 3)):
        try:
            r.consistency_proof(m, n)
            check(False, f"consistency_proof({m}, {n}) must raise")
        except seal_tiles.TileError:
            pass
    lines = w.lines()
    check(list(r.checkpoint_lines(1, 100)) == list(enumerate(lines, 1)), "checkpoint_lines gives every line with its number")
    check(list(r.checkpoint_lines(4, 2)) == [(4, lines[3]), (5, lines[4])], "checkpoint_lines gives a range")
    path = w.dir() / "checkpoints.jsonl"
    whole = path.read_bytes()
    path.write_bytes(whole + b'{"torn')
    check(len(list(r.checkpoint_lines(1, 100))) == 13, "a line without its newline is not a line")
    with mock.patch.object(seal_tiles, "LINE_MARK", 4):
        r = seal_tiles.IndexReader(w.store, "acme")
        check(list(r.checkpoint_lines(1, 13))[-1] == (13, lines[12]) and len(r._line_marks) == 4, "places are remembered")
        check(all(list(r.checkpoint_lines(n, 1)) == [(n, lines[n - 1])] for n in range(1, 14)), "a remembered place is right")
        path.write_bytes(b"".join(ln + b"\n" for ln in lines[:2]))
        check(list(r.checkpoint_lines(2, 5)) == [(2, lines[1])], "a shorter file makes it forget the places")
    path.write_bytes(b"x" * (seal_tiles.MAX_CHECKPOINT_LINE + 1) + b"\n")
    try:
        list(r.checkpoint_lines(1, 1))
        check(False, "a line that is too long must raise")
    except seal_tiles.TileError:
        pass
    check(seal_tiles.MAX_CHECKPOINT_LINE == W.log_store.MAX_CHECKPOINT_LINE, "the same limit as WS-10's")
    path.unlink()
    check(list(r.checkpoint_lines(1, 1)) == [], "no file, no lines")
    path.write_bytes(whole)
    leaves = w.dir() / "leaves.bin"
    check(all(cr.root_from_leaves(leaves, n) == r.root(n).hex() for n in range(40)), "root_from_leaves: every size")
    w.close()


def test_ranges() -> None:
    rnd = random.Random(7)
    for _ in range(200):
        have: set[int] = set()
        ranges: list[list[int]] = []
        for _ in range(rnd.randint(0, 12)):
            a = rnd.randint(1, 15)
            b = min(15, a + rnd.randint(0, 3))
            have |= set(range(a, b + 1))
            ranges = cr.merge(ranges, a, b)
        count = rnd.randint(0, 16)
        want = {n for n in range(1, count + 1) if n not in have}
        got = [n for lo, hi in cr.missing(ranges, count) for n in range(lo, hi + 1)]
        check(cr._apart(ranges) and got == sorted(want), f"merge and missing: {ranges} up to {count} gives {got}")
    for bad in ([[0, 1]], [[2, 1]], [[1, 2], [3, 4]], [[4, 5], [1, 2]]):
        check(not cr._apart(bad), f"{bad} is not what merge leaves")
    waits = [cr.next_wait(n) for n in range(30)]
    check(waits[0] == 10 and waits == sorted(waits) and waits[1] == 20 and max(waits) == 3600, f"waits: {waits[:12]}")


def test_signature() -> None:
    """The three examples of the S3 documentation ("Signature Calculations for the
    Authorization Header"), key and secret included."""
    creds = storage.Credentials("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
    when = time.strptime("20130524T000000Z", "%Y%m%dT%H%M%SZ")
    host = "examplebucket.s3.amazonaws.com"
    for method, path, query, extra, body, want in (
            ("GET", "/test.txt", "", {"Range": "bytes=0-9"}, b"",
             "f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"),
            ("PUT", "/test%24file.text", "", {"Date": "Fri, 24 May 2013 00:00:00 GMT",
                                              "x-amz-storage-class": "REDUCED_REDUNDANCY"}, b"Welcome to Amazon S3.",
             "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"),
            ("GET", "/", "lifecycle=", {}, b"", "fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543")):
        got = storage.signed_headers(creds, method, host, path, query, extra, body, when)["Authorization"]
        check(got.endswith("Signature=" + want), f"{method} {path}?{query}: {got}")


def test_settings(tmp: Path) -> None:
    t = storage.parse_url("https://s3.example.org:9000/seals/fengarde/a")
    check(t == ("https", "s3.example.org:9000", "seals", "fengarde/a"), f"{t}")
    check(storage.parse_url("https://s3.example.org:443/seals/").host == "s3.example.org", "the usual port is not named")
    for bad in ("", "s3.example.org/seals", "ftp://h/seals", "https://h", "https://h/", "https://h/a/../b", "https://h/a//b",
                "https://h/a?x=1", "https://h/a#x", "https://h/a b", "https://h:x/a", f"https://u:{SECRET}@h/a"):
        try:
            storage.parse_url(bad)
            check(False, f"{bad!r} must be refused")
        except ValueError as exc:
            check(SECRET not in str(exc), "an address that is refused is not quoted")
    path = tmp / "credentials"
    path.write_text(f"[default]\naws_access_key_id = {KEY_ID}\naws_secret_access_key={SECRET}\nregion = eu-central-1\n")
    creds = storage.read_credentials(path)
    check(creds == (KEY_ID, SECRET, "", "eu-central-1") and SECRET not in repr(creds) + f"{creds}", "the file is read")
    for text in ("", SECRET, f"[default]\n{SECRET}\n", f"[default]\naws_access_key_id={SECRET}\n",
                 f"[other]\naws_access_key_id=a\naws_secret_access_key={SECRET}\n",
                 f"[default]\naws_access_key_id=a\naws_secret_access_key={SECRET}\tx\n"):
        path.write_text(text)
        try:
            storage.read_credentials(path)
            check(False, f"{text!r} must be refused")
        except ValueError as exc:
            check(SECRET not in str(exc) and (exc.__context__ is None or exc.__suppress_context__), f"quoted: {exc}")


# --- 1. what arrives ----------------------------------------------------------------

def test_every_line_arrives(tmp: Path) -> None:
    w = World(tmp)
    for i in range(7):
        w.seal(leaves=1 + i)
    w.seal("beta corp/../x")
    before = files(w.store)
    result = w.courier().run_once()
    check(result == {"acme": "ok", "beta corp/../x": "ok"}, f"every tenant ok: {result}")
    names = w.names()
    mine = [n for n in w.server.arrived if n in names]
    check(mine == [names[-1], *names[:-1]], "the newest line first, then the rest from the oldest on")
    check(sorted(w.server.objects) == sorted(names + w.names("beta corp/../x")), "exactly one object for each line")
    check(all(hashlib.sha256(v[0]).hexdigest() == n[-69:-5] for n, v in w.server.objects.items()), "the name is the content's hash")
    check(all(len(v) == 1 for v in w.server.objects.values()), "each once")
    check(all(".." not in n for n in w.server.objects), "a tenant id cannot shape a path")
    log = w.sealer.tenant("acme")
    for i, name in enumerate(names):
        want = W.service.checkpoint_message(log, log.checkpoints[i])
        check(json.loads(w.server.objects[name][0]) == want, f"line {i + 1}: the message that WS-10 publishes")
    check(files(w.store) == before, "nothing in the store changed, no time stamp either")
    check(not w.server.bad, f"every request as S3 wants it: {w.server.bad}")
    asked = len(w.server.requests)
    check(w.courier().run_once() == result and len(w.server.requests) == asked, "a second pass sends nothing")
    w.seal(leaves=2)
    check(w.courier().run_once()["acme"] == "ok" and len(w.server.requests) == asked + 1, "a new line: one request")
    check([m for m, _ in w.server.requests] == ["PUT"] * len(w.server.requests), "nothing but puts")
    w.close()


def test_uncounted_line(tmp: Path) -> None:
    """A line behind the record: as a crash between the line and its record leaves it."""
    w = World(tmp)
    w.seal()
    w.seal(checkpoint=False)
    tail = (w.dir() / "tail.sig").read_bytes()
    w.now[0] += 60_000
    w.sealer.checkpoint("acme", w.now[0])
    late = (w.dir() / "tail.sig").read_bytes()
    (w.dir() / "tail.sig").write_bytes(tail)
    check(w.courier().run_once() == {"acme": "ok"}, "the counted lines are there, so it is ok")
    check(list(w.server.objects) == w.names()[:1], "a line that no record counts never goes out")
    (w.dir() / "tail.sig").write_bytes(late)
    check(w.courier().run_once() == {"acme": "ok"} and len(w.server.objects) == 2, "once it is counted, it goes")
    for what, change in (("no record", lambda p: p.unlink()), ("a damaged record", lambda p: p.write_bytes(bytes(8192))),
                         ("a record of a wrong size", lambda p: p.write_bytes(b"x")),
                         ("a record that somebody else signed", None)):
        x = World(tmp, w.server)
        x.seal()
        if change is None:
            c = cr.Courier(x.store, x.outside, x.bucket(), TrustedKeys([w.signer.public_key]).verify, clock=lambda: T0)
        else:
            change(x.dir() / "tail.sig")
            c = x.courier()
        count = len(w.server.requests)
        check(c.run_once() == {"acme": "behind"} and len(w.server.requests) == count and c.reasons["acme"],
              f"{what}: nothing is sent, and it is behind")
        x.sealer.close()
    w.close()


def test_record_on_disk_first(tmp: Path) -> None:
    """The record is synced before the first object: a power cut must not take back
    a record that something was sent under."""
    w = World(tmp)
    w.seal()
    order: list[str] = []
    real = os.fsync

    def fsync(fd: int) -> None:
        order.append(os.readlink(f"/proc/self/fd/{fd}") if os.path.isdir("/proc/self/fd") else "tail.sig")
        real(fd)

    class Recorder:
        def put(self, name: str, body: bytes) -> None:
            order.append("put")

    with mock.patch.object(cr.os, "fsync", fsync):
        w.courier(Recorder()).run_once()
    check("put" in order and any(o.endswith("tail.sig") for o in order[:order.index("put")]), f"sync, then put: {order[:3]}")

    def broken(fd: int) -> None:
        raise OSError(5, "I/O error")

    w.seal()
    with mock.patch.object(cr.os, "fsync", broken):
        c = w.courier(Recorder())
        del order[:]
        check(c.run_once() == {"acme": "behind"} and not order, "a record that cannot be synced: nothing is sent")
    w.close()


def test_bad_lines(tmp: Path) -> None:
    """A line that WS-10 did not sign, or that does not follow, is left out; the others go."""
    w = World(tmp)
    for _ in range(6):
        w.seal()
    lines = w.lines()
    names = w.names()
    other = W.Ed25519Signer.generate()
    rec = json.loads(lines[2])
    forged = {**rec, "sig": other.sign(rec["body"].encode()).hex()}
    lines[2] = json.dumps(forged, sort_keys=True, separators=(",", ":")).encode()
    path = w.dir() / "checkpoints.jsonl"
    path.write_bytes(b"\n".join(lines) + b"\n")
    c = w.courier()
    check(c.run_once() == {"acme": "behind"} and "line" in c.reasons["acme"], f"behind, and it says why: {c.reasons}")
    check(set(w.server.objects) == {names[0], names[1], names[4], names[5]},
          "the forged line and the one that names it as its predecessor stay here")
    asked, verified = len(w.server.requests), []
    c.verify = lambda *a: verified.append(a) or w.trusted.verify(*a)      # type: ignore[func-returns-value,assignment]
    check(c.run_once() == {"acme": "behind"} and len(w.server.requests) == asked and not c.more and len(verified) <= 4,
          "the next pass does not check them again and does not hurry")
    w.close()
    # a store that claims object lock, and a line of another tenant: WS-10 signs neither
    signer = W.Ed25519Signer.generate()
    trusted = TrustedKeys([signer.public_key])
    base = dict(tenant_id="acme", kind="regular", store="local", tree_size=1, root_hash="0" * 64, time_ms=T0,
                key_id=signer.key_id)
    for over, ok in (({}, True), ({"store": "object-lock"}, False), ({"tenant_id": "beta"}, False)):
        body = sealing.checkpoint_body(**{**base, **over})
        line = json.dumps({"body": body.decode(), "sig": signer.sign(body).hex()}).encode()
        try:
            cr.parse_line(line, "acme", trusted.verify)
            check(ok, f"{over} must be refused")
        except cr.BadLine:
            check(not ok, f"{over} is fine")
    for junk in (b"", b"{}", b"[]", b"[" * 60_000, b'{"body": 1, "sig": 2}', b"\xff"):
        try:
            cr.parse_line(junk, "acme", trusted.verify)
            check(False, f"{junk[:10]!r} must be refused")
        except cr.BadLine:
            pass


def test_repeated_line(tmp: Path) -> None:
    """A line that repeats an older one says nothing new: it is not sent twice, and
    not with another predecessor."""
    w = World(tmp)
    w.seal()
    w.seal()
    lines = w.lines()
    reader = seal_tiles.IndexReader(w.store, "acme")
    (w.dir() / "checkpoints.jsonl").write_bytes(b"\n".join([*lines, lines[1], lines[1]]) + b"\n")
    size = json.loads(json.loads(lines[1])["body"])["tree_size"]
    check([cr.Courier._repeats(reader, n, ln, size) for n, ln in enumerate([*lines, lines[1], lines[1]], 1)]
          == [False, False, True, True], "a repeated line is recognised")
    puts: list[str] = []
    found = seal_state.newest(seal_state.read_slots(w.dir()) or [], "acme", "local", w.trusted.verify)
    assert found is not None
    counted = found.record._replace(held=found.record.held._replace(checkpoints=4))
    with mock.patch.object(cr.seal_state, "newest", lambda *_a: found._replace(record=counted)), \
            mock.patch.object(cr.tail_record, "check", lambda *_a: None):
        c = w.courier(SimpleNamespace(put=lambda name, body: puts.append(name)))
        check(c.run_once() == {"acme": "ok"} and sorted(puts) == sorted(w.names()[:2]), f"four lines, two objects: {puts}")
    w.close()


def test_backlog(tmp: Path) -> None:
    """A long backlog does not hold up the newest line of another tenant."""
    w = World(tmp)
    for _ in range(9):
        w.seal(leaves=1)
    for _ in range(2):
        w.seal("beta", leaves=1)
    with mock.patch.object(cr, "MAX_PER_PASS", 3):
        c = w.courier()
        first = c.run_once()
        check(first == {"acme": "behind", "beta": "ok"} and c.more, f"three and the newest in one pass: {first}")
        check(w.server.arrived[:2] == [w.names()[-1], w.names("beta")[-1]], "every tenant's newest line goes first")
        w.seal(leaves=1)
        c.run_once()
        check(w.server.arrived[6] == w.names()[-1], "a line that came meanwhile goes before the rest of the backlog")
        for _ in range(3):
            last = c.run_once()
        check(last == {"acme": "ok", "beta": "ok"} and not c.more and len(w.server.objects) == 12, "and then all of it")
    w.close()


# --- 2. stopped at every call ---------------------------------------------------------

class Stop(BaseException):
    """The process ends here."""


def test_stopped_at_every_call(tmp: Path) -> None:
    server = S3Server()
    w = World(tmp, server)
    for _ in range(4):
        w.seal()
    old = w.tmp / "copy"
    shutil.copytree(w.store, old)
    want = w.names()
    for conflict in (False, True):
        for conditional in (True, False):
            k = 0
            while True:
                k += 1
                server.objects, server.arrived, server.conditional = {}, [], conditional
                shutil.rmtree(w.outside)
                w.outside.mkdir()
                names = want
                if conflict:                             # something is outside that the store does not have any more
                    w.seal()
                    w.courier().run_once()
                    names = [*want, w.names()[-1]]
                    w.put_back(old)
                left = [k]

                def step(real, left=left):
                    def call(*a, **kw):
                        left[0] -= 1
                        if left[0] == 0:
                            raise Stop
                        out = real(*a, **kw)
                        left[0] -= 1
                        if left[0] == 0:
                            raise Stop
                        return out
                    return call

                bucket = w.bucket()
                bucket.put = step(bucket.put)            # type: ignore[method-assign]
                stopped = False
                with mock.patch.object(cr.os, "replace", step(os.replace)), mock.patch.object(cr.os, "fsync", step(os.fsync)), \
                        logged():
                    try:
                        w.courier(bucket).run_once()
                    except Stop:
                        stopped = True
                with logged():
                    result = w.courier().run_once()
                where = f"conflict={conflict} conditional={conditional} stopped at call {k}"
                check(result == {"acme": "conflict" if conflict else "ok"}, f"{where}: {result}")
                check(sorted(server.objects) == sorted(names), f"{where}: nothing is missing, nothing else is there")
                check(all(len(set(v)) == 1 for v in server.objects.values()), f"{where}: nothing with other content")
                check(all(len(v) == 1 for v in server.objects.values()), f"{where}: nothing twice")
                if not stopped:
                    break
            check(k > 20, f"it was stopped at {k - 1} calls")
    w.close()


def test_other_content_under_a_name(tmp: Path) -> None:
    """Somebody with the courier's credentials was there first."""
    w = World(tmp)
    w.seal()
    name = w.names()[0]
    w.server.objects[name] = [b"{}"]
    with logged() as out:
        result = w.courier().run_once()
    check(result == {"acme": "ok"} and len(w.server.objects[name]) == 2 and w.server.objects[name][0] == b"{}",
          "the courier's object goes in next to it")
    check("other content" in out.getvalue(), "and an error says so")
    w.server.mode = "cut"
    shutil.rmtree(w.outside)
    w.outside.mkdir()
    check(w.courier().run_once() == {"acme": "behind"} and len(w.server.objects[name]) == 2,
          "an answer that breaks off is not other content")
    w.close()


# --- 3. conflicts -----------------------------------------------------------------------

def test_store_put_back(tmp: Path) -> None:
    w = World(tmp)
    w.seal()
    w.seal()
    old = w.tmp / "copy"
    shutil.copytree(w.store, old)
    w.seal()
    w.seal()
    c = w.courier()
    check(c.run_once() == {"acme": "ok"}, "ok before")
    first = {n: list(v) for n, v in w.server.objects.items()}
    w.put_back(old)
    with logged() as out:
        check(c.run_once() == {"acme": "conflict"}, "put back: conflict")
        check(c.run_once() == {"acme": "conflict"} and w.courier().run_once() == {"acme": "conflict"}, "and it stays")
    check(out.getvalue().count("CONFLICT") == 1, "said once")
    for _ in range(4):                                   # the other history goes on, past the size of the first
        w.seal(word="other-")
    check(w.courier().run_once() == {"acme": "conflict"}, "still a conflict")
    check(all(w.server.objects[n] == v for n, v in first.items()), "the first history is untouched")
    check(set(w.names()) <= set(w.server.objects) and len(w.server.objects) == 8, "the second one lies next to it")
    notes = list((w.outside / seal_tiles.tenant_dir_name("acme")).glob("conflict-*.json"))
    note = json.loads(notes[0].read_bytes())
    check(len(notes) == 1 and note["tenant_id"] == "acme" and "says more" in note["reason"]
          and json.loads(note["sent_under"].split(" ", 1)[1])["checkpoints"] == 4, f"the note keeps the signed record: {note}")
    notes[0].unlink()
    check(w.courier().run_once() == {"acme": "ok"}, "an operator who has looked removes the note")
    w.close()


def test_store_replaced(tmp: Path) -> None:
    """Another history that is longer: no number falls, only the leaves differ."""
    w = World(tmp)
    w.seal()
    old = w.tmp / "copy"
    shutil.copytree(w.store, old)
    w.seal()
    w.courier().run_once()
    w.put_back(old)
    for _ in range(3):
        w.seal(word="other-")
    c = w.courier()
    with logged():
        check(c.run_once() == {"acme": "conflict"}, "the leaves differ: conflict")
        check(set(w.names()) <= set(w.server.objects), "and everything is sent")
        # the whole log is gone, then the whole store
        w.sealer.close()
        shutil.rmtree(w.dir())
        for note in w.outside.glob("*/conflict-*"):
            note.unlink()
        check(w.courier().run_once() == {"acme": "conflict"}, "a log that is gone: conflict")
        for note in w.outside.glob("*/conflict-*"):
            note.unlink()
        shutil.rmtree(w.store)
        c = w.courier()
        check(c.run_once() == {"acme": "behind"} and "cannot be read" in c.reasons["acme"],
              "a store that cannot be read is no verdict")
        w.store.mkdir()
        check(w.courier().run_once() == {"acme": "conflict"}, "an empty store: conflict")
    w.server.close()


def test_damaged_nodes_are_no_conflict(tmp: Path) -> None:
    """`nodes.bin` is never synced: one damaged hash there must not accuse anybody."""
    w = World(tmp)
    w.seal(leaves=5)
    w.courier().run_once()
    w.seal(leaves=6)
    path = w.dir() / "nodes.bin"
    good = path.read_bytes()
    for i in range(0, len(good), 32):
        path.write_bytes(good[:i] + bytes(32) + good[i + 32:])
        with logged():
            result = w.courier(SimpleNamespace(put=lambda name, body: (_ for _ in ()).throw(storage.BucketError("no")))).run_once()
        check(result == {"acme": "behind"}, f"hash {i // 32} damaged: {result}")
    path.write_bytes(bytes(len(good)))
    count = len(w.server.objects)
    c = w.courier()
    check(c.run_once() == {"acme": "behind"} and len(w.server.objects) == count and "does not fit" in c.reasons["acme"],
          f"no proof, so the line waits: {c.reasons}")
    path.write_bytes(good)
    check(w.courier().run_once() == {"acme": "ok"}, "repaired: everything goes")
    leaves = w.dir() / "leaves.bin"
    data = leaves.read_bytes()
    w.seal()
    leaves.write_bytes(bytes(32) + data[32:] + leaves.read_bytes()[len(data):])
    path.unlink()
    with logged():
        check(w.courier().run_once() == {"acme": "conflict"}, "a changed leaf is one, also without nodes.bin")
    w.close()


def test_own_note(tmp: Path) -> None:
    """sent.json: damaged, of another key, or gone."""
    w = World(tmp)
    w.seal()
    w.seal()
    w.courier().run_once()
    path = w.outside / seal_tiles.tenant_dir_name("acme") / "sent.json"
    good = path.read_bytes()
    obj = json.loads(good)
    check(obj["lines"] == [[1, 2]] and SECRET not in good.decode(), f"what it holds: {sorted(obj)}")
    before = dict(w.server.objects)
    for what, data in (("empty", b""), ("not JSON", b"{"), ("nested", b"[" * 100_000),
                       ("another tenant", good.replace(b"acme", b"beta", 1)),
                       ("numbers", sealing.canonical_json({**obj, "lines": [[2, 1]]})),
                       ("text", sealing.canonical_json({**obj, "lines": [["1", "2"]]})),
                       ("no record", sealing.canonical_json({**obj, "sent_under": None})),
                       ("a torn record", sealing.canonical_json({**obj, "sent_under": obj["sent_under"][:-5]}))):
        path.write_bytes(data)
        with logged() as out:
            result = w.courier().run_once()
        check(result == {"acme": "conflict"} and "cannot be right" in out.getvalue(), f"{what}: it cannot tell any more: {result}")
        check(json.loads(path.read_bytes())["lines"] == [[1, 2]] and w.server.objects == before, f"{what}: nothing doubles")
        for note in path.parent.glob("conflict-*"):
            check(note.read_bytes() == data, f"{what}: the file is kept")
            note.unlink()
    # signed by a key that is not configured (any more): leave it alone
    path.write_bytes(good)
    c = cr.Courier(w.store, w.outside, w.bucket(), TrustedKeys([W.Ed25519Signer.generate().public_key]).verify, clock=lambda: T0)
    check(c.run_once() == {"acme": "behind"} and path.read_bytes() == good and "SEAL_TRUSTED_KEYS_FILE" in c.reasons["acme"],
          "an unknown key: behind, and the note stays as it is")
    path.unlink()
    check(w.courier().run_once() == {"acme": "ok"} and w.server.objects == before, "gone: sent again, nothing doubles")
    w.close()


# --- 4. outages --------------------------------------------------------------------------

def test_outage(tmp: Path) -> None:
    w = World(tmp)
    w.seal()
    w.seal("beta")
    free = socket.create_server(("127.0.0.1", 0))
    nobody = f"http://127.0.0.1:{free.getsockname()[1]}/seals"
    free.close()
    url = w.server.url
    for mode in ("down", "slow", "drip", "500", "503", "refuse", "redirect"):
        w.server.mode, w.server.url = mode, nobody if mode == "down" else url
        c = w.courier(w.bucket(timeout=0.3))
        before = files(w.store)
        w.server.requests.clear()
        started = time.monotonic()
        with logged() as out:
            results = [c.run_once() for _ in range(2)]
        took = time.monotonic() - started
        check(results == [{"acme": "behind", "beta": "behind"}] * 2 and c.failures == 2, f"{mode}: behind: {results}")
        check(took < 8, f"{mode}: it does not wait for long ({took:.1f} s)")
        if mode not in ("refuse", "redirect"):
            check(len(w.server.requests) <= 4, f"{mode}: one try a pass and tenant, not one for every line: {len(w.server.requests)}")
        check(files(w.store) == before, f"{mode}: the store did not change")
        check(c.reasons["acme"] and SECRET not in out.getvalue() + str(c.reasons) and KEY_ID not in out.getvalue() + str(c.reasons),
              f"{mode}: a reason without the server's text: {c.reasons}")
        check(not [p for m, p in w.server.requests if "elsewhere" in p], f"{mode}: a redirect is not followed")
        w.now[0] += 5_000
        w.seal()                                         # WS-10 does not notice
    check(c.behind_ms() >= 5_000, f"the age: {c.behind_ms()}")
    # a conflict shows during an outage, too: nothing is needed for it but the store
    w.server.mode, w.server.url = "ok", url
    c = w.courier()
    check(c.run_once() == {"acme": "ok", "beta": "ok"} and c.failures == 0 and c.behind_ms() == 0, "back: everything goes")
    check(set(w.server.objects) == set(w.names() + w.names("beta")), "and nothing is missing")
    old = w.tmp / "copy"
    shutil.copytree(w.store, old)
    w.seal()
    w.courier().run_once()
    w.put_back(old)
    w.server.mode = "500"
    with logged():
        check(w.courier().run_once()["acme"] == "conflict", "conflict during an outage")
    # the age survives a restart
    w.seal("beta")
    w.courier().run_once()
    w.now[0] += 7_000
    c = w.courier()
    c.run_once()
    check(c.behind_ms() >= 7_000, f"the age after a restart: {c.behind_ms()}")
    w.close()


def test_own_volume_full(tmp: Path) -> None:
    w = World(tmp)
    w.seal()
    w.seal()

    def full(*_a) -> None:
        raise OSError(28, "No space left on device")

    with mock.patch.object(cr, "write_file", full):
        c = w.courier()
        check(c.run_once() == {"acme": "behind"} and w.names()[-1] in w.server.objects, "the newest one is there all the same")
    check(w.courier().run_once() == {"acme": "ok"} and all(len(v) == 1 for v in w.server.objects.values()), "then the rest")
    w.close()


def test_while_ws10_writes(tmp: Path) -> None:
    """Both at once, in two threads: only `ok` and `behind`, and everything is there at the end."""
    w = World(tmp)
    w.seal()
    c, done = w.courier(), threading.Event()
    seen: set[str] = set()

    def look() -> None:
        while not done.is_set():
            seen.update(c.run_once().values())

    t = threading.Thread(target=look)
    with logged() as out:
        t.start()
        for i in range(60):
            w.seal(leaves=1 + i % 5)
        done.set()
        t.join()
        last = c.run_once()
    check(seen <= {"ok", "behind"} and last == {"acme": "ok"}, f"{seen} {last} {out.getvalue()[-500:]}")
    check(sorted(w.server.objects) == sorted(w.names()) and all(len(v) == 1 for v in w.server.objects.values()), "all, once")
    w.close()


# --- 5. the bucket's lock, and the service --------------------------------------------------

def test_lock_answers() -> None:
    server = S3Server()
    b = storage.S3Bucket(storage.parse_url(server.url), lambda: storage.Credentials(KEY_ID, SECRET))

    def error(code: str) -> bytes:
        return f"<Error><Code>{code}</Code><Message>{SECRET}</Message></Error>".encode()

    for what, answer, state in (
            ("locked", (200, DAY_LOCK), storage.ON),
            ("years", (200, DAY_LOCK.replace(b"<Days>400</Days>", b"<Years>2</Years>")), storage.ON),
            ("no default retention", (200, LOCK_ONLY), storage.OFF),
            ("zero days", (200, DAY_LOCK.replace(b"400", b"0")), storage.OFF),
            ("not enabled", (200, DAY_LOCK.replace(b"<ObjectLockEnabled>Enabled</ObjectLockEnabled>", b"")), storage.OFF),
            ("none", (404, error("ObjectLockConfigurationNotFoundError")), storage.OFF),
            ("may not ask", (403, error("AccessDenied")), storage.UNKNOWN),
            ("not known", (501, error("NotImplemented")), storage.UNKNOWN),
            ("something else", (200, b"<html>hello</html>"), storage.UNKNOWN),
            ("not XML", (200, b"ok"), storage.UNKNOWN),
            ("a DTD", (200, b'<!DOCTYPE x [<!ENTITY a "b">]>' + DAY_LOCK.split(b"?>", 1)[1]), storage.UNKNOWN)):
        server.lock_answer = answer
        lock = b.lock()
        check(lock.state == state and SECRET not in lock.detail, f"{what}: {lock}")
    server.lock_answer = (200, DAY_LOCK.replace(b"<Days>400</Days>", b"<Years>2</Years>"))
    check(b.lock().days == 730, "two years")
    for what, answer in (("no such bucket", (404, error("NoSuchBucket"))), ("a wrong key", (403, error("InvalidAccessKeyId"))),
                         ("a failure", (503, b""))):
        server.lock_answer = answer
        try:
            check(False, f"{what} is no answer: {b.lock()}")
        except storage.BucketError as exc:
            check(SECRET not in str(exc), f"{what}: {exc}")
    server.close()


def test_loop(tmp: Path) -> None:
    w = World(tmp)
    w.seal()
    error = b"<Error><Code>%s</Code></Error>"

    def loop() -> entry.Loop:
        b = w.bucket()
        return entry.Loop(w.courier(b), b)

    for answer in ((404, error % b"ObjectLockConfigurationNotFoundError"), (200, LOCK_ONLY)):
        w.server.lock_answer = answer
        lp, stop = loop(), threading.Event()
        with logged() as out:
            t = threading.Thread(target=lp.run, args=(stop,), daemon=True)
            t.start()
            t.join(5)
            ended = not t.is_alive()
            stop.set()                       # a loop that goes on ends here, not never
            t.join(15)
        check(ended and lp.refused and "object lock" in out.getvalue() and not w.server.objects,
              "no lock, or no default retention: it stops, and nothing was sent")
    w.server.lock_answer = (503, b"")
    empty = World(tmp, w.server)
    b = empty.bucket()
    lp = entry.Loop(empty.courier(b), b)
    with logged() as out:
        lp.step()
        lp.step()
    check(lp.state() == "behind" and lp.health_info()["outside"] == "behind" and out.getvalue().count("did not answer") == 1,
          f"no answer yet and no tenant either: not ok, and said once: {lp.health_info()} {out.getvalue()}")
    lp = loop()
    waits = [lp.step() for _ in range(3)]
    check(waits == [20, 40, 80] and not w.server.objects and lp.state() == "behind" and not lp.refused
          and "object lock" in lp.courier.reasons["acme"] and lp.health_info()["bucket_lock"] == "not asked yet",
          f"no answer: nothing is sent, it waits longer each time: {waits} {lp.courier.reasons}")
    w.server.lock_answer = (200, DAY_LOCK)
    with logged() as out:
        wait = lp.step()
    check(wait == 10 and len(w.server.objects) == 1 and lp.metrics()["bucket_lock_confirmed"] == 1
          and lp.metrics()["bucket_retention_days"] == 400 and "400 days in GOVERNANCE" in out.getvalue(), "then it goes")
    asked = len(w.server.requests)
    lp.step()
    check(len(w.server.requests) == asked, "it does not ask before every pass")
    # what is reported is never an old answer: asked again after a minute, unknown without a fresh one
    now = time.monotonic()
    with mock.patch.object(entry.time, "monotonic", lambda: now + 61):
        lp.step()
    check(len(w.server.requests) == asked + 1, "a minute later it asks again")
    with mock.patch.object(entry.time, "monotonic", lambda: now + 400):
        check(lp.health_info()["bucket_lock"] == "unknown" and lp.metrics()["bucket_lock_confirmed"] == 0
              and lp.metrics()["bucket_retention_days"] == 0, f"an old answer is not reported: {lp.health_info()} {lp.metrics()}")
    w.server.lock_answer, lp._ask_again = (503, b""), 0.0
    with logged() as out:
        lp.step()
        lp.step()
    check(lp.health_info()["bucket_lock"] == "unknown" and lp.metrics()["bucket_lock_confirmed"] == 0
          and out.getvalue().count("no longer says") == 1, f"no answer now: unknown at once, said once: {lp.health_info()}")
    w.server.lock_answer = (200, DAY_LOCK)
    lp.step()
    check(lp.health_info()["bucket_lock"] == "on" and lp.metrics()["bucket_lock_confirmed"] == 1, "it answers again")
    for answer, word, state in (((200, LOCK_ONLY), "NO LONGER", "off"), ((403, error % b"AccessDenied"), "NOT KNOWN", "unknown")):
        w.server.lock_answer, lp._ask_again = answer, 0.0
        w.seal()
        count = len(w.server.objects)
        with logged() as out:
            lp.step()
        check(word in out.getvalue() and lp.health_info()["bucket_lock"] == state and not lp.refused
              and lp.metrics()["bucket_lock_confirmed"] == 0 and len(w.server.objects) == count + 1,
              f"later {state}: it says so, and sending goes on")
    w.server.lock_answer = (200, DAY_LOCK.replace(b"400", b"30"))
    lp = loop()
    with logged() as out:
        lp.step()
    check("shorter than the 400 days" in out.getvalue(), "a short retention: a warning")
    # /health: an outage is not unhealthy, a stuck loop is
    w.server.mode = "500"
    w.seal()
    lp.step()
    check(lp.health() is None and lp.health_info()["outside"] == "behind" and lp.metrics()["tenants_behind"] == 1, "outage: 200")
    lp._alive_until = time.monotonic() - 1
    check(lp.health(), "a loop without a sign of life: 503")
    check("acme" not in json.dumps(lp.health_info()) + json.dumps(lp.metrics()), "no tenant names without a login")
    with mock.patch.object(lp.courier, "run_once", side_effect=RuntimeError("x")), logged() as out:
        t = threading.Thread(target=lp.run, args=(stop := threading.Event(),))
        t.start()
        time.sleep(0.2)
        check(t.is_alive() and "a pass failed" in out.getvalue() and lp.courier.failures >= 1, "an error does not end the loop")
        stop.set()
        t.join(5)
    w.close()


def test_newest_object(tmp: Path) -> None:
    """Once an hour: is the newest object of each tenant still there, as it was sent?"""
    w = World(tmp)
    clock = [1000.0]

    def checker(prefix: str = "") -> newest.Checker:
        """A new one is a restart."""
        return newest.Checker(w.outside, w.bucket(timeout=0.3), prefix=prefix, clock=lambda: w.now[0], now=lambda: clock[0])

    def tick(k: newest.Checker, later: float = 3600.0) -> str:
        """What it logs."""
        clock[0] += later
        with logged() as out:
            k.tick()
        check(SECRET not in out.getvalue() and KEY_ID not in out.getvalue(), "no secret")
        return out.getvalue()

    k = checker()
    check(tick(k) == "" and k.state() == "nothing sent" and not w.server.requests, "nothing sent: nothing to ask")
    w.seal()
    w.seal()
    w.seal("beta")
    c = w.courier()
    c.run_once()
    gone = w.names()[-1]
    note = w.outside / seal_tiles.tenant_dir_name("acme") / "newest-lost.json"
    noted = json.loads((note.parent / "sent.json").read_bytes())["newest"]
    check(noted == {"line": 2, "object": gone}, f"the newest one is noted, though the older one went after it: {noted}")
    k.tick(ask=False)
    check(k.state() == "not checked", "before the first check: not ok")
    w.server.requests.clear()
    tick(k, 0)
    check(k.state() == "ok" and k.counts()["ok"] == 2 and {m for m, _ in w.server.requests} == {"GET"}
          and sorted(p.removeprefix("/seals/") for _, p in w.server.requests) == sorted([gone, w.names("beta")[-1]]),
          f"there: only the newest one of each is asked for: {w.server.requests}")
    w.server.requests.clear()
    tick(k, 3599)
    check(not w.server.requests, "not before the hour is over")
    # an older one that is gone is not seen: that is what --outside is for
    old = w.server.objects.pop(w.names()[0])
    tick(k, 1)
    check(len(w.server.requests) == 2 and k.state() == "ok", "it says nothing about older ones")
    w.server.objects[w.names()[0]] = old

    # gone, other content: said once with tenant, object and what to do; nothing is sent
    good = w.server.objects[gone]
    for what, versions, words in (("missing", None, "NOT IN THE BUCKET"), ("different", [*good, b"{}"], "OTHER CONTENT")):
        if versions is None:
            del w.server.objects[gone]
        else:
            w.server.objects[gone] = versions
        w.server.arrived.clear()
        said = tick(k)
        line: dict = next((json.loads(x) for x in said.splitlines() if words in x), {})
        check(k.state() == what and k.counts() == {"missing": 0, "different": 0, "not checked": 0, "ok": 1, what: 1},
              f"{what}: {k.counts()}")
        check(line.get("tenant") == "acme" and line.get("object", "").endswith(gone) and line.get("level") == "error"
              and "If the storage loses objects" in line["msg"], f"{what}: {said}")
        check(tick(k) == "" and k.state() == what, f"{what}: said once, and it stays")
        # a restart, and no answer: neither ends it
        k = checker("some/prefix")
        with logged() as out:
            k.tick(ask=False)
        check(k.state() == what and words in out.getvalue() and f'"some/prefix/{gone}"' in out.getvalue(),
              f"{what}: after a restart")
        for mode in ("500", "refuse", "slow"):
            w.server.mode = mode
            tick(k)
            check(k.state() == what and k.counts()["not checked"] == 1,
                  f"{what}, then {mode}: it stays, the other tenant is not known")
        w.server.mode = "ok"
        # newer checkpoints do not bring it back
        w.seal()
        c.run_once()
        check(c.states["acme"] == "ok" and gone not in w.server.arrived, "the courier goes on and sends it not again")
        tick(k)
        check(k.state() == what and note.is_file(), f"{what}: the next checkpoint does not hide it")
        w.server.objects[gone] = good
        said = tick(k)
        check(k.state() == "ok" and "is there again" in said and not note.exists(), f"{what}: found again: {said}")
        check(checker().state() == "nothing sent", "a new one knows nothing before it has read")
        gone = w.names()[-1]
        good = w.server.objects[gone]
    # sent.json that cannot be read for a moment does not end a finding
    del w.server.objects[gone]
    tick(k)
    with mock.patch.object(Path, "read_bytes", side_effect=PermissionError(13, "x")), logged():
        k.tick()
    check(k.state() == "missing", "a file that cannot be read is no good news")
    # the documented way back: empty the volume, start again
    shutil.rmtree(note.parent)
    w.server.arrived.clear()
    c = w.courier()
    c.run_once()
    k = checker()
    tick(k, 0)
    check(w.server.arrived == [gone] and k.state() == "ok", f"offered again, only the lost one was missing: {w.server.arrived}")

    # no answer is no verdict
    k = checker()
    del w.server.objects[gone]
    for mode in ("500", "503", "refuse", "redirect", "slow", "drip"):
        k = checker()
        w.server.mode = mode
        w.server.requests.clear()
        said = tick(k)
        check(k.state() == "not checked" and k.counts()["not checked"] == 2 and "NOT CHECKED" in said and "NOT IN" not in said
              and not note.exists(), f"{mode}: {k.counts()} {said}")
        check(len(w.server.requests) == 2, f"{mode}: one question for each: {w.server.requests}")
        check("NOT CHECKED" not in tick(k, 1), f"{mode}: said once")
    w.server.mode, w.server.may_list = "ok", False
    said = tick(k)
    check(k.counts() == {"missing": 0, "different": 0, "not checked": 1, "ok": 1} and "s3:ListBucket" in said,
          f"without the right to list, S3 does not say that it is gone: {k.counts()} {said}")
    w.server.may_list = True
    tick(k, 299)
    check(k.counts()["not checked"] == 1, "it waits a little before it asks again")
    tick(k, 1)
    check(k.state() == "missing", "five minutes later, not an hour")
    w.server.objects[gone] = good
    w.server.mode = "ok"
    tick(k)
    w.server.mode = "cut"
    tick(k)
    check(k.state() == "not checked", "a cut answer is not other content")
    w.server.mode = "ok"
    tick(k)
    for answer in ((404, b"<html>not here</html>"), (404, b""), (301, b"")):
        with mock.patch.object(k.bucket, "_call", lambda *_a, _answer=answer, **_k: _answer):
            tick(k)
        check(k.state() == "not checked", f"{answer}: not the storage's word that it is gone")
    with mock.patch.object(k.bucket, "_call", lambda *_a, **_k: (404, b"<Error><Code>NoSuchBucket</Code></Error>")):
        tick(k)
    check(k.state() == "missing", "no bucket, no object")
    tick(k)
    check(k.state() == "ok", "and back")
    clock[0] += 2 * 3600 + 301
    check(k.state() == "not checked", "an old answer is not the present one, also if the thread hangs")
    # a store that was replaced: the finding about the first history stays
    del w.server.objects[gone]
    tick(k)
    w.sealer.close()
    shutil.rmtree(w.store)
    w.sealer = w.open()
    w.seal(word="other-")
    with logged():
        w.courier().run_once()
    tick(k)
    check(k.counts()["missing"] == 1 and json.loads(note.read_bytes())["object"] == gone, "a conflict does not hide it")
    check(not w.server.bad, f"every request is as S3 wants it: {w.server.bad[:3]}")
    w.close()


def test_unreadable_note_about_a_lost_object(tmp: Path) -> None:
    """After a restart it is a finding that nobody can read, not none. Only an operator ends that."""
    w = World(tmp)
    w.seal()
    w.seal("beta")
    w.courier().run_once()
    clock = [0.0]

    def restart() -> tuple[newest.Checker, str]:
        k = newest.Checker(w.outside, w.bucket(), clock=lambda: T0, now=lambda: clock[0])
        with logged() as out:
            k.tick()
            k.tick()
        return k, out.getvalue()

    del w.server.objects[w.names()[-1]]
    restart()
    note = w.outside / seal_tiles.tenant_dir_name("acme") / "newest-lost.json"
    good = note.read_bytes()
    w.seal()
    w.courier().run_once()                                 # a newer object, and that one is there
    obj = json.loads(good)
    for what, data in (("empty", b""), ("cut", good[:-9]), ("a list", b"[]"), ("nested", b"[" * 100_000), ("not text", b"\xff"),
                       ("another state", sealing.canonical_json({**obj, "what": "ok"})),
                       ("another object", sealing.canonical_json({**obj, "object": w.names("beta")[-1]})),
                       ("another tenant", sealing.canonical_json({**obj, "tenant_id": "beta"})),
                       ("no tenant", sealing.canonical_json({**obj, "tenant_id": 7}))):
        note.write_bytes(data)
        k, said = restart()
        check(k.state() == "not checked" and k.counts()["not checked"] == 1 and k.counts()["ok"] == 1, f"{what}: {k.counts()}")
        check(said.count("cannot be read") == 1 and note.parent.name in said and "operator" in said, f"{what}: said once, why: {said}")
        clock[0] += 3600
        with logged():
            k.tick()
        check(k.state() == "not checked" and note.read_bytes() == data, f"{what}: it stays, and so does the file")
    # the newest one is lost as well: that is shown, and the file still waits for the operator
    newer = w.server.objects.pop(w.names()[-1])
    clock[0] += 3600
    with logged():
        k.tick()
    check(k.state() == "missing" and note.read_bytes() == data, "a finding that is known comes first")
    w.server.objects[w.names()[-1]] = newer
    clock[0] += 3600
    with logged():
        k.tick()
    check(k.state() == "not checked" and note.read_bytes() == data, "and when it is there again, the other one is still open")
    # sent.json is gone, too: still not in order
    sent = (note.parent / "sent.json").read_bytes()
    (note.parent / "sent.json").unlink()
    k, _ = restart()
    check(k.counts()["not checked"] == 1, f"without sent.json: {k.counts()}")
    (note.parent / "sent.json").write_bytes(sent)
    # only for a moment unreadable: then the finding is known again
    note.write_bytes(good)
    with mock.patch.object(Path, "read_bytes", side_effect=PermissionError(13, "x")), logged():
        k = newest.Checker(w.outside, w.bucket(), clock=lambda: T0, now=lambda: clock[0])
        k.tick()
    check(k.state() == "not checked", "no right to read it")
    with logged():
        k.tick()
    check(k.state() == "missing", "readable again")
    # the operator has looked, and takes it away
    note.write_bytes(b"{")
    k, _ = restart()
    note.unlink()
    with logged():
        k.tick()
    check(k.state() == "ok", "settled")
    w.close()


def test_newest_one_object_fails(tmp: Path) -> None:
    """5xx for one object is not an outage: the others are asked, wherever it stands in
    the row. An outage costs three questions, not one for each tenant."""
    w = World(tmp)
    tenants = [f"t{i}" for i in range(8)]
    for t in tenants:
        w.seal(t, leaves=1)
    w.courier().run_once()
    clock = [0.0]
    names = {t: w.names(t)[-1] for t in tenants}
    row = sorted(names.values())
    kept = dict(w.server.objects)

    def fresh() -> newest.Checker:
        for note in w.outside.glob("*/newest-lost.json"):
            note.unlink()
        w.server.objects = dict(kept)
        return newest.Checker(w.outside, w.bucket(), clock=lambda: T0, now=lambda: clock[0])

    with logged():
        for i, bad in enumerate(row):
            k = fresh()
            w.server.broken = {bad}
            gone = row[(i + 3) % 8]
            del w.server.objects[gone]
            k.tick()
            check(k.counts() == {"missing": 1, "different": 0, "not checked": 1, "ok": 6}, f"number {i} fails: {k.counts()}")
        # more bad ones than a round tries: the others are asked in the next ones
        k = fresh()
        w.server.broken = set(row[:5])
        del w.server.objects[row[-1]]
        w.server.requests.clear()
        k.tick()
        check(len(w.server.requests) == 3 and k.counts()["not checked"] == 8, f"three in a row: taken as down: {k.counts()}")
        k.tick()
        check(len(w.server.requests) == 3, "then it waits")
        clock[0] += 300
        k.tick()
        check(k.counts() == {"missing": 1, "different": 0, "not checked": 5, "ok": 2}, f"five minutes later the others: {k.counts()}")
        # an outage of everything
        w.server.broken = set()
        clock[0] += 3600
        k = fresh()
        k.tick()
        check(k.state() == "ok", "all there")
        w.server.mode = "503"
        w.server.requests.clear()
        clock[0] += 3600
        k.tick()
        check(len(w.server.requests) == 3 and k.counts()["not checked"] == 8, f"down: {len(w.server.requests)} {k.counts()}")
    w.close()


def test_sending_one_object_fails(tmp: Path) -> None:
    """The same for sending: one object that the storage fails on, old or new, holds up its
    own tenant only."""
    w = World(tmp)
    tenants = [f"t{i}" for i in range(6)]
    for t in tenants:
        for _ in range(3):
            w.seal(t, leaves=1)
    every = {t: w.names(t) for t in tenants}
    for which in (0, 2):                                   # an old one, and the newest
        for bad in tenants:
            shutil.rmtree(w.outside)
            w.outside.mkdir()
            w.server.objects.clear()
            w.server.broken = {every[bad][which]}
            c = w.courier()
            with logged():
                states = c.run_once()
            check(states == {t: "behind" if t == bad else "ok" for t in tenants}, f"{bad}, line {which + 1}: {states}")
    # more bad ones than a pass tries: the others have their turn in the next pass
    shutil.rmtree(w.outside)
    w.outside.mkdir()
    w.server.objects.clear()
    w.server.broken = {every[t][2] for t in tenants[:4]}
    c = w.courier()
    with logged():
        w.server.requests.clear()
        c.run_once()
        tried = {p.removeprefix("/seals/") for _, p in w.server.requests} & w.server.broken
        check(len(tried) == 3, f"it gives up after three in a row: {len(tried)}")
        c.run_once()
        states = c.run_once()
    check(states["t4"] == states["t5"] == "ok", f"{states}")
    # a backlog of the others goes on at once; the loop looks again within a minute as long as the storage answers
    shutil.rmtree(w.outside)
    w.outside.mkdir()
    w.server.objects.clear()
    w.server.broken = {every["t0"][0]}
    b = w.bucket()
    lp = entry.Loop(w.courier(b), b)
    with mock.patch.object(cr, "MAX_PER_PASS", 1), logged():
        waits = [lp.step() for _ in range(6)]
    check(waits[0] == 0 and 0 < waits[-1] <= 60 and max(waits) <= 60, f"{waits}")
    with logged():
        for _ in range(6):
            last = lp.step()
    check(last == 60 and lp.courier.failures > 6, f"never more than a minute: {last}")
    # no answer about the lock and a backlog: it waits, it does not run in circles
    w.server.lock_answer = (503, b"")
    lp = entry.Loop(w.courier(b), b)
    with logged():
        waits = [lp.step() for _ in range(3)]
    check(waits == [20, 40, 80], f"waits: {waits}")
    w.close()


def test_backlog_on_a_slow_storage(tmp: Path) -> None:
    """The backlog of one tenant ends after 30 s, not after 200 lines."""
    w = World(tmp)
    for _ in range(12):
        w.seal(leaves=1)
    w.seal("beta", leaves=1)
    w.seal("beta", leaves=1)
    clock = [0.0]
    b = w.bucket()

    def slow(seconds: float) -> SimpleNamespace:
        def put(name: str, body: bytes) -> None:
            clock[0] += seconds
            b.put(name, body)
        return SimpleNamespace(put=put)

    c = w.courier(slow(10.0))
    c.now = lambda: clock[0]
    first = c.run_once()
    check(first == {"acme": "behind", "beta": "ok"} and c.more and clock[0] == 60, f"3 of 11, then the other: {first} {clock}")
    check(w.server.arrived == [w.names()[-1], w.names("beta")[-1], *w.names()[:3], w.names("beta")[0]], "in this order")
    passes = 1
    while c.more and passes < 20:
        c.run_once()
        passes += 1
    check(passes == 4 and c.states == {"acme": "ok", "beta": "ok"} and set(w.names()) <= set(w.server.objects), f"the rest: {passes}")
    # slower than the limit for a single one: still one in each pass
    shutil.rmtree(w.outside)
    w.outside.mkdir()
    w.server.objects.clear()
    c = w.courier(slow(100.0))
    c.now = lambda: clock[0]
    c.run_once()
    c.run_once()
    check(sum(n in w.server.objects for n in w.names()) == 3, "the newest, then one a pass")
    w.close()


def test_newest_object_in_the_service(tmp: Path) -> None:
    """/health and /metrics, the setting, and that a check holds up nothing."""
    w = World(tmp)
    w.seal()
    b = w.bucket()
    k = newest.Checker(w.outside, b, clock=lambda: w.now[0])
    lp = entry.Loop(w.courier(b), b, k)

    def shown() -> tuple:
        m = lp.metrics()
        return (lp.state(), lp.health_info()["newest_object"], m["newest_there"], m["newest_missing"], m["newest_different"],
                m["newest_not_checked"])

    lp.step()
    k.tick(ask=False)
    check(shown() == ("not checked", "not checked", 0, 0, 0, 1), f"sent, not checked yet: {shown()}")
    k.tick()
    check(shown() == ("ok", "ok", 1, 0, 0, 0) and lp.metrics()["newest_check_interval_s"] == 3600, f"there: {shown()}")
    name = w.names()[-1]
    for versions, want in (([b"x"], ("different", "different", 0, 0, 1, 0)), (None, ("missing", "missing", 0, 1, 0, 0))):
        w.server.objects.pop(name)
        if versions:
            w.server.objects[name] = versions
        next(iter(k._logs.values())).due = 0.0
        k.tick()
        check(shown() == want and lp.health() is None, f"{want[0]}: {shown()}")
    check("acme" not in json.dumps(lp.health_info()) + json.dumps(lp.metrics()), "no tenant names")
    lp.courier.states["acme"] = "conflict"
    check(lp.state() == "conflict" and lp.health_info()["newest_object"] == "missing", "a conflict comes first, both are shown")
    lp.checker = None
    lp.courier.states["acme"] = "ok"
    check(shown() == ("ok", "off", 0, 0, 0, 0) and lp.metrics()["newest_check_interval_s"] == 0, f"switched off: {shown()}")
    for text, value in (("", 3600), (" ", 3600), ("0", 0), ("10", 10), ("604800", 604800)):
        check(entry.check_interval(text) == value, f"{text!r}")
    for text in ("9", "-1", "1h", "3600.0", "604801", "9" * 5000, "\u0663\u0663"):
        try:
            entry.check_interval(text)
            check(False, f"{text[:10]!r} must be refused")
        except entry.StartupRefused:
            pass
    # a check that hangs does not hold up a delivery
    asked, go = threading.Event(), threading.Event()

    def hangs(_name: str, _sha: str) -> str:
        asked.set()
        go.wait(20)
        return "ok"

    stop = threading.Event()
    k = newest.Checker(w.outside, SimpleNamespace(look=hangs), clock=lambda: w.now[0])
    t = threading.Thread(target=k.run, args=(stop, lambda: True), daemon=True)
    t.start()
    check(asked.wait(5), "it asks")
    w.seal()
    count = len(w.server.arrived)
    check(w.courier().run_once() == {"acme": "ok"} and len(w.server.arrived) == count + 1 and t.is_alive(), "delivered meanwhile")
    stop.set()
    go.set()
    t.join(5)
    check(not t.is_alive(), "it stops when it is told to")
    # nothing is asked before the bucket has answered the question about its lock; an error does not end the thread
    asked.clear()
    stop = threading.Event()
    with mock.patch.object(newest, "TICK_S", 0.01), logged() as out:
        t = threading.Thread(target=k.run, args=(stop, lambda: False), daemon=True)
        t.start()
        time.sleep(0.1)
        check(not asked.is_set(), "not yet")
        with mock.patch.object(k, "tick", side_effect=RuntimeError("x")):
            time.sleep(0.1)
        check(t.is_alive() and "check of the newest objects failed" in out.getvalue(), "an error does not end it")
        stop.set()
        t.join(5)
    w.close()


def _certificate(tmp: Path) -> tuple[Path, Path]:
    import datetime
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "courier test")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), False)
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), True).sign(key, hashes.SHA256()))
    cert_file, key_file = tmp / "server.pem", tmp / "server.key"
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                           serialization.NoEncryption()))
    return cert_file, key_file


def test_service(tmp: Path) -> None:
    """main.py as a process, over https, in the prod profile."""
    cert, key = _certificate(tmp)
    w = World(tmp, S3Server((cert, key)))
    w.seal()
    w.seal()
    conf = tmp / "conf"
    conf.mkdir()
    creds, keys = conf / "credentials", conf / "trusted-keys"
    creds.write_text(f"[default]\naws_access_key_id={KEY_ID}\naws_secret_access_key={SECRET}\n")
    creds.chmod(0o440)
    keys.write_text(f"# the deployment's key\n{w.signer.public_key.hex()}\n")
    drop = ("REDIS", "OPENSEARCH", "SEAL_", "FENGARDE_", "BUS_")
    base = {k: v for k, v in os.environ.items() if not k.startswith(drop)} | {
        "FENGARDE_PROFILE": "prod", "FENGARDE_SEAL_OBJECT_URL": w.server.url, "PYTHONUNBUFFERED": "1",
        "FENGARDE_SEAL_OBJECT_CREDENTIALS_FILE": str(creds), "FENGARDE_SEAL_OBJECT_CA_FILE": str(cert),
        "SEAL_TRUSTED_KEYS_FILE": str(keys), "SEAL_STORE_DIR": str(w.store), "SEAL_OUTSIDE_DIR": str(w.outside), "PORT": "0"}
    everything = ""

    def run(**over: str) -> tuple[int, str]:
        """(exit code, output); -1 if it runs instead of refusing."""
        nonlocal everything
        p = subprocess.Popen([sys.executable, str(HERE / "main.py")], env={**base, **over}, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)
        try:
            text, code = p.communicate(timeout=20)[0], p.returncode
        except subprocess.TimeoutExpired:
            p.kill()
            text, code = p.communicate()[0], -1
        everything += text
        return code, text

    readable = conf / "readable"
    readable.write_text(creds.read_text())
    readable.chmod(0o444)
    junk = conf / "junk"
    junk.write_text(SECRET)
    empty = conf / "empty"
    empty.write_text("# nothing\n")
    cases = [
        ("http in prod", 1, "https", {"FENGARDE_SEAL_OBJECT_URL": w.server.url.replace("https", "http")}),
        ("no address", 1, "FENGARDE_SEAL_OBJECT_URL", {"FENGARDE_SEAL_OBJECT_URL": ""}),
        ("OpenSearch access", 1, "OPENSEARCH_URL", {"OPENSEARCH_URL": "x"}),
        ("Redis access", 1, "REDIS_PASSWORD", {"REDIS_PASSWORD": "x"}),
        ("the signing key", 1, "SEAL_KEY_FILE", {"SEAL_KEY_FILE": "/x"}),
        ("no credentials file", 1, "credentials", {"FENGARDE_SEAL_OBJECT_CREDENTIALS_FILE": str(conf / "none")}),
        ("a mistyped profile", 1, "FENGARDE_PROFILE", {"FENGARDE_PROFILE": "production"}),
        ("a key file with something else in it", 2, "line 1", {"SEAL_TRUSTED_KEYS_FILE": str(junk)}),
        ("no public key", 2, "no public key", {"SEAL_TRUSTED_KEYS_FILE": str(empty)}),
        ("no key file", 2, "cannot be read", {"SEAL_TRUSTED_KEYS_FILE": str(conf / "none")}),
        ("no volume of its own", 2, "SEAL_OUTSIDE_DIR", {"SEAL_OUTSIDE_DIR": str(conf / "none")}),
        ("a check interval that is none", 2, "FENGARDE_SEAL_OBJECT_CHECK_S", {"FENGARDE_SEAL_OBJECT_CHECK_S": "1h"}),
        ("an unusable CA file", 2, "CA_FILE", {"FENGARDE_SEAL_OBJECT_CA_FILE": str(junk)}),
        ("credentials that are none", 2, "[default]", {"FENGARDE_SEAL_OBJECT_CREDENTIALS_FILE": str(junk), "FENGARDE_PROFILE": ""}),
    ]
    if os.name != "nt":
        cases.append(("credentials for everybody", 1, "everybody", {"FENGARDE_SEAL_OBJECT_CREDENTIALS_FILE": str(readable)}))
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(4) as pool:
        for (what, code, word, _), (got, text) in zip(cases, pool.map(lambda c: run(**c[3]), cases)):
            check(got == code and word in text, f"{what}: exit {got}, wanted {code} with {word!r}: {text[-300:]}")
    check(not w.server.requests, "none of these sent anything")
    w.server.lock_answer = (404, b"<Error><Code>ObjectLockConfigurationNotFoundError</Code></Error>")
    code, text = run()
    check(code == 2 and "object lock" in text and not w.server.objects, f"a bucket without object lock: exit {code}")
    w.server.lock_answer = (200, DAY_LOCK)

    # and once as it should be
    p = subprocess.Popen([sys.executable, str(HERE / "main.py")], env=base, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         text=True)
    lines: list[str] = []
    assert p.stdout is not None
    reader = threading.Thread(target=lambda: lines.extend(p.stdout), daemon=True)      # type: ignore[arg-type]
    reader.start()
    until = time.monotonic() + 30
    port = None
    while time.monotonic() < until and (len(w.server.objects) < 2 or port is None):
        port = next((json.loads(ln)["health_port"] for ln in list(lines) if '"serving"' in ln), None)
        time.sleep(0.05)
    check(port and sorted(w.server.objects) == sorted(w.names()), f"both checkpoints arrive over https: {lines[-5:]}")
    if port:
        for path, words in (("/health", ('"outside": "ok"', '"bucket_lock": "on"', '"newest_object": "ok"')),
                            ("/metrics", ('"objects_sent": 2', '"bucket_lock_confirmed": 1')), ("/metrics/prom", ("objects_sent",))):
            text = ""
            while time.monotonic() < until and not all(x in text for x in words):
                with urllib.request.urlopen(f"http://127.0.0.1:{port}{path}", timeout=5) as r:
                    text = r.read().decode()
                time.sleep(0.05)
            check(all(x in text for x in words) and "acme" not in text, f"{path}: {text[:300]}")
            everything += text
    code, text = run()
    check(code == 2 and "another courier uses" in text, f"a second one on the same volume: exit {code} {text[-200:]}")
    p.terminate()
    check(p.wait(30) == 0, f"it stops when it is told to: {p.returncode}")
    check((w.outside / ".lock").is_file(), "the file that the hardened profile's volume guard looks for")
    reader.join(5)
    everything += "".join(lines)
    check("courier started" in everything and w.signer.key_id in everything, "it says which keys it trusts")
    for word in (SECRET, KEY_ID, "AWS4-HMAC", "Signature="):
        check(word not in everything, f"{word[:12]} is in the output")
    # an unknown CA is refused
    b = storage.S3Bucket(storage.parse_url(w.server.url), lambda: storage.Credentials(KEY_ID, SECRET))
    try:
        b.put("x", b"y")
        check(False, "a certificate that nobody vouches for must be refused")
    except storage.BucketError as exc:
        check(exc.down and "SSLCertVerificationError" in str(exc), f"{exc}")
    w.close()


def test_needs_no_bus_client() -> None:
    """The image has no redis client and nothing of the other services."""
    code = ("import sys\nclass No:\n def find_spec(self, name, path=None, target=None):\n"
            "  if name.split('.')[0] in ('redis', 'opensearchpy', 'yaml'): raise ImportError(name)\n"
            "sys.meta_path.insert(0, No())\nsys.argv=['main.py']\nimport main\n"
            "from shared.prodcheck import prod_or_die\nfrom shared.runner import serve\n"
            "bad = sorted(m for m in sys.modules if m in ('log_store', 'sealer', 'ed25519_signer', 'redis'))\nprint('OK', bad)\n")
    p = subprocess.run([sys.executable, "-c", code], cwd=HERE, env={**os.environ, "PYTHONPATH": f"{HERE}{os.pathsep}{SERVICES}"},
                       capture_output=True, text=True, timeout=60, check=False)
    check(p.stdout.strip() == "OK []", f"{p.stdout} {p.stderr[-300:]}")
    sources = [p.read_text(encoding="utf-8") for p in (HERE / "main.py", HERE / "courier.py", HERE / "bucket.py", HERE / "newest.py")]
    check(not any("Ed25519PrivateKey" in s or ".sign(" in s for s in sources), "nothing here signs a checkpoint")


def main() -> int:
    assert importlib.util.find_spec("cryptography"), "needs cryptography, like WS-10's tests"
    root = Path(tempfile.mkdtemp(prefix="ws10-courier-"))
    only = sys.argv[1:]
    try:
        for name, fn in list(globals().items()):
            if name.startswith("test_") and callable(fn) and (not only or name in only):
                tmp = root / name
                tmp.mkdir()
                quiet = logged() if name not in only else contextlib.nullcontext()
                started = time.monotonic()
                before = len(FAILS)
                try:
                    with quiet:
                        fn(*([tmp] if fn.__code__.co_argcount else []))
                except Exception:  # noqa: BLE001 -- the other tests still run, and the report names this one
                    FAILS.append("it ends with " + traceback.format_exc()[-600:])
                FAILS[before:] = [f"{name}: {f}" for f in FAILS[before:]]
                if only:
                    print(f"{name}: {time.monotonic() - started:.1f} s")
    finally:
        shutil.rmtree(root, ignore_errors=True)
    if FAILS:
        print(f"[FAIL] ws10 courier: {len(FAILS)} failure(s)")
        for f in FAILS[:40]:
            print("  -", f[:700])
        return 1
    print("[OK] ws10 courier: every counted checkpoint goes to the bucket once, newest first; stopped at every call nothing is "
          "missing or doubled; conflict, outages, the bucket's lock and a lost newest object are shown; no secret in any output")
    return 0


if __name__ == "__main__":
    sys.exit(main())
