"""WS-10 courier: the storage with object lock (ADR-013 Amendment 4, step 4).

`S3Bucket` speaks the part of the S3 API that the courier needs, with the
standard library only: put an object, read one back, and ask which object lock
the bucket has. Requests are signed with AWS Signature Version 4.

- **The bucket protects the data, not this sender.** No request sets a lock or a
  retention of its own: the bucket's own default retention does (B4 of the
  amendment), so credentials that can only write and read are enough.
  :meth:`S3Bucket.lock` asks the bucket whether it has one.
- **One name, one content.** A put asks for "only if nothing has this name yet"
  (`If-None-Match: *`). If something is there, it is read and compared: the same
  bytes are a success, so sending again after a crash adds nothing. If other
  bytes lie under the name, this courier did not write them (the name holds the
  hash of the bytes). Then its own
  object goes in as a second version next to them, and an error is logged.
- **Secrets stay out of every message.** An error names the HTTP status and the
  server's short error code, never its text: S3 answers a wrong signature with
  the key id and the string that was signed.

What a product really does with these requests is [UNVERIFIED] until it was
tried. MinIO was, once; `INTERFACE.md` ("The live run") says what was seen.
"""
from __future__ import annotations

import base64
import configparser
import hashlib
import hmac
import http.client
import re
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Callable, NamedTuple, Protocol

from shared.log import get_logger
from shared.outbound_http import _NoRedirectHandler

TIMEOUT_S = 30.0                 # for each wait on the server, and for reading a whole answer
MAX_ANSWER = 256 * 1024          # more is not read
DEFAULT_REGION = "us-east-1"
_SAFE_PATH = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*(/[A-Za-z0-9][A-Za-z0-9._-]*)*")
_CODE = re.compile(rb"<Code>([A-Za-z0-9]{1,64})</Code>")

_log = get_logger("ws10-courier")


class BucketError(Exception):
    """An object did not get there, or the bucket did not answer a question. The
    text is fit for a log. `down`: no answer, or one that says the server itself has a
    problem (5xx, 429). Perhaps only with this object, so the caller counts them."""

    def __init__(self, reason: str, *, down: bool = False):
        super().__init__(reason)
        self.down = down


class Bucket(Protocol):
    """Where the courier puts checkpoints."""

    def put(self, name: str, body: bytes) -> None:
        """After it returns, an object with this name and exactly these bytes is
        there. BucketError otherwise, or if that is not known."""
        ...


class Lock(NamedTuple):
    """What the bucket says about its object lock."""

    state: str                   # ON, OFF or UNKNOWN
    detail: str
    days: int = 0                # the default retention, only with ON


ON, OFF, UNKNOWN = "on", "off", "unknown"
THERE, MISSING, DIFFERENT = "ok", "missing", "different"      # what `look` finds


class Credentials(NamedTuple):
    access_key: str
    secret_key: str
    token: str = ""
    region: str = DEFAULT_REGION

    def __repr__(self) -> str:   # never the secret, whoever prints this
        return "Credentials(...)"


def read_credentials(path: Path) -> Credentials:
    """The usual AWS credentials file: section `[default]` with `aws_access_key_id`,
    `aws_secret_access_key`, and optionally `aws_session_token` and `region`.
    ValueError says what is wrong and quotes nothing from the file."""
    parser = configparser.ConfigParser(interpolation=None)
    try:
        parser.read_string(Path(path).read_text(encoding="utf-8"))
        section = dict(parser["default"])
    except OSError as exc:
        raise ValueError(f"the credentials file {path} cannot be read ({type(exc).__name__})") from None
    except (configparser.Error, KeyError, UnicodeDecodeError):
        raise ValueError(f"{path} is not a credentials file with a [default] section") from None
    creds = Credentials(section.get("aws_access_key_id", "").strip(), section.get("aws_secret_access_key", "").strip(),
                        section.get("aws_session_token", "").strip(), section.get("region", "").strip() or DEFAULT_REGION)
    if not creds.access_key or not creds.secret_key:
        raise ValueError(f"{path} needs aws_access_key_id and aws_secret_access_key under [default]")
    if not all(v.isascii() and v.isprintable() and " " not in v for v in creds):
        raise ValueError(f"{path}: a value under [default] has characters that no key has")
    return creds


class Target(NamedTuple):
    """FENGARDE_SEAL_OBJECT_URL, taken apart."""

    scheme: str
    host: str                    # with the port, if the URL names one
    bucket: str
    prefix: str                  # "" or "a/b"


def parse_url(url: str) -> Target:
    """`https://host[:port]/bucket[/prefix]`. ValueError otherwise, without
    quoting the URL: somebody may have put a password into it."""
    try:
        u = urllib.parse.urlsplit(url)
        port = u.port
    except ValueError:
        raise ValueError("FENGARDE_SEAL_OBJECT_URL is not a URL") from None
    if u.scheme not in ("https", "http") or not u.hostname:
        raise ValueError("FENGARDE_SEAL_OBJECT_URL must be https://host[:port]/bucket[/prefix]")
    if u.username is not None or u.password is not None or u.query or u.fragment:
        raise ValueError("FENGARDE_SEAL_OBJECT_URL must not hold a user, a password, a query or a fragment "
                         "(credentials go into the credentials file)")
    path = u.path.strip("/")
    if not _SAFE_PATH.fullmatch(path):
        raise ValueError("FENGARDE_SEAL_OBJECT_URL must name the bucket in its path, as https://host[:port]/bucket[/prefix] "
                         "(letters, digits, dot, dash and underscore)")
    bucket, _, prefix = path.partition("/")
    host = f"[{u.hostname}]" if ":" in u.hostname else u.hostname
    default = 443 if u.scheme == "https" else 80
    return Target(u.scheme, host if port in (None, default) else f"{host}:{port}", bucket, prefix)


def signed_headers(creds: Credentials, method: str, host: str, path: str, query: str, headers: dict[str, str],
                   body: bytes, when: time.struct_time) -> dict[str, str]:
    """`headers` plus what AWS Signature Version 4 adds. `path` is encoded
    already, `query` is in canonical form."""
    stamp = time.strftime("%Y%m%dT%H%M%SZ", when)
    scope = f"{stamp[:8]}/{creds.region}/s3/aws4_request"
    payload = hashlib.sha256(body).hexdigest()
    out = {**headers, "Host": host, "x-amz-content-sha256": payload, "x-amz-date": stamp}
    if creds.token:
        out["x-amz-security-token"] = creds.token
    canonical = sorted((k.lower(), " ".join(v.split())) for k, v in out.items())
    names = ";".join(k for k, _ in canonical)
    request = "\n".join([method, path, query, *(f"{k}:{v}" for k, v in canonical), "", names, payload])
    to_sign = "\n".join(["AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(request.encode()).hexdigest()])
    key = b"AWS4" + creds.secret_key.encode()
    for part in (*scope.split("/"), to_sign):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    out["Authorization"] = (f"AWS4-HMAC-SHA256 Credential={creds.access_key}/{scope}, SignedHeaders={names}, "
                            f"Signature={key.hex()}")
    return out


def parse_lock(answer: bytes) -> Lock:
    """The answer to `GET ?object-lock`."""
    if b"<!" in answer:                       # no DTD, so no entities either
        return Lock(UNKNOWN, "its answer is not the expected XML")
    try:
        root = ET.fromstring(answer)
    except ET.ParseError:
        return Lock(UNKNOWN, "its answer is not the expected XML")
    found = {el.tag.rpartition("}")[2]: (el.text or "").strip() for el in root.iter()}
    if root.tag.rpartition("}")[2] != "ObjectLockConfiguration":
        return Lock(UNKNOWN, "its answer is not the expected XML")
    if found.get("ObjectLockEnabled") != "Enabled":
        return Lock(OFF, "the bucket has no object lock")
    mode = found.get("Mode")
    amount = found.get("Days") or found.get("Years") or ""
    if mode not in ("GOVERNANCE", "COMPLIANCE") or not re.fullmatch(r"[0-9]{1,6}", amount) or int(amount) < 1:
        return Lock(OFF, "the bucket has object lock, but no default retention: a new object would not be locked")
    days = int(amount) * (1 if found.get("Days") else 365)
    return Lock(ON, f"the bucket locks every new object for {days} days in {mode} mode", days)


class S3Bucket:
    """A bucket of an S3-compatible service, addressed as `https://host/bucket/...`."""

    def __init__(self, target: Target, credentials: Callable[[], Credentials], *, ca_file: str | None = None,
                 timeout: float = TIMEOUT_S, clock: Callable[[], float] = time.time):
        """`credentials` is asked before every request, so a replaced file is used
        without a restart. With `ca_file` only that CA is trusted."""
        self.target = target
        self.credentials = credentials
        self.timeout = timeout
        self.clock = clock
        context = ssl.create_default_context(cafile=ca_file) if target.scheme == "https" else None
        self._opener = urllib.request.build_opener(
            _NoRedirectHandler, *([urllib.request.HTTPSHandler(context=context)] if context else []))
        self._if_none_match = True

    # --- requests -------------------------------------------------------------
    def _call(self, method: str, name: str = "", query: str = "", body: bytes = b"",
              headers: dict[str, str] | None = None) -> tuple[int, bytes]:
        """(status, answer). BucketError with `down` if there is no answer, or one
        that says the service has a problem of its own (5xx, 429)."""
        t = self.target
        path = "/" + "/".join(p for p in (t.bucket, t.prefix if name else "", name) if p)
        try:
            creds = self.credentials()
        except ValueError as exc:
            raise BucketError(str(exc), down=True) from None
        signed = signed_headers(creds, method, t.host, path, query, headers or {}, body, time.gmtime(self.clock()))
        url = f"{t.scheme}://{t.host}{path}" + (f"?{query}" if query else "")
        req = urllib.request.Request(url, data=body if method == "PUT" else None, headers=signed, method=method)
        try:
            with self._opener.open(req, timeout=self.timeout) as answer:
                status, data = answer.status, self._read(answer)
        except urllib.error.HTTPError as exc:
            with exc:
                try:
                    status, data = exc.code, self._read(exc)
                except (OSError, http.client.HTTPException):
                    status, data = exc.code, b""
        except (OSError, http.client.HTTPException) as exc:      # URLError and timeouts are OSErrors
            why = getattr(exc, "reason", None) or exc
            raise BucketError(f"no answer from the storage ({type(why).__name__})", down=True) from None
        if status >= 500 and status != 501 or status == 429:
            raise BucketError(self._refused(method, status, data), down=True)
        return status, data

    def _read(self, answer) -> bytes:
        """The answer's body, at most MAX_ANSWER, and not for longer than the time
        limit in all: a server that sends a byte now and then does not hold us."""
        until = time.monotonic() + self.timeout
        data = b""
        while len(data) < MAX_ANSWER:
            more = answer.read1(MAX_ANSWER - len(data)) if hasattr(answer, "read1") else answer.read(MAX_ANSWER)
            if not more:
                break
            data += more
            if time.monotonic() > until:
                raise TimeoutError("the answer took too long")
        if len(data) < MAX_ANSWER and getattr(answer, "length", None):
            raise http.client.IncompleteRead(data)       # cut off: it must not read as other content
        return data

    @staticmethod
    def _code(data: bytes) -> str:
        m = _CODE.search(data)
        return m.group(1).decode("ascii") if m else ""

    def _refused(self, what: str, status: int, data: bytes) -> str:
        code = self._code(data)
        return f"the storage refused a {what} with HTTP {status}" + (f" ({code})" if code else "")

    # --- what the courier needs -----------------------------------------------
    def put(self, name: str, body: bytes) -> None:
        if self._if_none_match:
            status, data = self._write(name, body, {"If-None-Match": "*"})
            if status == 501 or (status == 400 and self._code(data) in ("NotImplemented", "InvalidArgument")):
                self._if_none_match = False   # this product does not know the condition: look first instead
        else:
            status, data = 0, b""
        if not self._if_none_match:
            there = self._get(name)
            status, data = (412, b"") if there is not None else self._write(name, body, {})
        if status == 412:
            if self._get(name) == body:
                return
            _log.error("other content lies in the bucket under a name of this courier; its own object goes in as "
                       "another version: compare them", object=name)
            status, data = self._write(name, body, {})
        if status not in (200, 201, 204):
            raise BucketError(self._refused("PUT", status, data))

    def _write(self, name: str, body: bytes, extra: dict[str, str]) -> tuple[int, bytes]:
        """S3 wants a checksum with every object that gets a retention."""
        md5 = base64.b64encode(hashlib.md5(body, usedforsecurity=False).digest()).decode("ascii")
        return self._call("PUT", name, body=body,
                          headers={"Content-Type": "application/json", "Content-MD5": md5, **extra})

    def _get(self, name: str) -> bytes | None:
        """The newest object of this name, None without one. A longer one is cut at
        MAX_ANSWER, which is more than any object of this courier has."""
        status, data = self._call("GET", name)
        if status == 404:
            return None
        if status != 200:
            raise BucketError("something lies under this name already and cannot be compared: "
                              + self._refused("GET", status, data))
        return data

    def look(self, name: str, sha256: str) -> str:
        """THERE if the newest version of this object has this SHA-256, DIFFERENT if it
        has another one, MISSING only if the storage itself says that there is no such
        object (or no such bucket). BucketError for everything else."""
        status, data = self._call("GET", name)
        if status == 200:
            return THERE if hashlib.sha256(data).hexdigest() == sha256 else DIFFERENT
        code = self._code(data)
        if status == 404 and code in ("NoSuchKey", "NoSuchBucket"):
            return MISSING
        why = self._refused("question whether an object is there", status, data)
        if status == 403:
            why += ("; without s3:ListBucket on the bucket AWS S3 answers like this also for an object that is gone, so these "
                    "credentials cannot tell")
        raise BucketError(why)

    def lock(self) -> Lock:
        """Whether the bucket itself locks what is put into it. OFF only if it says
        so. UNKNOWN if these credentials may not ask, or the product does not know
        the question. BucketError if there is no answer, or no such bucket."""
        status, data = self._call("GET", query="object-lock=")
        code = self._code(data)
        if status == 200:
            return parse_lock(data)
        if code == "ObjectLockConfigurationNotFoundError":
            return Lock(OFF, "the bucket has no object lock")
        if (status == 403 and code == "AccessDenied") or status in (400, 405, 501):
            return Lock(UNKNOWN, self._refused("question about its object lock", status, data))
        raise BucketError(self._refused("question about its object lock", status, data))
