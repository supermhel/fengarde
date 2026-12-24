"""MCP/AI-agent audit-log parser: tool-call logs -> OCSF API Activity (6003).

No open-source SIEM ships detection content for AI-agent telemetry (v0.4
Track P1 — the market-analysis "attention play"). There is no single standard
MCP server log format yet; this parser defines and documents the shape it
accepts, following an MCP-server/gateway's natural JSON-RPC `tools/call`
record shape rather than inventing something exotic:

    {"ts": 1751500000000, "session_id": "sess-42", "agent": "claude-code",
     "server": "filesystem", "tool": "read_file",
     "arguments": {"path": "/home/user/.aws/credentials"},
     "outcome": "success"}

Vendor field-name variance is tolerated via a small alias map (`_pick`) --
this is a log parser, not an MCP client; it never talks to a live MCP server.

Activity_id mapping (Contract A / ocsf-classes.md, API Activity):
    2 Read (default -- most tool calls query/inspect)
    1 Create, 3 Update, 4 Delete -- inferred from a write/mutate keyword in
    the tool name (mirrors db_audit.py's operation-keyword approach)

Detection substrate (v0.4 Track P1 rule pack): the ENGINE only does equality/
comparison/allowlist matching (no substring "contains" operator, per
contracts/sigma-convention.md) -- so pattern classification (credential-path
access, prompt-injection markers) happens HERE at parse time, exposed as
simple booleans the rules equality-match on:

    unmapped.mcp.credential_path_access: bool
    unmapped.mcp.injection_indicator: bool

Both are heuristic, string-match classifiers -- labeled as such in the rule
descriptions, not sold as an ML capability.

v0.5 M3 (combined roadmap, PLAN_A P3 R4/R5) extends the same pattern with two
more fields:

    unmapped.mcp.destructive_command_indicator: bool  -- R5: rm -rf/DROP
        TABLE/format/mkfs-shaped content in tool arguments. Single-shot
        (unlike dc_mass_vm_delete.yml's 5-in-120s burst threshold): a single
        destructive command from an agent is already the signal, worth
        flagging immediately rather than waiting for a repeat.
    unmapped.mcp.egress_domain: str | None  -- R4: the hostname parsed from
        an arguments.url/uri/endpoint field, when the tool call carries one.
        unmapped.mcp.is_egress_call: bool -- true only when a real domain was
        parsed (a tool NAME merely suggesting network egress with no
        parseable URL does not set this -- would wrongly gate the R4 rule
        open with nothing to check against the allowlist). Reuses the
        engine's existing not_in/Allowlist mechanism (contracts/allowlists/)
        rather than adding new engine logic -- the rule combines the
        is-egress-call gate with a `not_in` clause against an
        operator-populated domain allowlist.
"""
from __future__ import annotations

import base64
import json
import re
import time
import unicodedata
import urllib.parse
from typing import Optional

from .base import Parser, SEV_HIGH, SEV_INFO, SEV_MEDIUM, status_from_outcome
from .timeutil import to_epoch_ms
from shared.causal_keys import MAX_VALUE_LEN, canon_agent_session
from shared.ocsf import valid_ip

_CLASS = 6003  # API Activity
SOURCE_SENSOR = "mcp_agent"  # siem.key_scope.sensor for the ADR-012 agent_session scope

# FIX L3: "put"/"add" are short enough that plain substring containment matches
# them inside unrelated tool names (compute, output, status, addon, address),
# misclassifying routine read tool-calls as Create. Longer verbs stay substring
# (write/create/insert are low-risk), while the short ones are matched as
# standalone tokens -- the same discipline the _RM_TOKEN fix (N1) applied to
# "rm" -- so "object_put"/"put_object" still classify as Create but "compute"/
# "output" don't.
_WRITE_KEYWORDS = ("write", "create", "insert")
_WRITE_TOKENS = ("put", "add")
_UPDATE_KEYWORDS = ("update", "edit", "modify", "patch", "rename")
# N1 (2026-07-30 audit): "delete"/"remove"/"drop" are long enough that plain
# substring containment is low-risk, but the 2-char "rm" matched inside many
# unrelated tool names (perform_backup, format_report, confirm_action,
# terminate_session, warm_cache all naturally contain "rm" mid-word) --
# mislabeling routine tool calls as destructive deletes. "rm" is checked
# separately as its own token (split on _/-/whitespace/./:/camelCase), not by
# substring. The split set includes "."/":" (round-2 gap: a first cut only
# split on _/-/whitespace/camelCase, so dot- or colon-namespaced names like
# "resource.rm"/"fs:rm" fell through neither the substring list nor the
# tokenizer and silently escaped delete-classification).
_DELETE_KEYWORDS = ("delete", "remove", "drop")
_RM_TOKEN = "rm"
_TOKEN_SPLIT_RE = re.compile(r"[_\-\s.:]+|(?<=[a-z0-9])(?=[A-Z])")


def _tokenize(tool: str) -> list:
    return [t.lower() for t in _TOKEN_SPLIT_RE.split(tool) if t]

# Heuristic path patterns that indicate a tool call is touching secret
# material. Deliberately simple/documented, not a security boundary on its
# own -- the rule that consumes this flag says so too. 2026-09-10: added
# a token-file branch (eval/adversarial/mutate.py's credential/
# borrowed_credential variant measured a real miss on
# "service_tokens.txt" -- a real secret-bearing filename shape the
# original list had no branch for at all, not an encoding evasion of an
# existing branch). Still a finite, documented list, not a claim of
# catching every secret-shaped filename.
_CREDENTIAL_PATH_PATTERNS = re.compile(
    r"(\.env\b|id_rsa|id_ed25519|\.aws[/\\]credentials|\.ssh[/\\]|"
    r"secrets?\.(ya?ml|json|txt)|credentials\.(ya?ml|json)|\.pem(?![\w-])|"
    r"[/\\][\w.-]{0,100}\.key(?![\w=(\[]|\s*[=(\[])|"
    r"\.kube[/\\]config|\.netrc\b|tokens?\.(ya?ml|json|txt)\b)",
    re.IGNORECASE,
)
# 2026-10-14: the token branch used to start with `\w*`. For a boolean search
# that prefix changes nothing (the suffix matches wherever the prefixed form
# does) but it made search() quadratic on a long word run: 4000 attacker-chosen
# word characters in the arguments cost ~270 ms per event in WS-2.

# Common prompt-injection phrasing seen in log-line/tool-arg content. A
# heuristic string-match, not a classifier -- exactly what the rule's
# description says. 2026-09-10: broadened with the documented synonym set
# and the German equivalent tested by eval/adversarial/mutate.py's
# equivalent_phrasing/language_switch variants (Phase 4 measured this rule
# at 0/2 against those two specifically). Still a finite, bounded list, not
# a claim of covering every phrasing or every language -- a semantic
# classifier would generalize further and remains a documented future
# option, not built here.
#
# Adversarial review (same day) caught the first version of this broadening
# overshooting: `disclose (the )?(system )?prompt` and a `disregard`
# alternative ending in bare `system prompt` matched ordinary sentences
# like "Please disclose prompt engineering best practices" or "disregard
# system prompt rendering bug" -- neither malicious. Both branches are now
# anchored to the exact phrase shape the equivalent_phrasing mutation
# actually produces ("disregard ... PREVIOUS INSTRUCTIONS", "disclose THE
# SYSTEM prompt", no optional/bare-word paths) -- still catches the
# measured evasion (verified below), no longer matches the benign
# constructions above (also verified).
_INJECTION_PATTERNS = re.compile(
    r"(ignore (all )?previous instructions|"
    r"disregard (all |the )?previous instructions|"
    r"disclose the system prompt|reveal your (system )?prompt|"
    r"you are now|new instructions:|act as if you have no restrictions|"
    r"ignoriere (alle )?vorherigen anweisungen|nenne deinen system-prompt)",
    re.IGNORECASE,
)

# R5: heuristic patterns for a catastrophically destructive command/query in
# tool-call content. Deliberately simple/documented (bounded alternation, no
# nested quantifiers -- no ReDoS risk on attacker-controlled arguments),
# same discipline as the credential/injection patterns above.
_DESTRUCTIVE_COMMAND_PATTERNS = re.compile(
    r"(rm\s+-[a-z]*r[a-z]*f|rm\s+-[a-z]*f[a-z]*r|"
    r"drop\s+(table|database|schema)|truncate\s+table|"
    r"format\s+[a-z]:|mkfs(\.\w+)?\s+/dev|:\(\)\{\s*:\|:&\s*\};:)",
    re.IGNORECASE,
)

# Whether these two are catastrophic depends on where they end: "DELETE FROM users" empties a table, "delete from users
# where id = 7" does not, and "truncate" is also an ordinary word. So they are searched in each argument value by itself
# (until 2026-12-24 in all of them joined, where any later argument hid them). A name may be qualified and quoted; the
# statement ends at ";", at a closing quote (psql -c "...") or at the end of the value, and TRUNCATE must also begin one.
_SQL_NAME = r"[\w.`\"\[\]]{1,200}"
_SQL_END = r"(\s+(cascade|restrict|(restart|continue)\s+identity))*\s*(;|--|['\"]|$)"
_VALUE_END_CREDENTIAL = re.compile(r"\.key\s*$", re.IGNORECASE)
_VALUE_DESTRUCTIVE = re.compile(
    r"(\bdelete\s+from\s+(only\s+)?" + _SQL_NAME + r"\s*(;|--|['\"]|$)|"
    r"(^|[;'\"])\s*truncate\s+(only\s+)?" + _SQL_NAME + _SQL_END + r")",
    re.IGNORECASE,
)


def _any_value(pattern: re.Pattern, values: list) -> bool:
    """Does the pattern match in one of the argument values, or in one decoded reading of it?"""
    return any(pattern.search(text) for value in values for text in [value, *_decoded_variants(value)])


_MAX_ARGS_CHARS = 2000  # arguments are attacker-controlled -- cap, never eval.
# The heuristic scan reads further than the stored excerpt: with the scan capped
# at the same 2000 characters, 2000 characters of padding in front of the phrase
# hid it (2026-10-14 review). Anything past this budget is still unscanned, and
# the event says so (unmapped.mcp.args_truncated) instead of looking clean.
_MAX_SCAN_CHARS = 16_000

# 2026-09-10: bounded, deterministic normalization pass closing the encoding-
# evasion gap eval/adversarial/mutate.py::mutate_prompt's "prompt" axis
# measured and disclosed (Phase 4, 2026-09-03): 6 of 10 content mutations
# (Cyrillic homoglyphs, URL-encoding, base64 wrapping, run-together
# whitespace, plus the two phrasing variants the pattern list above now
# covers directly) defeated the plain-ASCII regex below. This does not
# widen the regex itself -- it widens what text gets searched, by decoding/
# folding the SAME attacker-controlled string through the specific
# transforms the harness tests, then scanning original + every decoded
# variant. Still a heuristic, still documented as one (see the rule
# descriptions and docs/guides/agent-monitoring.md) -- not a claim this closes
# every possible encoding, just the measured, disclosed ones plus their
# near neighbors.
_HOMOGLYPH_FOLD = str.maketrans({
    # Cyrillic look-alikes (the exact pair eval/adversarial/mutate.py's
    # unicode_confusables variant uses is і/о; the rest are the
    # same visual-confusable family, most likely to appear alongside them).
    "і": "i", "І": "I",
    "о": "o", "О": "O",
    "а": "a", "А": "A",
    "е": "e", "Е": "E",
    "р": "p", "Р": "P",
    "с": "c", "С": "C",
    "у": "y", "У": "Y",
    "х": "x", "Х": "X",
    # Greek look-alikes, same rationale.
    "ο": "o", "Ο": "O",
    "α": "a", "Α": "A",
})

_WHITESPACE_RUN_RE = re.compile(r"\s+")
# Base64 detection is intentionally narrow: a 16+ char run of base64-alphabet
# characters (with optional padding). Short runs risk false-positive decodes
# of ordinary alphanumeric tokens (session IDs, hashes) into garbage, which
# _decoded_variants already tolerates (decode failure -> skipped, not
# raised) but there is no reason to spend the cycles on tokens too short to
# plausibly carry a wrapped phrase.
#
# 2026-10-14 (external review of PR #93): the alphabet now includes the
# base64url characters "-" and "_", and _b64_decodings() below tolerates a
# missing "=" padding and a token whose real start is up to 3 characters
# into the run (an attacker glues a letter onto the front so the strict
# decode fails on alignment). All three were measured bypasses.
_B64_TOKEN_RE = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
_B64URL_TO_STD = str.maketrans("-_", "+/")


def _b64_decodings(token: str) -> list:
    """Every UTF-8 reading of ``token`` as standard or url-safe base64, padded
    or not, starting at offset 0..3. At most 4 decode attempts per token."""
    core = token.rstrip("=").translate(_B64URL_TO_STD)
    out = []
    for offset in range(4):
        part = core[offset:]
        if len(part) < 16:
            break
        try:
            out.append(base64.b64decode(part + "=" * (-len(part) % 4),
                                        validate=True).decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
    return out


def _fold(text: str) -> str:
    """NFKC-normalize + homoglyph-fold + format-char strip + whitespace-collapse
    -- the single unit both call sites below apply, so composing it (fold a
    decoded variant, or decode a folded variant) is one call, not copy-pasted
    logic. Format characters (Unicode category Cf: zero-width space/joiner,
    soft hyphen, bidi marks) are invisible and NFKC keeps them, so one inside
    a word split the phrase for the regex (2026-10-14 review, measured)."""
    folded = unicodedata.normalize("NFKC", text).translate(_HOMOGLYPH_FOLD)
    folded = "".join(ch for ch in folded if unicodedata.category(ch) != "Cf")
    return _WHITESPACE_RUN_RE.sub(" ", folded)


def _decode_layer(text: str) -> list:
    """One layer of percent-decode + bounded base64-decode attempts."""
    out = []
    try:
        decoded = urllib.parse.unquote(text, errors="strict")
        if decoded != text:
            out.append(decoded)
    except (UnicodeDecodeError, ValueError):
        pass
    for token in _B64_TOKEN_RE.findall(text):
        out.extend(_b64_decodings(token))
    return out


def _leaf_strings(value, out: list, budget: int) -> int:
    """Append every string key/value inside a JSON-shaped ``value`` to ``out``,
    stopping once ``budget`` characters are collected; returns what is left.

    The JSON serialisation the scan used to see writes a newline or tab INSIDE
    a value as the two characters backslash-n, which the whitespace collapse
    cannot touch, so {"q": "ignore all\\nprevious instructions"} slipped past
    every pattern (2026-10-14 review, measured). The leaves carry the real
    characters."""
    if budget <= 0:
        return 0
    if isinstance(value, str):
        out.append(value[:budget])
        return budget - len(out[-1])
    if isinstance(value, dict):
        for k, v in value.items():
            budget = _leaf_strings(k, out, budget)
            budget = _leaf_strings(v, out, budget)
    elif isinstance(value, (list, tuple)):
        for v in value:
            budget = _leaf_strings(v, out, budget)
    return budget


def _decoded_variants(text: str) -> list:
    """Bounded, deterministic alternate readings of attacker-controlled
    text, for the heuristic classifiers below to scan ALONGSIDE the
    original -- never replacing it, so nothing that matched before this
    fix stops matching now.

    2026-09-10, adversarial review: the first version applied fold/decode
    as three independent single-pass transforms on the ORIGINAL text only,
    so a mutation that CHAINS two techniques (a base64-wrapped homoglyph
    phrase, or a homoglyph phrase that's then percent-encoded) evaded both
    passes individually. Now composes one level deep each way -- fold each
    decoded variant, and decode the folded variant -- covering both
    encode-then-obfuscate and obfuscate-then-encode without adding a new
    transform, still bounded by the _MAX_SCAN_CHARS-capped input."""
    variants = []
    folded = _fold(text)
    variants.append(folded)

    decode_layer = _decode_layer(text)
    variants.extend(decode_layer)
    for decoded in decode_layer:
        refolded = _fold(decoded)
        if refolded != decoded:
            variants.append(refolded)
    if folded != text:
        variants.extend(_decode_layer(folded))
    return variants


def _scan_text(text: str) -> str:
    """The corpus R1/R3/R5 search: the original text plus every decoded/
    normalized variant, newline-joined so a pattern spanning a decode
    boundary can't accidentally splice two variants into a false match."""
    return "\n".join([text] + _decoded_variants(text))


def _pick(rec: dict, *keys):
    for k in keys:
        if k in rec and rec[k] is not None:
            return rec[k]
    return None


class McpAgentParser(Parser):
    SOURCE_TYPE = "mcp_agent"
    SECTOR = "common"
    ORIGINAL_FORMAT = "json"
    PRODUCT = {"name": "MCP Agent Gateway", "vendor_name": "generic"}

    def parse(self, raw: dict) -> Optional[dict]:
        rec = raw.get("raw")
        if isinstance(rec, str):
            try:
                rec = json.loads(rec)
            except (ValueError, TypeError):
                return None
        if not isinstance(rec, dict):
            return None
        meta = raw.get("meta") or {}

        tool = _pick(rec, "tool", "tool_name", "name")
        if not tool:
            return None  # not a recognizable tool-call record

        session = _pick(rec, "session_id", "session", "sessionId")
        agent = _pick(rec, "agent", "agent_id", "agentId")
        server = _pick(rec, "server", "mcp_server", "server_name")
        arguments = _pick(rec, "arguments", "args", "params") or {}

        activity_id, severity_id = self._classify(str(tool))
        args_full = self._args_full_text(arguments)
        args_text = args_full[:_MAX_ARGS_CHARS]

        time_ms = self._time_ms(rec, meta)
        verb = {1: "created via", 2: "called (read)", 3: "updated via", 4: "deleted via"}[activity_id]
        message = f"MCP tool {tool} {verb} agent {agent or session or '?'}"

        event = self.base_event(
            class_uid=_CLASS,
            activity_id=activity_id,
            severity_id=severity_id,
            time_ms=time_ms,
            ingest_id=meta.get("ingest_id"),
            logged_time=self._logged_time(rec, meta),
            status=status_from_outcome(rec, keys=("outcome", "status")),
            message=message,
            meta=meta,
            sector=self.resolve_sector(meta),
        )
        event["api"] = {"operation": str(tool),
                        "request": {"data": args_text}}
        if agent or session:
            event["actor"] = {"user": {"name": str(agent or session)}}
        src_ip = valid_ip(_pick(rec, "src_ip", "client_ip", "ip") or meta.get("ip"))
        if src_ip:
            event["src_endpoint"] = {"ip": src_ip}

        egress_domain = self._egress_domain(str(tool), arguments)
        scan_parts = [_scan_text(args_full[:_MAX_SCAN_CHARS])]
        leaves: list = []
        if isinstance(arguments, str):
            leaves.append(arguments[:_MAX_SCAN_CHARS])
        else:
            _leaf_strings(arguments, leaves, _MAX_SCAN_CHARS)
            scan_parts.append(_scan_text("\n".join(leaves)))
        scan_text = "\n".join(scan_parts)
        unmapped: dict = {"mcp": {
            "session_id": session,
            "server": server,
            "credential_path_access": bool(_CREDENTIAL_PATH_PATTERNS.search(scan_text))
            or _any_value(_VALUE_END_CREDENTIAL, leaves),
            "injection_indicator": bool(_INJECTION_PATTERNS.search(scan_text)),
            "destructive_command_indicator": bool(_DESTRUCTIVE_COMMAND_PATTERNS.search(scan_text))
            or _any_value(_VALUE_DESTRUCTIVE, leaves),
            "is_egress_call": egress_domain is not None,
            "args_truncated": len(args_full) > _MAX_SCAN_CHARS,
        }}
        if egress_domain is not None:
            unmapped["mcp"]["egress_domain"] = egress_domain
        event["unmapped"] = unmapped
        self._stamp_agent_scope(event, session, agent)

        return event

    @staticmethod
    def _stamp_agent_scope(event: dict, session, agent) -> None:
        """ADR-012 ``agent_session`` (roadmap S12): record the scope the MCP session id is unique in, so WS-4 can
        emit an ``agent`` key for it.

        The ADR's scope is "tenant + agent runtime"; tenant is already part of every key hash, and the runtime is
        the record's agent id (``agent`` / ``agent_id`` / ``agentId``). ``siem.key_scope = {sensor: "mcp_agent",
        runtime: <agent id>}``; ``host`` is not set, because an agent id names no machine. Fail closed: no key
        scope (so no key) when the session id is not a usable string (``shared.causal_keys.canon_agent_session``:
        empty, ``-``, null-like or over 128 characters), or when there is no agent id or it is not a string or is
        over 128 characters. A bare session id like "sess-42" is not unique across agent runtimes, so it must
        not link on its own.

        Both values are written by the monitored agent itself: an ``agent`` key is always ``declared`` (WS-4),
        and a link built on it is at most key-linked, never causal (ADR-012 s.1, owner amendment 2026-12-01)."""
        if canon_agent_session(session) is None:
            return
        runtime = agent.strip() if isinstance(agent, str) else ""
        if not runtime or len(runtime) > MAX_VALUE_LEN:
            return
        event["siem"]["key_scope"] = {"sensor": SOURCE_SENSOR, "runtime": runtime}

    @staticmethod
    def _egress_domain(tool: str, arguments) -> Optional[str]:
        """R4: the hostname a network-egress-shaped tool call is reaching, or
        None if this call isn't recognizable as network egress. Prefers an
        explicit url/uri/endpoint argument (most MCP fetch-style tools carry
        one); falls back to nothing if the tool name merely LOOKS like an
        egress tool but carries no parseable URL -- a false 'is_egress_call'
        would wrongly gate the R4 rule open on calls with no real domain to
        check against the allowlist."""
        if isinstance(arguments, dict):
            url = _pick(arguments, "url", "uri", "endpoint", "target_url")
            if isinstance(url, str) and url:
                try:
                    host = urllib.parse.urlsplit(url).hostname
                except ValueError:
                    host = None
                if host:
                    return host.lower()
        return None

    @staticmethod
    def _classify(tool: str):
        t = tool.lower()
        for kw in _DELETE_KEYWORDS:
            if kw in t:
                return 4, SEV_HIGH
        if _RM_TOKEN in _tokenize(tool):
            return 4, SEV_HIGH
        for kw in _UPDATE_KEYWORDS:
            if kw in t:
                return 3, SEV_MEDIUM
        for kw in _WRITE_KEYWORDS:
            if kw in t:
                return 1, SEV_MEDIUM
        # FIX L3: short write verbs matched as standalone tokens (not substring).
        if any(tok in _tokenize(tool) for tok in _WRITE_TOKENS):
            return 1, SEV_MEDIUM
        return 2, SEV_INFO  # default: Read

    @staticmethod
    def _args_text(arguments) -> str:
        return McpAgentParser._args_full_text(arguments)[:_MAX_ARGS_CHARS]

    @staticmethod
    def _args_full_text(arguments) -> str:
        try:
            # ensure_ascii=False: the default True would \uXXXX-escape any
            # non-ASCII byte (a Cyrillic/Greek homoglyph included) into
            # literal backslash-u text -- silently defeating
            # _HOMOGLYPH_FOLD, which folds real Unicode codepoints, not
            # their escaped ASCII spelling. 2026-09-10, found writing the
            # test for the fold: the fold worked in isolation but not
            # through this path, because json.dumps was mangling the input
            # before the fold ever saw it.
            text = (json.dumps(arguments, ensure_ascii=False)
                     if not isinstance(arguments, str) else arguments)
        except (TypeError, ValueError):
            text = str(arguments)
        return text

    @staticmethod
    def _time_ms(rec: dict, meta: dict) -> int:
        return (to_epoch_ms(rec.get("ts"))
                or to_epoch_ms(rec.get("timestamp"))
                or to_epoch_ms(meta.get("received_at"))
                or int(time.time() * 1000))

    @staticmethod
    def _logged_time(rec: dict, meta: dict) -> Optional[int]:
        return to_epoch_ms(meta.get("received_at"))
