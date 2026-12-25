"""WS-4 Detection entrypoint.

Consume normalized.events -> evaluate Sigma rules -> compute score (Contract D) ->
set siem.score -> produce scored.events. On any rule match, emit an alert; when the
score crosses either funnel threshold (contracts/scoring.yaml), enqueue to
ai.requests -- tier="llm" at >=llm_min (full LLM triage), tier="classifier" at
>=classifier_min (WS-5's cheap layer-2 classifier only, no LLM call). Scores
below classifier_min are indexed only (P1-2, 2026-07-21 audit: this second
tier used to route nowhere -- scoring.yaml/sigma-convention.md promised it,
detector.process() computed the "classifier" action correctly via
Scorer.route(), but this file only ever checked action=="llm").
"""
from __future__ import annotations

import os
import sys
import threading
import time
from pathlib import Path


HERE = Path(__file__).resolve().parent
SERVICES = HERE.parent
ROOT = SERVICES.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(SERVICES))

from shared.bus import Bus  # noqa: E402
from shared.envelope import valid_tenant_id  # noqa: E402
from shared.tenant_gate import TenantGate  # noqa: E402
from shared.tenant_allowlist import TenantListError  # noqa: E402
import engine as _engine  # noqa: E402
from engine import evidence_window_key, load_rules  # noqa: E402
from causal_alert import build_causal_keys  # noqa: E402
from lineage import LineageTracker, lineage_enabled  # noqa: E402
from shared.window import DequeWindowCounter  # noqa: E402
from scoring import Scorer  # noqa: E402
from tenants import tenant_of, load_disabled_rules, load_enabled_rules  # noqa: E402
from plugins import discover_rule_pack_dirs  # noqa: E402

# contracts/ lives at repo/contracts (host) or /app/contracts (container). HERE.parent
# is repo/services (host) or /app (container), so search both it and its parent.
def _contracts_dir() -> Path:
    for base in (SERVICES, ROOT):
        if (base / "contracts" / "scoring.yaml").exists():
            return base / "contracts"
    return ROOT / "contracts"

_CONTRACTS = _contracts_dir()
RULES_DIR = _CONTRACTS / "rules"
SCORING_YAML = _CONTRACTS / "scoring.yaml"
TENANTS_DIR = _CONTRACTS / "tenants"
ALLOWLISTS_DIR = _CONTRACTS / "allowlists"
OT_POINTS_DIR = _CONTRACTS / "ot-points"  # Phase 5, 2026-09-04
LINEAGE_LOSS_LOG_S = 600.0  # at most one warning per period about token-less hosts that lost their lineage slot


class Detector:
    # ADR-012 S13 class defaults: a Detector built without __init__ (tests use __new__) has lineage OFF.
    lineage = None
    lineage_status = "lineage tracker not initialised"
    _lineage_loss_seen = 0          # tokenless_lost_total at the last warning about it (_note_tokenless_loss)
    _lineage_loss_next = 0.0        # time.monotonic() before which no further one is logged

    def __init__(self, tenants_dir: Path | None = None,
                 rules_dir: Path | None = None,
                 allowlists_dir: Path | None = None,
                 plugin_rule_dirs: list[Path] | None = None,
                 force_linear_scan: bool = False,
                 opt_in_rules=(),
                 pipeline_window_ops: bool | None = None):
        """``plugin_rule_dirs``: directories of extra rule YAML to merge in,
        same shape as ``contracts/rules/*.yml``. Defaults to whatever
        ``plugins.discover_rule_pack_dirs()`` finds installed via the
        ``fengarde.rule_packs`` entry-point group (M4.5, empty in this repo
        by default -- pass ``[]`` explicitly to skip discovery, e.g. in a
        test that wants a deterministic rule set regardless of what's
        installed in the environment).

        ``force_linear_scan`` (default False, byte-identical behavior when
        unset): bypasses the B1 class_uid bucket index in process() and
        evaluates every loaded rule against every event, the pre-B1
        behavior. Exists ONLY as a measurement knob for
        ``tools/fengarde_bench.py --compare-prefilter`` -- the "before"
        side of the before/after number the bench module's own docstring
        used to list as a still-open TODO (2026-08-19). Never set true in
        a real deployment path (main()/reload() never pass it).

        ``opt_in_rules`` (iterable of rule ids, default empty): opts the named
        default-off rules (``siem.default_enabled: false``) in for ALL tenants.
        Used by tests and the eval harness. The env var
        ``FENGARDE_OPT_IN_RULES`` (comma-separated ids) is merged in here for
        single-tenant installs. Multi-tenant installs opt a rule in per tenant
        with ``enabled_rules`` in contracts/tenants/<tenant>.yml. ``disabled_rules``
        always wins over every opt-in."""
        self._force_linear_scan = force_linear_scan
        # One Redis round trip for all of an event's window ops (see
        # _evaluate_candidates). None = on unless FENGARDE_WINDOW_PIPELINE=0.
        self._pipeline_window_ops = (
            os.getenv("FENGARDE_WINDOW_PIPELINE", "1").strip().lower() not in ("0", "false", "no")
            if pipeline_window_ops is None else bool(pipeline_window_ops))
        self._opt_in_rules = frozenset(
            i.strip() for i in (list(opt_in_rules or ())
                                + os.environ.get("FENGARDE_OPT_IN_RULES", "").split(","))
            if isinstance(i, str) and i.strip())
        self._plugin_rule_dirs = (
            [d for _name, d in discover_rule_pack_dirs()]
            if plugin_rule_dirs is None else plugin_rule_dirs)
        # R4-30 (2026-08-27 contract gap-hunt): resolve dirs at CONSTRUCTION
        # time, not as DEF-time default args -- a def-time default binds the
        # module global ONCE at import, so a monkeypatched/overridden
        # RULES_DIR would never be seen and a custom-dir instance couldn't
        # exist. Each Detector now owns ITS dirs; _load()/reload() read
        # self.rules_dir/self.allowlists_dir/self.tenants_dir below (never
        # the module globals), so a detector pointed at custom dirs loads
        # AND hot-reloads THOSE dirs, consistently.
        self.rules_dir = Path(rules_dir) if rules_dir is not None else Path(RULES_DIR)
        self.allowlists_dir = Path(allowlists_dir) if allowlists_dir is not None else Path(ALLOWLISTS_DIR)
        self.tenants_dir = Path(tenants_dir) if tenants_dir is not None else Path(TENANTS_DIR)
        self.scorer = Scorer(SCORING_YAML, ot_points_dir=OT_POINTS_DIR)
        # Detector-owned (not Rule-owned) so it survives reload(): each
        # DequeWindowCounter.hit()/hit_distinct() call is keyed by a string
        # that already starts with the rule's id (engine.py's window_key),
        # so one shared counter here correctly preserves in-flight window
        # state across a reload the same way RedisWindowCounter does globally
        # -- a fresh Rule object with the SAME id resumes the SAME window.
        # Previously this was `None` on the default in-memory backend (only
        # ever set to a real counter in main() when BUS_BACKEND=redis), which
        # meant _load()'s `if self._window_counter is not None` skipped
        # rewiring entirely -- every reload() built brand-new Rule objects
        # each allocating their OWN empty DequeWindowCounter (engine.py's
        # Rule.__init__), silently resetting every stateful rule's window to
        # zero on every hot-reload tick, contradicting this class's own
        # reload() docstring. main() still overwrites this with a
        # RedisWindowCounter when BUS_BACKEND=redis/redis-sentinel.
        self._window_counter = DequeWindowCounter()
        # M7 follow-up (2026-08-05): rule-health watchdog. Keyed by rule id (not
        # object identity) so it survives a reload() the same way window state
        # does -- an edited rule keeps its fire history, a removed-then-readded
        # rule with the same id keeps it too. In-process only (no cross-replica
        # aggregation): each WS-4 replica reports its own view, same scope as
        # every other counter this module already tracks via shared.runner.Metrics.
        self.rule_last_fired: dict[str, float] = {}
        # Gap-hunt (2026-08-26): the scored/alerts/ai_enqueued counters used to
        # live ONLY in run(), the batch path the daemon never calls -- the prod
        # detect_one path exposed zero counters. Tracked on the detector now so
        # BOTH paths (run() and detect_one/_emit) feed the same gauges, exposed
        # via metrics()/main()'s metrics_provider.
        self.stats: dict[str, int] = {"scored": 0, "alerts": 0,
                                      "ai_enqueued": 0, "classifier_enqueued": 0, "reload_failed": 0}
        # R4-26 (2026-08-27): reload() swaps `rules` and `_by_class_uid` as a
        # TORN-READ-SAFE pair. `process()`/`rule_health_metrics` read each of
        # these attributes independently (a single LOAD_ATTR is atomic), but
        # the SWAP is two separate STOREs -- without a lock a concurrent
        # reload thread could interleave between them. Guarding the swap with
        # this RLock + having process() capture its bucket index under the
        # same lock means a reader can never observe a half-swapped rule set.
        self.rules, self._by_class_uid = self._load()
        self._rules_lock = threading.RLock()
        # ADR-012 S13: the lineage tracker behind the RECONSTRUCTED process-link tier (lineage.py). Per-process
        # state, so it is off when the operator declares more than one WS-4 replica (lineage_enabled).
        _on, self.lineage_status = lineage_enabled()
        self.lineage = LineageTracker() if _on else None

    def record_fire(self, rule_id: str, ts: float | None = None) -> None:
        """Record that ``rule_id`` fired, for the rule-health Prometheus surface."""
        self.rule_last_fired[rule_id] = time.time() if ts is None else ts

    def rule_health_metrics(self) -> dict:
        """Zero-arg callable shape expected by ``shared.runner.serve``'s
        ``metrics_provider``.

        TWO series, so never-firing rules are visible WITHOUT fabricating a
        timestamp (a deliberate prior contract -- test_rule_health.py rejects
        a made-up ``rule_last_fired_timestamp:0``):

          * ``rule_last_fired_timestamp:<id>`` -- the real most-recent fire
            epoch for rules that HAVE fired (unchanged, honest).
          * ``rule_never_fired:<id>`` = 1 -- one gauge per LOADED rule that
            has NEVER fired (gap-hunt 2026-08-26 #15). A dead/never-firing
            rule is otherwise invisible to the Grafana panel built to catch
            it; this distinct key flags it from boot without lying about the
            last-fired time. Rebuilt from the CURRENT rule set each call, so
            a rule removed by a reload drops out of both series.
        """
        out = {f"rule_last_fired_timestamp:{r.id}": self.rule_last_fired[r.id]
               for r in self.rules if r.id in self.rule_last_fired}
        # Per-tenant file opt-ins (contracts/tenants/<id>.yml enabled_rules):
        # the gauge is a low-frequency scrape surface, so scanning the tenant
        # dir here is fine, and without it a default-off rule opted in ONLY via
        # a tenant file (the shipped per-tenant path) that never fires was
        # reported in NO series at all -- invisible to the dead-rule watchdog
        # (review finding 2026-10-13). Scan the enabled_rules of every tenant
        # config, same fail-open shape as tenants.py (a broken file opts
        # nothing in).
        #
        # Read through tenants.py's own loader (external review 2026-10-14), so
        # the gauge sees exactly what Detector.process sees: a file whose stem is
        # not a valid tenant id (never loaded by the Detector) opts nothing in, a
        # rule the same tenant also DISABLES is off for it (disabled wins), and
        # the answer comes from the same cache instead of a fresh read that can
        # disagree with it until the next invalidate_cache().
        tenant_opted: set[str] = set()
        td = Path(self.tenants_dir)
        if td.is_dir():
            for path in td.glob("*.yml"):
                tenant = path.stem
                if not valid_tenant_id(tenant):
                    continue
                tenant_opted |= (load_enabled_rules(self.tenants_dir, tenant)
                                 - load_disabled_rules(self.tenants_dir, tenant))
        for r in self.rules:
            if r.id not in self.rule_last_fired:
                # A default-off rule nobody opted in to (Detector kwarg / env
                # var / any tenant file) is off BY DESIGN, not dead.
                if r.opt_in_required and r.id not in self._opt_in_rules \
                        and r.id not in tenant_opted:
                    continue
                out[f"rule_never_fired:{r.id}"] = 1
        return out

    def metrics(self) -> dict:
        """Combined metrics_provider for the daemon (main()): the per-rule
        rule-health gauges PLUS the emit-path counters that only run() used to
        track (gap-hunt 2026-08-26) -- detect_one, the real daemon path, now
        bumps self.stats via _emit(), so /metrics reflects production."""
        out = self.rule_health_metrics()
        out.update({
            "detection_scored_total": self.stats["scored"],
            "detection_alerts_total": self.stats["alerts"],
            "detection_ai_enqueued_total": self.stats["ai_enqueued"],
            "detection_classifier_enqueued_total": self.stats["classifier_enqueued"],
            "detection_time_clamped_total": _engine.CLAMP_STATS["time_clamped"],
            "detection_rule_reload_failed_total": self.stats["reload_failed"],
        })
        if self.lineage is not None:
            lm = self.lineage.metrics()
            out.update({f"lineage_{k}": v for k, v in lm.items() if isinstance(v, int)})
            out.update({f"lineage_reject_{k}_total": v for k, v in lm["rejects"].items()})
        return out

    def _load(self, strict_empty: bool = False):
        """Load base + plugin rules and bucket them by class_uid. Raises on
        any parse/validation error -- callers decide what to do with a
        failed load (__init__ lets it propagate; reload() catches it)."""
        rules = load_rules(self.rules_dir, self.allowlists_dir, strict_empty=strict_empty)
        # A plugin rule whose id collides with an already-loaded one (built-
        # in or an earlier plugin) is skipped -- whichever loaded first
        # wins, so a plugin extends detection but can never silently
        # replace an existing rule's condition.
        seen_ids = {r.id for r in rules}
        for plugin_dir in self._plugin_rule_dirs:
            for rule in load_rules(plugin_dir, self.allowlists_dir):
                if rule.id in seen_ids:
                    continue
                rules.append(rule)
                seen_ids.add(rule.id)
        # A companion of a default-off sibling is default-off too: it is a
        # variant of an attack detector the operator has not switched on, and
        # firing it alone would deliver half the rule the owner decided to
        # ship OFF. It runs only once opted in ITSELF (opting in the sibling
        # does not opt the companion in, nor the reverse). One level only:
        # tools/validate_rules.py forbids companion_of chains.
        _off_ids = {r.id for r in rules if not r.default_enabled}
        for r in rules:
            if r.companion_of in _off_ids:
                r.opt_in_required = True
        if self._window_counter is not None:
            for r in rules:
                if r.stateful:
                    r.set_counter(self._window_counter)
        # B1: index rules by their (equality) class_uid selection so process()
        # only evaluates the subset of rules that could possibly match a given
        # event's class_uid, instead of every rule for every event. Rules with
        # no class_uid equality selection go in the catch-all bucket (key None)
        # and are still evaluated against every event -- conservative/safe.
        by_class_uid: dict = {None: []}
        for r in rules:
            by_class_uid.setdefault(r.class_uid, []).append(r)
        return rules, by_class_uid

    def reload(self) -> bool:
        """Re-read RULES_DIR/plugin packs from disk and atomically swap in
        the new rule set. Returns True on a successful swap, False if the
        new set failed to parse/validate -- in which case the PREVIOUS rule
        set stays live (fail-closed: a bad edit on disk must not take
        detection down) and the failure is logged loudly, not swallowed.

        Window-state semantics: sliding-window counters are keyed by rule
        id (services/ws4-detection/window.py), not by object identity, so
        an unchanged rule keeps its in-flight window across a reload; an
        edited rule's new threshold/window_seconds applies to whatever is
        already sitting in its window; a removed rule's key simply stops
        being read (it ages out via the counter's own sweep/EXPIRE) --
        there is no explicit eviction needed.
        """
        try:
            new_rules, new_by_class_uid = self._load(strict_empty=True)   # R4 #17: an empty rule file is a bad edit
        except Exception as exc:
            self.stats["reload_failed"] += 1      # includes a malformed/empty alias map (F2): previous rules + map stay live
            from shared.log import get_logger
            get_logger("ws4-detection").warn(
                "rule reload failed, keeping previous rule set", error=repr(exc))
            return False
        # R4-26: swap rules AND the class_uid bucket index as one critical
        # section so a concurrent process() can never read the new rules but
        # the old index (or vice versa) -- a torn-read of a hot-reload.
        with self._rules_lock:
            self.rules = new_rules
            self._by_class_uid = new_by_class_uid
        return True

    def alert_lineage(self, event: dict):
        """ADR-012 S13: the alert ``lineage`` field for this trigger event (None when the tracker is off or the
        event is not a process start). Read-only; call after ``process(event)``."""
        return self.lineage.alert_lineage(event) if self.lineage is not None else None

    def _note_tokenless_loss(self) -> None:
        """Warn that hosts of senders without a verified token lost their place in the lineage tracker while verified
        senders hold slots (SECURITY.md section 13): at most one line per LINEAGE_LOSS_LOG_S, with the count since the
        last one. Numbers only: an address or a host name in such a record is whatever its sender wrote."""
        now = time.monotonic()
        if self.lineage is None or now < self._lineage_loss_next:
            return
        from shared.log import get_logger
        m = self.lineage.metrics()
        get_logger("ws4-detection").warn(
            "lineage: hosts of senders without a verified token were refused or pushed out while verified senders hold "
            "slots, so alerts on those hosts can name no ancestors. Give their forwarder a per-sender token and a "
            "reservation (SECURITY.md section 13)", lost=m["tokenless_lost_total"] - self._lineage_loss_seen,
            tokenless_hosts=m["tokenless_hosts"], hosts=m["hosts"], next_line_after_s=int(LINEAGE_LOSS_LOG_S))
        self._lineage_loss_seen = m["tokenless_lost_total"]
        self._lineage_loss_next = now + LINEAGE_LOSS_LOG_S

    def process(self, event: dict):
        """Return (scored_event, matched_rules, action)."""
        if self.lineage is not None and isinstance(event, dict):
            # ADR-012 S13: every process start / exit updates the lineage state BEFORE rule evaluation, so an
            # alert on this very event can already name its own process and its verified ancestors.
            self.lineage.observe(event)
            if self.lineage.stats["tokenless_lost_total"] != self._lineage_loss_seen:
                self._note_tokenless_loss()
        if self._force_linear_scan:
            # Measurement-only path (see __init__ docstring): every rule,
            # no bucket index -- the pre-B1 linear scan.
            candidates = self.rules
        else:
            class_uid = event.get("class_uid")
            # FIX 13 (2026-08-06): an event with class_uid=None (no class equality)
            # must get only the catch-all bucket, NOT the catch-all added twice --
            # the old expression `by_class.get(None, []) + by_class[None]` would
            # evaluate every catch-all rule TWICE against such an event (double
            # stateful-window hits / duplicate alerts). When the class is present,
            # the class bucket is combined with the catch-all as before.
            # R4-26: grab the bucket index ONCE under the same lock reload() uses
            # to swap it, so the two lookups below can never straddle a reload
            # (the old code read self._by_class_uid twice -- two could-race loads).
            with self._rules_lock:
                by_uid = self._by_class_uid
            if class_uid is None:
                candidates = by_uid[None]
            else:
                candidates = by_uid.get(class_uid, []) + by_uid[None]
        # M4 multi-tenancy: a tenant's config can disable specific global
        # rules for their own events (contracts/tenants/<tenant_id>.yml).
        # Missing config/entry -> nothing disabled (fail open to detection,
        # same convention as engine.py's allowlist loading).
        tenant = tenant_of(event)
        disabled = load_disabled_rules(self.tenants_dir, tenant)
        if disabled:
            # a companion rule follows its sibling: disabling the sibling disables both
            candidates = [r for r in candidates
                          if r.id not in disabled and r.companion_of not in disabled]
        # Default-off rules (siem.default_enabled: false, and companions of such
        # a rule) run only for a tenant that opted in (`enabled_rules` in its
        # tenant file) or when the Detector opted them in for everyone
        # (opt_in_rules kwarg / FENGARDE_OPT_IN_RULES). Opt-in is explicit: a
        # missing or broken tenant file yields an empty enabled set, so it can
        # never switch such a rule ON. `disabled` was applied above, so it wins.
        if any(r.opt_in_required for r in candidates):
            opted = self._opt_in_rules | load_enabled_rules(self.tenants_dir, tenant)
            candidates = [r for r in candidates if not r.opt_in_required or r.id in opted]
        matched = self._evaluate_candidates(candidates, event)
        # A companion exists to catch the attack its sibling cannot see (same
        # behaviour, other key). When the sibling ALSO matched this event, it has
        # already raised the alert: emitting the companion too would double the
        # analyst's volume for every ordinary attack. Every rule above was
        # evaluated first, so the companion's window state is still updated.
        #
        # INVARIANT this relies on (review finding, 2026-10-02): "sibling in
        # `matched`" == "a sibling alert WILL be emitted". It holds because
        # _emit() raises an alert for EVERY rule left in `matched`, with no
        # score floor, rate limit or mute list in between (a produce failure
        # raises, the message stays unacked, and the redelivery re-matches the
        # sibling -- window membership is idempotent on ingest_id). If you add
        # ANY filter between this line and bus.produce("alerts"), move this
        # suppression behind it, or the companion's alert is deleted in favour
        # of a sibling alert that never exists. test_companion_rules.py
        # (run_suppression_invariant) fails when that happens.
        #
        # COVERAGE CONDITION (external review, 2026-10-14): "the sibling matched
        # this event" is not enough. The sibling matched on ITS key, so its alert
        # can be about a different entity and carry different events: a loud
        # address firing the per-source brute-force rule hid the per-account
        # alert of a two-address attack on another account whenever the
        # crossing event came from the loud address, and the per-domain DNS
        # tunnel alert vanished behind every per-resolver alert. The companion is
        # now dropped only when the sibling's window already holds every event
        # the companion's alert would cite (Rule.window_evidence). Distinct-count
        # windows hold VALUES, not events, and a value superset is exactly the
        # loud-resolver case (its window holds every tunnel name AND the rest of
        # the site's lookups), so there the sets must be EQUAL: same values =
        # same activity seen from two keys (one scanner, one target) -> one
        # alert. Evidence that cannot be named never counts as covered: the
        # companion's alert is emitted (score_weight 0, dedups per window bucket).
        _by_id = {r.id: r for r in matched}

        def _covered(rule) -> bool:
            sibling = _by_id.get(rule.companion_of) if rule.companion_of else None
            if sibling is None:
                return False
            mine, theirs = rule.window_evidence(event), sibling.window_evidence(event)
            if mine is None or theirs is None or mine[0] != theirs[0]:
                return False
            return mine[1] == theirs[1] if mine[0].startswith("values:") else mine[1] <= theirs[1]

        matched = [r for r in matched if not _covered(r)]
        score = self.scorer.score(matched, event)
        # R4-28 (2026-08-27): the old `event.setdefault("siem", {})["score"]`
        # raised TypeError on a `siem: null` event -- setdefault returns the
        # literal None (the key IS present) and None["score"] exploded. Read
        # through `(event.get("siem") or {})` so a siem:null (or siem:[]) event
        # FAILS CLOSED to a fresh empty dict (score still stamped, detection
        # proceeds) instead of crashing the consumer.
        siem = event.get("siem") or {}
        siem["score"] = score
        event["siem"] = siem
        # Design-B (2026-07-29 audit): route off routing_score, NOT the
        # analyst-facing score -- routing_score is the one that respects a
        # matched rule's llm_gate:false opt-out. The stored/displayed score
        # above is unaffected either way.
        action = self.scorer.route(self.scorer.routing_score(matched, event))
        return event, matched, action

    def _evaluate_candidates(self, candidates: list, event: dict) -> list:
        """``[r for r in candidates if r.evaluate(event)]``, but with every
        count/distinct stateful rule's window op sent in ONE Redis round trip.

        Rules' windows are keyed by rule id, so their ops are independent and
        issuing them as one batch (in rule order) leaves exactly the state, and
        the verdicts, sequential evaluation would. Falls back to the plain
        sequential loop when batching is off (``FENGARDE_WINDOW_PIPELINE=0``),
        when no counter exposes ``hit_many`` (the deque counter, test fakes),
        or when only one rule has a window op to run."""
        if not getattr(self, "_pipeline_window_ops", False):  # absent on Detectors built without __init__ (tests)
            return [r for r in candidates if r.evaluate(event)]
        verdict: list = []          # per candidate: bool, or a (rule, plan) to resolve
        todo: list = []
        counter = None
        for r in candidates:
            if not r.stateful or "evaluate" in r.__dict__:
                # stateless rules (and any rule whose evaluate() was replaced on
                # the instance) keep the plain entry point
                verdict.append(r.evaluate(event))
                continue
            out = r.begin_evaluate(event)
            if isinstance(out, bool):
                verdict.append(out)
                continue
            c = r._counter
            many = getattr(c, "hit_many", None)
            if out.kind == "periodic" or many is None or (counter is not None and c is not counter):
                verdict.append(r._finish_unbatched(out))
                continue
            counter = counter or c
            verdict.append(len(todo))
            todo.append((r, out))
        if todo:
            if len(todo) == 1:
                r, plan = todo[0]
                results = [r._run_plan(plan)]
            else:
                try:
                    assert counter is not None
                    ops: list = []
                    at: list[int] = []
                    for _r, p in todo:
                        at.append(len(ops))
                        ops.append(("distinct", p.key, p.now, p.window_ms, p.value) if p.kind == "distinct"
                                   else ("hit", p.key, p.now, p.window_ms, p.member))
                        if p.kind == "distinct" and p.evidence_member:
                            # roadmap S11: the distinct rule's keyed evidence window, same round trip
                            ops.append(("keyed", evidence_window_key(p.key), p.now, p.window_ms,
                                        (p.value, p.evidence_member)))
                    raw = counter.hit_many(ops)
                    results = [raw[i] for i in at]
                except (TypeError, ValueError):
                    # keep evaluate()'s per-rule fail-closed guard: re-run singly
                    results = [None if (ok := r._finish_unbatched(p)) is None else ok for r, p in todo]
                    return [r for r, v in zip(candidates, verdict)
                            if (v if isinstance(v, bool) else results[v])]
        out_list = []
        for r, v in zip(candidates, verdict):
            if isinstance(v, bool):
                ok = v
            else:  # index into todo
                rr, plan = todo[v]
                ok = rr.finish_evaluate(plan, results[v])
            if ok:
                out_list.append(r)
        return out_list

    def _funnel_fresh(self, event: dict, matched: list) -> bool:
        """FIX 22: gate an ``ai.requests`` enqueue. Returns True when at least
        one matched rule's alert_key is not within the LLM-funnel cooldown.
        No matched rules -> no dedup to apply (True).

        Gap-hunt (2026-08-26): this is a pure CHECK -- it must NOT record the
        cooldown (the old ``_funnel_dedup`` did, via Scorer.should_enqueue_llm,
        which committed the cooldown BEFORE bus.produce ran). Commit the
        cooldown with ``_record_funnel`` ONLY after produce succeeds, so a
        produce failure leaves the gate open for redelivery to re-enqueue."""
        if not matched:
            return True
        for rule in matched:
            if self.scorer.is_llm_funnel_fresh(rule.alert_key(event)):
                return True
        return False

    def _record_funnel(self, event: dict, matched: list) -> None:
        """Commit the LLM/classifier-funnel cooldown for every matched rule's
        alert_key. Call ONLY after ``bus.produce('ai.requests', ...)`` returned
        successfully (see _funnel_fresh)."""
        for rule in matched:
            self.scorer.record_enqueue(rule.alert_key(event))

    def _emit(self, bus, event: dict, matched: list, action: str) -> tuple[int, int, int]:
        """Emit the scored/alert/funnel records for one processed event. This
        is the SINGLE code path behind BOTH detect_one() and run() -- the two
        used to be independent parallel copies that had to be changed in lockstep
        (their docstrings warned about exactly that drift). Returns
        ``(n_alerts, n_ai_enqueued, n_classifier_enqueued)`` for run()'s stats
        (detect_one ignores the return).

        Ordering contract (gap-hunt 2026-08-26, CRITICAL): the ``ai.requests``
        emit is CHECK -> PRODUCE -> RECORD. The funnel cooldown entry is only
        committed AFTER ``bus.produce`` returns. If produce raises, this method
        propagates (callers re-raise), the message stays unacked, and the next
        redelivery re-checks a FRESH gate and re-enqueues. Committing the
        cooldown before produce meant a produce failure silently skipped the
        re-enqueue forever (2 alerts, 0 ai.requests, no exception/error/metric).
        """
        key = (event.get("src_endpoint") or {}).get("ip", "0.0.0.0")
        bus.produce("scored.events", key=key, payload=event)
        self.stats["scored"] += 1
        n_alerts = n_ai = n_clf = 0
        lineage = self.alert_lineage(event) if matched else None
        for rule in matched:
            # R4-28: `(event.get("siem") or {})` so a defensive read never raises
            # on a siem:null envelope (process() normalizes it to a dict anyway).
            alert = make_alert(event, rule, (event.get("siem") or {})["score"], lineage=lineage)
            bus.produce("alerts", key=alert["alert_id"], payload=alert)
            self.record_fire(rule.id)
            self.stats["alerts"] += 1
            n_alerts += 1
        # P1-2 (2026-07-21 audit): scoring.yaml/sigma-convention.md promise a
        # 20-59 "light classifier" band, but only action==\"llm\" (>=60) ever
        # reached ai.requests -- the band was dead, scores 20-59 got indexed and
        # never classified. `tier` tells WS-5 which layer to run: "llm" pays for
        # a real model call; "classifier" runs only the cheap deterministic/ML
        # classifier (classifier.py) -- never the LLM, or the whole point of a
        # separate cheap tier is defeated.
        # Gap-hunt finding (R4-27): the funnel key used to be
        # `(event.get("siem") or {}).get("ingest_id", key)` -- the default
        # only fires when the KEY is ABSENT, so a present-but-None ingest_id
        # (an envelope where `ingest_id` exists with a null value) silently
        # produced a None funnel key for EVERY such event, collapsing them
        # all onto one ai.requests stream key. Fall back whenever the VALUE
        # is None too, not just when the key is missing.
        siem = event.get("siem") or {}
        ingest_id = siem.get("ingest_id")
        funnel_key = ingest_id if ingest_id is not None else key
        if action in ("llm", "classifier") and self._funnel_fresh(event, matched):
            bus.produce("ai.requests", key=funnel_key,
                        payload={"event_id": ingest_id,
                                 "event": event, "tier": action,
                                 "reason": [r.title for r in matched]})
            self._record_funnel(event, matched)  # only AFTER produce succeeded
            # Gap-hunt #9 (2026-08-27) miscount: ``ai_enqueued`` used to bump
            # for BOTH the "llm" and "classifier" actions while a SEPARATE
            # ``classifier_enqueued`` counter also existed for the latter --
            # so ai_enqueued over-counted LLM cost by folding in every cheap
            # classifier-tier enqueue. The counter is an LLM-COST signal
            # (LLM $.mint is driven off it); it now counts ONLY tier="llm".
            # Both tiers still land in ai.requests; the classifier tier is
            # tracked by ``classifier_enqueued`` (and its own metric), never
            # double-counted into the LLM gauge.
            if action == "llm":
                self.stats["ai_enqueued"] += 1
                n_ai += 1
            else:  # action == "classifier"
                self.stats["classifier_enqueued"] += 1
                n_clf += 1
        return n_alerts, n_ai, n_clf


def rules_fingerprint(rules_dir: Path = RULES_DIR, allowlists_dir: Path = ALLOWLISTS_DIR,
                      tenants_dir: Path = TENANTS_DIR,
                      plugin_rule_dirs: list[Path] | tuple | None = None) -> tuple:
    """Sorted ``(filename, mtime)`` tuple across every rule/allowlist/tenant-
    config/plugin-pack YAML, ``()`` if none of the dirs exist. Used by the B4
    hot-reload poll to detect "something on disk changed" without re-parsing
    on every tick.

    Gap-hunt (2026-08-26): the old poll compared only the MAX mtime, so
    deleting/restoring a NON-newest file (whose mtime is rarely the max) never
    changed the poll value and the watcher never reloaded. A fingerprint of ALL
    files sees any add/remove/edit. Tenants_dir is included for the same reason
    rules_max_mtime included it (a tenant disabled-rules edit must take effect).

    Gap-hunt #5 (2026-08-27): ``plugin_rule_dirs`` (the detector's
    ``_plugin_rule_dirs``) are folded into the fingerprint so editing a
    plugin rule pack actually changes the poll value -- before this, the
    fingerprint ignored plugin dirs entirely, so a plugin edit could never
    trigger a hot-reload.

    ``(name, mtime)`` (not a full path) is enough: on a duplicate name the
    stable sort preserves the fixed rules->allowlists->tenants->plugins
    iteration order, so the tuple is deterministic for a given set of
    dirs/files/mtimes."""
    entries: list[tuple] = []
    dirs = [rules_dir, allowlists_dir, tenants_dir]
    for p in (plugin_rule_dirs or ()):
        dirs.append(p)
    for d in dirs:
        d = Path(d)
        if not d.is_dir():
            continue
        for f in d.glob("*.yml"):
            try:
                entries.append((f.name, f.stat().st_mtime))
            except OSError:
                pass
    return tuple(sorted(entries))


def rules_max_mtime(rules_dir: Path = RULES_DIR, allowlists_dir: Path = ALLOWLISTS_DIR,
                    tenants_dir: Path = TENANTS_DIR) -> float:
    """Max mtime across every rule/allowlist/tenant-config YAML, 0.0 if none
    of the dirs exist. Kept as a compatibility view over rules_fingerprint();
    the B4 hot-reload poll must use rules_fingerprint() instead -- a max-mtime
    comparison cannot see the delete/restore of a non-newest file, so such a
    change would never trigger a reload (gap-hunt 2026-08-26)."""
    latest = 0.0
    for _name, mtime in rules_fingerprint(rules_dir, allowlists_dir, tenants_dir):
        latest = max(latest, mtime)
    return latest


def start_rule_reload_watcher(detector: "Detector", shutdown, interval_s: float,
                              rules_dir: Path | None = None,
                              allowlists_dir: Path | None = None,
                              tenants_dir: Path | None = None):
    """B4: opt-in mtime-poll hot-reload. Returns None (no thread) when
    ``interval_s <= 0`` -- the default, byte-for-byte the pre-B4 behavior.
    Otherwise starts a daemon thread that calls ``detector.reload()`` at
    most once per ``interval_s`` seconds, only when the directories'
    FINGERPRINT (all files' (name, mtime), not just the max mtime -- gap-hunt
    2026-08-26) has actually changed since the last check. Also clears
    tenants.py's per-tenant cache on every such tick, since a tenant-config-only
    edit doesn't change RULES_DIR/ALLOWLISTS_DIR and detector.reload() alone
    would never pick it up.

    R4-30/F7 (2026-08-27): the watched dirs resolve to the DETECTOR'S OWN
    dirs (``rules_dir``/``allowlists_dir``/``tenants_dir``/``_plugin_rule_dirs``)
    -- a custom-dir detector hot-reloads ITS dirs, never the module globals,
    and plugin rule-pack edits are folded into the fingerprint so they too
    trigger a reload. The explicit dir params remain as an override."""
    if interval_s <= 0:
        return None
    import threading
    from shared.log import get_logger
    from tenants import invalidate_cache as invalidate_tenant_cache
    log = get_logger("ws4-detection")

    # Resolve what reload() will actually read: the detector's own dirs.
    rules_dir = Path(rules_dir if rules_dir is not None else detector.rules_dir)
    allowlists_dir = Path(allowlists_dir if allowlists_dir is not None else detector.allowlists_dir)
    tenants_dir = Path(tenants_dir if tenants_dir is not None else detector.tenants_dir)
    plugin_dirs = list(detector._plugin_rule_dirs)

    def _loop():
        last = rules_fingerprint(rules_dir, allowlists_dir, tenants_dir,
                                 plugin_rule_dirs=plugin_dirs)
        while not shutdown.wait(interval_s):
            fp = rules_fingerprint(rules_dir, allowlists_dir, tenants_dir,
                                   plugin_rule_dirs=plugin_dirs)
            if fp == last:
                continue
            last = fp
            invalidate_tenant_cache()
            if detector.reload():
                log.info("rules hot-reloaded", rule_count=len(detector.rules))
            # on failure, reload() already logged a warn and kept the old set

    t = threading.Thread(target=_loop, name="rule-reload-watcher", daemon=True)
    t.start()
    return t


def make_alert(event, rule, score, lineage=None):
    # Review finding (2026-08-27): contributing_event_ids_with_omitted returns
    # the omitted count SEPARATELY from the ids list -- see engine.py's
    # Rule.contributing_event_ids docstring for why an in-band sentinel
    # string embedded in `event_ids` was wrong (any consumer treating it as
    # "a list of ids" would treat the sentinel as a real one).
    event_ids, event_ids_omitted = rule.contributing_event_ids_with_omitted(event)
    alert = {
        # T7: deterministic id so redelivery yields the SAME alert (idempotent),
        # not a fresh uuid that the indexer would store as a duplicate.
        "alert_id": rule.alert_key(event),
        "time": event.get("time"),
        "rule_id": rule.id,
        "rule_title": rule.title,
        "level": rule.level,
        "score": score,
        # R4-28: `(event.get("siem") or {})` instead of `.get("siem", {})` --
        # a siem:null event makes the latter return None and None.get() raises.
        # Fail closed to an empty envelope, never crash.
        "sector": (event.get("siem") or {}).get("sector"),
        # C3: passthrough of the rule's own optional mitre block (see
        # tools/validate_rules.py's shape check), so the coverage heatmap
        # can be driven off real alerts, not just the static rules list.
        "mitre": rule.raw.get("mitre"),
        # M4 multi-tenancy: carries the triggering event's envelope-v1 tenant
        # onto the alert so WS-3's router can index it into a tenant-scoped
        # alerts-{tenant}-{date} index (router.py). Absent tenant -> "default",
        # matching every pre-M4 event/alert (see services/shared/envelope.py).
        "tenant_id": (event.get("siem") or {}).get("tenant"),
        "src_endpoint": event.get("src_endpoint", {}),
        # Gap-hunt (2026-08-26): 6 shipped rules key on the destination, but
        # make_alert never copied it, so dest-field lookups on alerts-* came
        # back empty. Mirror the src_endpoint passthrough (these are raw event
        # fields; the OpenSearch alerts mapping declares what is indexable).
        "dst_endpoint": event.get("dst_endpoint", {}),
        "actor": event.get("actor", {}),
        # Design-A (2026-07-29 audit): a stateful alert's window counter
        # already remembers which events/values contributed (window.py's
        # members()/distinct_members()) -- Rule.contributing_event_ids()
        # reads that back instead of recording only the one event that
        # happened to cross the threshold. Falls back to the single
        # triggering id for non-stateful rules or when the counter has
        # nothing to report (never fabricates an id).
        "event_ids": event_ids,
        # The id of the event that tripped the rule. A distinct-count alert's `event_ids` are the counted
        # VALUES (ports, hosts), so a WS-5 triage doc (keyed by the triggering ingest id) could never be
        # joined to it; this field is the join key for that case. None when the event carries no id.
        "trigger_event_id": (event.get("siem") or {}).get("ingest_id"),
        # Gap-hunt (2026-08-26): WS-3's list_alerts filters on
        # {"term": {"triage.status": ...}} and the alerts mapping is
        # dynamic:false, so an ALERT MUST carry an explicit triage field
        # at creation or every status-filtered GET returns zero results on
        # OpenSearch (MemoryStore.List_alerts defaults a missing triage to
        # "new", which is why the offline suite stayed green). Stamp the
        # initial triage here so the prod read path and MemoryStore agree.
        # Only set it when absent from a redelivered envelope so an
        # analyst's saved triage on a pre-existing alert is never reset.
        "triage": event.get("triage") or {"status": "new"},
    }
    # What the call was aimed at and whether it was refused (`message`, `api.response.error`), for an event that names it
    # (OCSF `resources`; today only CloudTrail's turned-off logging and keys). Every other alert stays as it was.
    if event.get("resources"):
        alert.update({k: event[k] for k in ("message", "api", "resources") if event.get(k)})
    # ADR-012 WP 5: hashed causal evidence keys of the TRIGGER event only (<= 6).
    # Omitted when the event has none, so a keyless alert is byte-identical to
    # before; alert_id is derived elsewhere and never sees this field.
    causal_keys = build_causal_keys(event)
    if causal_keys:
        alert["causal_keys"] = causal_keys
    # ADR-012 S13: the RECONSTRUCTED process chain (Detector.alert_lineage), a separate field that is never part of
    # causal_keys, never counts toward its 6-key cap and never feeds the causal gate. Omitted when absent.
    if isinstance(lineage, dict) and lineage.get("self"):
        alert["lineage"] = lineage
    if event_ids_omitted:
        # Only present when the _MAX_CONTRIBUTING_IDS cap actually bit (same
        # "omitted when absent" convention this alert doc already uses for
        # `mitre`) -- an un-truncated alert's wire shape is byte-identical to
        # before this field existed.
        alert["event_ids_omitted"] = event_ids_omitted
    return alert


def _event_tenant(event):
    """What the tenant gate judges: ``siem.tenant``. ``tenants.tenant_of`` (rule
    selection) prefers a top-level ``tenant_id``, so an event naming two different
    tenants gets a value no list holds, and is refused while one is enforced."""
    siem = event.get("siem") if isinstance(event, dict) else None
    tenant = siem.get("tenant") if isinstance(siem, dict) else None
    if isinstance(event, dict) and "tenant_id" in event:
        if (event["tenant_id"] or "default") != (tenant or "default"):
            return ("siem.tenant and tenant_id differ",)
    return tenant


def detect_one(bus, detector: "Detector", event: dict, gate: TenantGate | None = None) -> None:
    """Process a single normalized event and emit its derived records.

    Backs the shared-runner handler (daemon). Raises on any failure so the
    runner leaves the message unacked for redelivery.

    **Shared with run()**: ever since the gap-hunt (2026-08-26) funnel-
    ordering fix, BOTH entry points delegate to Detector._emit(), the single
    emission path -- the "two parallel copies that must be changed together"
    era is over (the old copies had already drifted into the
    cooldown-before-produce bug once; that class of defect cannot recur).

    ``gate`` (``main()`` always passes one): the tenant allow-list, applied before
    anything is scored, kept or published for the event."""
    if gate is not None:
        event = gate.admit(bus, "normalized.events", "cg-detect", event, _event_tenant)
        if event is None:
            return
    event, matched, action = detector.process(event)
    detector._emit(bus, event, matched, action)


def run(bus, detector: "Detector", gate: TenantGate | None = None) -> dict:
    stats = {"scored": 0, "alerts": 0, "ai_enqueued": 0, "classifier_enqueued": 0}
    for msg in bus.consume("normalized.events", group="cg-detect"):
        payload = msg.payload
        if gate is not None:
            payload = gate.admit(bus, "normalized.events", "cg-detect", payload, _event_tenant)
            if payload is None:
                continue
        event, matched, action = detector.process(payload)
        # _emit also bumps detector.stats (the daemon-side counters, gap-hunt
        # 2026-08-26); the local `stats` stays the per-run() view the batch
        # harnesses assert on.
        n_alerts, n_ai, n_clf = detector._emit(bus, event, matched, action)
        stats["scored"] += 1
        stats["alerts"] += n_alerts
        stats["ai_enqueued"] += n_ai
        stats["classifier_enqueued"] += n_clf
    return stats


def main():
    from shared.prodcheck import prod_or_die  # noqa: E402
    prod_or_die("ws4-detection", rbac=False)  # WP-3.2: prod needs the Redis bus password
    import threading  # noqa: E402
    from shared.runner import serve, start_depth_watchdog  # noqa: E402  (lazy: keeps run() import-light)
    from shared.log import get_logger  # noqa: E402

    try:
        gate = TenantGate("ws4-detection")
    except TenantListError as exc:
        get_logger("ws4-detection").error("the tenant allow-list is not usable; not starting", error=str(exc))
        sys.exit(2)

    detector = Detector()

    _backend = os.getenv("BUS_BACKEND", "memory").lower()
    # T6: on a shared Redis bus, give stateful rules a GLOBAL window counter so
    # the threshold count is correct across multiple WS-4 replicas. A per-process
    # deque would split the count and the brute-force alert would never fire
    # under scaling. Stashed on the detector (not just applied once) so a later
    # reload() also rewires newly-loaded rule objects onto the same counter.
    # FIX 1 (CRITICAL, 2026-08-06): the HA compose sets BUS_BACKEND=redis-sentinel,
    # which the old exact == "redis" gate silently ignored -> 12 stateful rules
    # fell back to per-process counters that never fire at scale. Now BOTH
    # "redis" and "redis-sentinel" are wired.
    #
    # C1 follow-up (2026-08-06): the first version resolved the master ONCE via
    # `Sentinel.discover_master()` and built a plain `redis.Redis(host, port)`
    # pinned to that address. Sentinel exists to survive exactly the event that
    # breaks a pinned client: on a real failover the old master demotes to a
    # replica, starts answering "READONLY You can't write against a read only
    # replica.", and the pinned client keeps hammering it until the process is
    # restarted -- the counter goes dark for the rest of the process lifetime.
    # `Sentinel.master_for()` returns a client that re-asks Sentinel for the
    # current master on each new connection (including the reconnect after a
    # failover breaks the old one), so writes follow the master automatically.
    if _backend in ("redis", "redis-sentinel"):
        try:
            import redis  # type: ignore
            from shared.window import RedisWindowCounter  # noqa: E402
            if _backend == "redis-sentinel":
                from redis.sentinel import Sentinel  # type: ignore
                sentinel_hosts = []
                for part in os.getenv("REDIS_SENTINEL_HOSTS", "").split(","):
                    part = part.strip()
                    if not part:
                        continue
                    host, _, port = part.partition(":")
                    sentinel_hosts.append((host.strip(),
                                           int(port.strip()) if port.strip() else 26379))
                master_name = os.getenv("REDIS_SENTINEL_MASTER", "mymaster")
                password = os.getenv("REDIS_PASSWORD", "") or None
                sentinel = Sentinel(sentinel_hosts, password=password,
                                    socket_timeout=1, decode_responses=True)
                client = sentinel.master_for(master_name, redis_class=redis.Redis,
                                             password=password,
                                             decode_responses=True)
            else:
                client = redis.Redis.from_url(
                    os.getenv("REDIS_URL", "redis://localhost:6379/0"),
                    decode_responses=True)
            counter = RedisWindowCounter(client)
            detector._window_counter = counter
            for r in detector.rules:
                if r.stateful:
                    r.set_counter(counter)
        except ImportError:
            # Code-quality #1 (2026-07-29 audit): only the documented case --
            # redis-py isn't installed -- falls back silently to the
            # per-replica deque counter. That fallback is the exact mode T6's
            # comment above warns is broken under horizontal scaling (each
            # replica sees a fraction of events, brute-force never trips), so
            # anything else that can raise here (a bug in this setup code,
            # not "redis missing") must not be swallowed into that mode with
            # zero operator visibility -- let it propagate and crash loudly
            # instead.
            get_logger("ws4-detection").warn(
                f"BUS_BACKEND={_backend} requested but redis-py is not installed; "
                "falling back to per-replica window counter (NOT safe across "
                "multiple WS-4 replicas)")

    # P1-3 (2026-07-21 audit): ONE Bus() per worker, not one per event. Safe
    # because runner.py's _topic_worker owns exactly one topic (WS-4 consumes
    # only normalized.events) per thread and calls this handler serially on
    # that single thread -- no cross-thread sharing to guard against.
    # Constructing Bus() per event on the redis backend meant a fresh
    # redis-py client (fresh TCP connect) per event.
    handler_bus = Bus()

    def handler(payload: dict) -> None:
        detect_one(handler_bus, detector, payload, gate)

    # P2.4: watch WS-4's own output topics for backpressure buildup (signal-only;
    # see start_depth_watchdog's docstring for why internal topics aren't trimmed).
    log = get_logger("ws4-detection")
    from causal_alert import ws1_direct_is_set  # noqa: E402
    _lin_status = getattr(detector, "lineage_status", "lineage tracker not initialised")
    if getattr(detector, "lineage", None) is not None:
        log.info(f"reconstructed process lineage (ADR-012 S13): {_lin_status}; {detector.lineage.reserved_note}")
    else:
        log.warn(f"reconstructed process lineage (ADR-012 S13) is OFF: {_lin_status}")
    if ws1_direct_is_set():
        # ADR-012 S2: the flag used to turn keys "observed" on the peer ip alone; a gateway/NAT address vouches for
        # nobody, so it is retired. Say so instead of silently ignoring an operator's setting.
        log.warn("FENGARDE_WS1_DIRECT is retired and has no effect: causal keys are 'observed' only for senders "
                 "authenticated by a per-sender ingest token (ADR-012 amendment S2)")
    shutdown = threading.Event()
    warn_at = int(os.getenv("DETECTION_OUTPUT_DEPTH_WARN", "100000"))
    watchdog = start_depth_watchdog(Bus(), log, shutdown,
                                    ["scored.events", "ai.requests", "alerts"],
                                    warn_at=warn_at)
    # B4: opt-in rule hot-reload, off by default (RULES_RELOAD_INTERVAL_S=0) --
    # matches the pre-existing load-once-at-startup behavior byte-for-byte.
    reload_interval = float(os.getenv("RULES_RELOAD_INTERVAL_S", "0"))
    reload_thread = start_rule_reload_watcher(detector, shutdown, reload_interval)
    # Task M / Finding F4 (2026-08-07): one flooding tenant's messages used to
    # sit ahead of every other tenant's in this single serial consume loop,
    # degrading their detection latency in lockstep with the flood. Default
    # ON: for the common single-tenant case this degenerates to plain FIFO
    # (see fairness.py's docstring), so it's behavior-preserving there and a
    # real fix for the multi-tenant case. FENGARDE_TENANT_FAIR_CONSUME=0 opts
    # back out to the raw bus if ever needed.
    bus_factory = Bus
    if os.getenv("FENGARDE_TENANT_FAIR_CONSUME", "1").strip().lower() not in ("0", "false", "no"):
        from shared.fairness import FairConsumeBus, default_tenant_key

        def bus_factory():
            return FairConsumeBus(Bus(), tenant_key_fn=default_tenant_key)
    try:
        serve({"normalized.events": ("cg-detect", handler)},
              health_port=int(os.getenv("PORT", "8004")),
              service_name="ws4-detection", shutdown=shutdown,
              # Gap-hunt (2026-08-26) #11: was detector.rule_health_metrics --
              # per-rule gauges only. detector.metrics() adds the emit-path
              # counters (scored/alerts/ai_enqueued) that used to exist only
              # in run(), the batch path the daemon never calls.
              metrics_provider=lambda: {**detector.metrics(), **gate.metrics()},
              bus_factory=bus_factory)
    finally:
        if watchdog is not None:
            watchdog.join(timeout=5)
        if reload_thread is not None:
            reload_thread.join(timeout=5)


if __name__ == "__main__":
    main()
