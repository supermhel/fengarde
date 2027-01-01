"""M5: NIS2 (Germany) deterministic incident-report template.

Public template layer per the combined plan's decision #1: a schema
(``contracts/nis2-de-schema.json``) plus a deterministic, German-language
(English toggle) renderer that extends the existing generic template
backend (``reporting.py``) rather than replacing it -- ``REPORT_BACKEND``
and the ``http``/``fengarde-sec`` seam are untouched; this is a second,
purely additive rendering mode selected by query parameters on the SAME
``POST/GET /alerts/{alert_id}/report`` endpoint (see ``contracts/
reporting.md``'s "NIS2 template mode" section).

Zero paid dependency, zero LLM required. Every field that isn't knowable
from the alert + triage documents is rendered as an explicit
``[ANALYST MUST PROVIDE]`` / ``[ANALYST MUSS ANGEBEN]`` placeholder, never
fabricated or guessed -- same discipline as the generic template's
"Fields an analyst must still provide" section, just structured per NIS2's
three reporting stages instead of generically.

**DRAFT -- NOT LEGAL ADVICE.** See ``contracts/nis2-de-schema.json``'s
top-level ``description`` for the full scope caveat, most importantly the
NIS2-vs-DORA distinction for financial entities (DORA, not NIS2, governs
incident reporting for EU financial entities -- FENGARDE's internal
``sector: bank`` detection-routing tag is NOT a regulatory classification
and must never be treated as one).
"""
from __future__ import annotations

import time
from typing import Any

import evidence_kind
import evidence_package

STAGES = ("early_warning", "notification", "final_report")
LANGUAGES = ("de", "en")

_DISCLAIMER = {
    "de": ("ENTWURF — automatisch erstellt. Keine Rechtsberatung. Vor jeder "
           "behördlichen Meldung durch eine sachkundige Person (Datenschutz-/"
           "IT-Sicherheitsbeauftragte:r, ggf. externe Rechtsberatung) prüfen."),
    "en": ("DRAFT — automatically generated. Not legal advice. Review by a "
           "qualified person before any regulatory submission."),
}

_STAGE_LABEL = {
    "de": {
        "early_warning": "Erstmeldung (24-Stunden-Frist, Art. 23 Abs. 4 lit. a NIS2 / §32 BSIG)",
        "notification": "Meldung (72-Stunden-Frist, Art. 23 Abs. 4 lit. b NIS2 / §32 BSIG)",
        "final_report": "Abschlussbericht (1-Monats-Frist, Art. 23 Abs. 4 lit. d NIS2 / §32 BSIG)",
    },
    "en": {
        "early_warning": "Early warning (24-hour deadline, NIS2 Art. 23(4)(a))",
        "notification": "Incident notification (72-hour deadline, NIS2 Art. 23(4)(b))",
        "final_report": "Final report (1-month deadline, NIS2 Art. 23(4)(d))",
    },
}

_SCOPE_CAVEAT = {
    "de": (
        "**Wichtiger Anwendungsbereich-Hinweis:** Dieser Entwurf geht davon aus, dass Ihre "
        "Organisation der NIS2-Meldepflicht (§32 BSIG) unterliegt. Finanzunternehmen "
        "unterliegen stattdessen in der Regel DORA (Verordnung (EU) 2022/2554, Art. 19) mit "
        "einem eigenen, abweichenden Melderegime (typischerweise BaFin statt BSI als "
        "zuständige Behörde). Die interne FENGARDE-Sektor-Kennzeichnung "
        "(`bank`/`datacenter`/`common`) dient nur der Erkennungs-Zuordnung und ist KEINE "
        "regulatorische Einstufung. Prüfen Sie die tatsächlich anwendbare Regelung, bevor "
        "Sie diesen Entwurf verwenden."
    ),
    "en": (
        "**Important scope note:** this draft assumes your organization is subject to "
        "NIS2's reporting obligation (§32 BSIG in Germany). Financial entities are "
        "typically governed by DORA instead (Regulation (EU) 2022/2554, Art. 19), a "
        "separate reporting regime (usually BaFin, not BSI, as the competent authority). "
        "FENGARDE's internal sector tag (`bank`/`datacenter`/`common`) is a "
        "detection-routing label only, NOT a regulatory classification. Confirm the "
        "actually applicable regime before using this draft."
    ),
}

_LABELS = {
    "de": {
        "title": "NIS2-Meldeentwurf",
        "entity_section": "## Meldende Einrichtung",
        "entity_name": "Name der Einrichtung",
        "entity_class": "Einstufung (wesentlich/wichtig nach NIS2 Anhang I/II, oder anderes Regime)",
        "entity_authority": "Zuständige Behörde",
        "incident_section": "## Vorfall",
        "incident_title": "Bezeichnung",
        "detected_at": "Erkannt am",
        "severity": "Schweregrad (FENGARDE-Regelwerk)",
        "score": "Score (FENGARDE-Regelwerk)",
        "significant": "Einstufung als „erheblicher Sicherheitsvorfall“ (Art. 23 Abs. 3 NIS2)",
        "early_warning_section": "## Angaben zur Erstmeldung",
        "suspected_malicious": "Verdacht auf rechtswidrige/böswillige Handlung?",
        "cross_border": "Möglicher grenzüberschreitender Effekt?",
        "notification_section": "## Angaben zur Meldung",
        "impact": "Erste Bewertung von Schweregrad und Auswirkung",
        "ioc": "Kompromittierungsindikatoren (Indicators of Compromise)",
        "final_section": "## Angaben zum Abschlussbericht",
        "root_cause": "Ursache / Art der Bedrohung",
        "mitigation": "Ergriffene und laufende Abhilfemaßnahmen",
        "source_section": "## Quelle: FENGARDE-Alarm",
        "alert_id": "Alarm-ID",
        "rule": "Regel",
        "triage_status": "Bearbeitungsstatus",
        "note": "Analystennotiz",
        "todo_section": "## Noch zu ergänzende Angaben",
    },
    "en": {
        "title": "NIS2 Notification Draft",
        "entity_section": "## Reporting entity",
        "entity_name": "Entity name",
        "entity_class": "Classification (essential/important under NIS2 Annex I/II, or a different regime)",
        "entity_authority": "Competent authority",
        "incident_section": "## Incident",
        "incident_title": "Title",
        "detected_at": "Detected at",
        "severity": "Severity (FENGARDE rule)",
        "score": "Score (FENGARDE rule)",
        "significant": "'Significant incident' assessment (NIS2 Art. 23(3))",
        "early_warning_section": "## Early-warning fields",
        "suspected_malicious": "Suspected unlawful/malicious act?",
        "cross_border": "Possible cross-border impact?",
        "notification_section": "## Notification fields",
        "impact": "Initial severity/impact assessment",
        "ioc": "Indicators of compromise",
        "final_section": "## Final-report fields",
        "root_cause": "Root cause / threat type",
        "mitigation": "Mitigation measures applied and ongoing",
        "source_section": "## Source: FENGARDE alert",
        "alert_id": "Alert ID",
        "rule": "Rule",
        "triage_status": "Triage status",
        "note": "Analyst note",
        "todo_section": "## Fields an analyst must still provide",
    },
}

_PLACEHOLDER = {"de": "[ANALYST MUSS ANGEBEN]", "en": "[ANALYST MUST PROVIDE]"}


def _ph(lang: str) -> str:
    return _PLACEHOLDER[lang]


def _warn(msg: str) -> None:
    """R3-#43: fail loudly (log) on a silent default-coercion, never raise.
    Import is lazy so the module stays import-light and logging is
    best-effort (a logging outage can't break report generation)."""
    try:
        from shared.log import get_logger  # noqa: PLC0415
        get_logger("ws3-indexer-nis2").warn(msg)
    except Exception:  # noqa: BLE001 - best-effort
        pass


def _fmt_time(epoch_ms) -> str:
    if not isinstance(epoch_ms, (int, float)) or isinstance(epoch_ms, bool):
        return "(unknown)"
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch_ms / 1000))


def _citations() -> list[dict]:
    """Public sources this draft's STRUCTURE is based on -- always the same
    two, since they're the directive/statute itself, not a per-incident
    lookup. Matches contracts/reporting.md's citations shape."""
    return [
        {"celex": "32022L2555", "article": "Article 23",
         "url": "https://eur-lex.europa.eu/eli/dir/2022/2555/oj", "retrieved_at": "2026-07"},
        {"celex": "national-implementation", "article": "§32 BSIG (NIS2UmsuCG)",
         "url": "https://www.gesetze-im-internet.de/bsig_2009/", "retrieved_at": "2026-07"},
    ]


def render_nis2_report(alert: dict, triage: dict, *, stage: str = "notification",
                        lang: str = "de") -> str:
    """Deterministic Markdown draft for one NIS2/§32 BSIG reporting stage.

    ``stage``: one of STAGES (defaults to "notification", the first stage
    with a substantive field set). ``lang``: "de" (default) or "en".
    Unknown values fall back to the defaults rather than raising -- a
    malformed query parameter must degrade gracefully, not break report
    generation. R3-#43: such a coercion is logged loudly (it used to be
    silent, so a typo'd ?stage= silently produced the wrong regulatory
    section)."""
    if stage not in STAGES:
        _warn(f"nis2 report stage {stage!r} is not one of {STAGES}; coercing "
              "to 'notification' default")
        stage = "notification"
    if lang not in LANGUAGES:
        _warn(f"nis2 report lang {lang!r} is not one of {LANGUAGES}; coercing "
              "to 'de' default")
        lang = "de"
    L = _LABELS[lang]
    ph = _ph(lang)

    rule_title = alert.get("rule_title", "(unknown rule)")
    level = alert.get("level", "unknown")
    score = alert.get("score", "unknown")
    when = _fmt_time(alert.get("time"))
    status = triage.get("status", "new")
    note = triage.get("note") or ("(keine)" if lang == "de" else "(none)")

    lines = [
        f"# {L['title']} — {_STAGE_LABEL[lang][stage]}",
        "",
        f"_{_DISCLAIMER[lang]}_",
        "",
        _SCOPE_CAVEAT[lang],
        "",
        L["entity_section"],
        f"- {L['entity_name']}: {ph}",
        f"- {L['entity_class']}: {ph}",
        f"- {L['entity_authority']}: {ph} "
        + ("(z. B. BSI, sofern nicht sektorspezifisch anders zuständig)" if lang == "de"
           else "(e.g. BSI, unless a sector-specific authority applies)"),
        "",
        L["incident_section"],
        f"- {L['incident_title']}: {rule_title}",
        f"- {L['detected_at']}: {when}",
        f"- {L['severity']}: {level}",
        f"- {L['score']}: {score}",
        f"- {L['significant']}: {ph}",
        "",
    ]

    if stage in ("early_warning", "notification", "final_report"):
        lines += [
            L["early_warning_section"],
            f"- {L['suspected_malicious']}: {ph}",
            f"- {L['cross_border']}: {ph}",
            "",
        ]

    if stage in ("notification", "final_report"):
        lines += [
            L["notification_section"],
            f"- {L['impact']}: "
            + (f"Score {score}/100, Schweregrad {level} laut FENGARDE-Korrelation — {ph} (menschliche Bewertung erforderlich)"
               if lang == "de" else
               f"Score {score}/100, severity {level} per FENGARDE correlation — {ph} (human assessment required)"),
            f"- {L['ioc']}: {ph}",
            "",
        ]

    if stage == "final_report":
        lines += [
            L["final_section"],
            f"- {L['root_cause']}: {ph}",
            f"- {L['mitigation']}: "
            + (f"Analystennotiz: {note} — {ph} (vollständige Maßnahmenliste erforderlich)"
               if lang == "de" else
               f"Analyst note: {note} — {ph} (complete list of measures required)"),
            "",
        ]

    lines += [
        L["source_section"],
        f"- {L['alert_id']}: {alert.get('alert_id', '(unknown)')}",
        f"- {L['rule']}: {alert.get('rule_id', '(unknown)')} ({rule_title})",
        f"- {L['triage_status']}: {status}",
        f"- {L['note']}: {note}",
        "",
        L["todo_section"],
        f"- {ph}: " + ("Einstufung als erheblicher Sicherheitsvorfall bestätigen"
                        if lang == "de" else "confirm the significant-incident classification"),
        f"- {ph}: " + ("zuständige Behörde und Meldeweg bestätigen"
                        if lang == "de" else "confirm the competent authority and submission channel"),
        f"- {ph}: " + ("regulatorisches Regime bestätigen (NIS2 vs. DORA vs. anderes)"
                        if lang == "de" else "confirm the applicable regulatory regime (NIS2 vs. DORA vs. other)"),
        "",
        f"_{_DISCLAIMER[lang]}_",
    ]
    return "\n".join(lines)


def build_report(alert: dict, triage: dict, *, stage: str = "notification",
                  lang: str = "de", requested_at: float | None = None) -> dict:
    """Same response envelope as reporting.py's _template_backend (contracts/
    reporting.md's frozen schema) -- this is an additive rendering MODE of
    the same report, not a different contract.

    R3-#42: contracts/nis2-de-schema.json requires `stage`/`language`/
    `entity`/`incident` in the envelope; the generator used to omit all four
    (the entity/incident facts live in the Markdown body as ANALYST place-
    holders, but were never surfaced as structured fields). They are now
    emitted: stage/language are the real, coerced values; entity/incident
    carry the same explicit placeholders the rendered body does -- nothing
    fabricated. R3-#43: an invalid stage/lang is logged loudly on coercion."""
    if stage not in STAGES:
        _warn(f"nis2 build_report stage {stage!r} is not one of {STAGES}; "
              "coercing to 'notification' default")
        stage = "notification"
    if lang not in LANGUAGES:
        _warn(f"nis2 build_report lang {lang!r} is not one of {LANGUAGES}; "
              "coercing to 'de' default")
        lang = "de"
    requested_at = time.time() if requested_at is None else requested_at
    ph = _ph(lang)
    return {
        "report_id": f"{alert.get('alert_id')}:report",
        "alert_id": alert.get("alert_id"),
        "format": "markdown",
        "body": render_nis2_report(alert, triage, stage=stage, lang=lang),
        "status": "draft",
        "disclaimer": _DISCLAIMER[lang],
        "generated_at": int(requested_at * 1000),
        "backend": "template-nis2-de",
        "backend_degraded": False,
        "citations": _citations(),
        # R3-#42: satisfy contracts/nis2-de-schema.json's required envelope.
        "stage": stage,
        "language": lang,
        "entity": {
            "name": ph,
            "sector_classification": ph,
            "competent_authority": ph,
        },
        "incident": {
            "title": alert.get("rule_title") or "(unknown rule)",
            "detected_at": _fmt_time(alert.get("time")),
            "severity": alert.get("level") or "unknown",
            "significant_incident_assessment": ph,
            "suspected_malicious": None,   # null = not yet determined (Art. 23(4)(a))
            "cross_border_impact": None,   # null = not yet determined (Art. 23(4)(a))
            "impact_assessment": ph,
            "indicators_of_compromise": [],
            "root_cause": ph,
            "mitigation_measures": ph,
        },
    }


# ---------------------------------------------------------------------------
# Phase 5 (2026-09-04): incident-level draft, from an evidence package.
#
# Deliberately NOT built on build_report() above or contracts/reporting.md's
# frozen alert-scoped seam -- that schema's response is hardcoded
# report_id: "{alert_id}:report" and is a real cross-repo contract
# fengarde-sec's paid backend also implements; widening it to carry N
# alerts would mean breaking or version-coordinating that consumer. This is
# a genuinely separate, additive surface (own report_id format, own caller
# in triage_api.py's route_get_incident_report -- not reachable through
# POST/GET /alerts/{id}/report). See contracts/reporting.md's own "Incident-
# level report (Phase 5)" section for the seam's documentation.
#
# to_reporting_payload() (evidence_package.py) is NOT used here either --
# it deliberately collapses a package to its primary_alert_id for the
# alert-scoped seam. This reads the package's raw blocks directly so every
# member alert (and the incident graph) survives into the narrative.
# ---------------------------------------------------------------------------

def _event_id_to_alert(alerts: list[dict]) -> dict:
    """event_id -> the alert that lists it in its own event_ids -- the join
    that lets an incident-graph edge (which carries event_id, per ADR-010) be
    attributed to the alert/rule whose evidence produced it."""
    out: dict[str, dict] = {}
    for a in alerts:
        for eid in (a.get("event_ids") or []):
            out[str(eid)] = a
    return out


def _timeline_steps(alerts: list[dict], graph: dict | None) -> list[dict]:
    """The incident timeline: every graph ENTITY edge, every ADR-012 key LINK and every member alert that neither
    names, ordered by event time (ADR-011; an item without a time sorts last, ties keep input order). Each step
    carries its ADR-012 kind from ``evidence_kind`` -- the same rules the console's evidence panel uses -- so the
    prose never claims more than the data: an entity edge is ``entity-linked``, a link is ``key-linked`` or, only
    when every ADR-012 condition holds, ``causal``. With no graph the timeline is the alerts in arrival order, with
    no kind (roadmap S10, owner decision 2026-12-01; was a "Causal timeline" listing only edge-bearing alerts)."""
    steps: list[dict] = []
    covered: set = set()
    if graph:
        nodes = {n.get("entity_id"): n for n in (graph.get("nodes") or [])}
        ev2alert = _event_id_to_alert(alerts)
        for e in graph.get("edges") or []:
            alert = ev2alert.get(str(e.get("event_id")))
            if alert is not None:
                covered.add(id(alert))
            frm = nodes.get(e.get("from"), {})
            to = nodes.get(e.get("to"), {})
            steps.append({
                "type": "edge", "ts_ms": e.get("ts_ms"), "verdict": evidence_kind.edge_verdict(e),
                "edge_kind": e.get("kind"),
                "from_label": frm.get("label") or frm.get("entity_value") or e.get("from"),
                "to_label": to.get("label") or to.get("entity_value") or e.get("to"),
                "rule_title": alert.get("rule_title") if alert else None,
                "level": alert.get("level") if alert else None,
                "alert_id": alert.get("alert_id") if alert else None,
            })
        by_prov: dict = {}
        for a in alerts:
            pid = evidence_kind.provenance_event_id(a)
            if pid is not None:
                by_prov.setdefault(pid, a)
        for lk in graph.get("links") or []:
            if not isinstance(lk, dict):
                continue
            fa, ta = by_prov.get(str(lk.get("from_event_id"))), by_prov.get(str(lk.get("to_event_id")))
            for end_alert in (fa, ta):
                if end_alert is not None:
                    covered.add(id(end_alert))
            steps.append({
                "type": "link", "ts_ms": lk.get("from_ts_ms") if lk.get("from_ts_ms") is not None else lk.get("to_ts_ms"),
                "verdict": evidence_kind.link_verdict(lk),
                "basis": lk.get("basis"), "trust": lk.get("trust"), "order": lk.get("order"),
                "hops": lk.get("hops"), "grade": lk.get("grade"),
                "from_rule": fa.get("rule_title") if fa else None, "to_rule": ta.get("rule_title") if ta else None,
                "from_event_id": lk.get("from_event_id"), "to_event_id": lk.get("to_event_id"),
            })
    for a in alerts:
        if id(a) not in covered:
            steps.append({"type": "alert", "ts_ms": a.get("time"), "verdict": None,
                          "rule_title": a.get("rule_title"), "level": a.get("level"), "alert_id": a.get("alert_id")})
    return sorted(steps, key=lambda x: (x["ts_ms"] is None, x["ts_ms"] or 0))


# The four kind names are ADR-012's fixed vocabulary and stay verbatim in both languages (as in the console).
# The word for the strongest kind appears in a draft ONLY when a link actually is that kind (test_nis2_timeline_kinds).
_INCIDENT_LABELS: dict[str, dict[str, Any]] = {
    "de": {"timeline": "## Zeitlicher Ablauf", "timeline_note": (
               "Reihenfolge nach Ereigniszeit (Kanten und Verknüpfungen des WS-8-Graphen, ADR-011); fällt auf die "
               "Reihenfolge des Alarmeingangs zurück, falls kein Graph vorliegt. Jede Zeile nennt ihre Art nach ADR-012."),
           "gloss": {
               "entity-linked": ("entity-linked: beide Entitäten erscheinen gemeinsam in einem Alarm; das sagt nichts "
                                 "über Reihenfolge oder Ursprung."),
               "key-linked": ("key-linked: beide Alarme tragen denselben Prozess-, Netzwerkfluss- oder "
                              "Agentensitzungs-Schlüssel (ADR-012), aber der Absender ist nicht beobachtet (Scope "
                              "behauptet), die Reihenfolge ist offen oder widerspricht dem Schlüssel (conflict), oder "
                              "der Schlüssel ist vom Agenten deklariert."),
               "causal": ("causal: gemeinsamer Schlüssel, Reihenfolge nicht widersprüchlich, jeder Schritt über "
                          "einen Schlüssel verknüpft, Absender beobachtet (ADR-012 Abschnitt 1)."),
               "reconstructed": ("rekonstruiert: FENGARDE hat Host, Prozess-ID und Startzeit beider Ereignisse "
                                 "abgeglichen; das Quell-Log enthält keine eindeutige Prozess-ID. Das ist eine "
                                 "Rekonstruktion, kein kausaler Nachweis (nicht bewertet)."),
               "same_process": ("gleiches Programm: beide Alarme stammen vom selben Prozess (gleicher Prozess-"
                                "Schlüssel). Das heißt nicht, dass ein Alarm den anderen verursacht hat (ADR-012)."),
           },
           "kind_names": {"reconstructed": "rekonstruiert"},
           "grades": {"lifetime_tracked": "Lebensdauer des Elternprozesses verfolgt",
                      "lifetime_untracked": ("Lebensdauer des Elternprozesses nicht verfolgt (keine "
                                             "Prozessende-Ereignisse von diesem Host)")},
           "via_unalerted": lambda n: f"über {n} {'Prozess' if n == 1 else 'Prozesse'} ohne Alarm",
           "no_link": "keine Verknüpfung im Graphen", "mitre_label": "MITRE-Label",
           "bases": {"process_tree": "Prozessbaum", "network_flow": "Netzwerkfluss", "agent_session": "Agentensitzung",
                     "logon_session": "Anmeldesitzung",
                     "process_reconstructed": "rekonstruierte Prozessverknüpfung",
                     "same_process": "gleiches Programm"},
           "scope": "Scope", "order": "Reihenfolge", "declared": "vom Agenten deklariert",
           "evidence_section": "## Beweispaket", "chain": "Hash-Kette", "chain_states": ("intakt", "unterbrochen"),
           "seal": "Versiegelung", "seal_none": "keine Alarme oder Ereignisse im Paket",
           "seal_proven": lambda n: f"nachgewiesen für alle {n} Alarme und Ereignisse",
           "in_package": " im Paket", "completeness": "Vollständigkeit",
           "complete": "alle vom Vorfall genannten Alarme und alle von diesen genannten Ereignisse sind im Paket",
           "incomplete": "unvollständig: ",
           "gaps": {"alerts": "vom Vorfall genannte(r) Alarm(e) fehlen im Paket",
                    "events": "von den Alarmen genannte(s) Ereignis(se) fehlen im Paket",
                    "alerts_without_events": "Alarm(e) nennen kein Ereignis"},
           "capped": lambda n: ("gekürzt: der Vorfall hat seine Obergrenze erreicht, ältere Alarme sind nicht mehr "
                               f"aufgeführt ({n} behalten)"),
           "older": ("gekürzt: ältere Alarme fehlen (kein aufgeführter Alarm trägt den ersten Zeitpunkt des Vorfalls "
                     "oder jede seiner Taktiken)"),
           "starts": lambda s: (f"Hinweis: Der Vorfall beginnt {s} s vor seinem frühesten aufgeführten Alarm. Meist "
                                "wurde dieser Alarm mit späterem Zeitpunkt erneut ausgelöst; ein Alarm, der den "
                                "Vorfall verlassen hat, ist nicht auszuschließen"),
           "uncited": lambda n: f"bis zu {n} weitere Ereignisse haben die Alarme nicht genannt (Obergrenze je Alarm)",
           "seal_open": lambda k, n: f"nicht nachgewiesen für {k} von {n} Alarmen und Ereignissen",
           "seal_states": {"invalid": "Prüfung fehlgeschlagen", "mismatch": "nach der Versiegelung geändert",
                           "superseded": "nicht die neueste versiegelte Fassung", "unverified": "nicht bestätigt",
                           "pending": "noch von keinem Checkpoint erfasst", "unsealed": "nicht versiegelt"},
           "evidence_id": "Paket-ID", "evidence_blocks": "Blöcke"},
    "en": {"timeline": "## Timeline of the incident", "timeline_note": (
               "Ordered by event time (WS-8 graph edges and links, ADR-011); falls back to alert-arrival order when "
               "no graph exists. Each line names its kind in ADR-012's terms."),
           "gloss": {
               "entity-linked": ("entity-linked: both entities appear together in one alert; this says nothing "
                                 "about order or origin."),
               "key-linked": ("key-linked: both alerts carry the same process, network-flow or agent-session key "
                              "(ADR-012), but the sender is not observed (scope asserted), the order is open or "
                              "contradicts the key (conflict), or the key is declared by the agent."),
               "causal": ("causal: shared key, order not contradicted, every hop keyed, sender observed "
                          "(ADR-012 section 1)."),
               "reconstructed": ("reconstructed: FENGARDE matched host, process ID and start time between the two "
                                 "events; the source log carries no unique process ID. This is a reconstruction, not "
                                 "causal evidence (ungraded)."),
               "same_process": ("same program: one process raised both alerts (same process key). This does not say "
                                "that one alert caused the other (ADR-012)."),
           },
           "kind_names": {"reconstructed": "reconstructed"},
           "grades": {"lifetime_tracked": "parent lifetime tracked",
                      "lifetime_untracked": "parent lifetime not tracked (no process-exit events from this host)"},
           "via_unalerted": lambda n: f"via {n} unalerted process{'' if n == 1 else 'es'}",
           "no_link": "no graph link", "mitre_label": "MITRE label",
           "bases": {"process_tree": "process tree", "network_flow": "network flow", "agent_session": "agent session",
                     "logon_session": "logon session", "process_reconstructed": "reconstructed process link",
                     "same_process": "same program"},
           "scope": "scope", "order": "order", "declared": "declared by the agent",
           "evidence_section": "## Evidence package", "chain": "Hash chain", "chain_states": ("intact", "broken"),
           "seal": "Seal", "seal_none": "no alerts or events in the package",
           "seal_proven": lambda n: f"proven for all {n} alerts and events",
           "in_package": " in the package", "completeness": "Completeness",
           "complete": "every alert the incident names and every event those alerts cite is in the package",
           "incomplete": "incomplete: ",
           "gaps": {"alerts": "alert(s) the incident names are not in the package",
                    "events": "event(s) the alerts cite are not in the package",
                    "alerts_without_events": "alert(s) cite no event"},
           "capped": lambda n: ("cut: the incident reached its member cap, older alerts are no longer listed "
                               f"({n} kept)"),
           "older": ("cut: older alerts are missing (no listed alert carries the incident's first time or each of its "
                     "tactics)"),
           "starts": lambda s: (f"Note: the incident starts {s} s before its earliest listed alert. Usually that alert "
                                "was raised again with a later time; an alert that left the incident cannot be ruled "
                                "out"),
           "uncited": lambda n: f"the alerts did not cite up to {n} further events (per-alert cap)",
           "seal_open": lambda k, n: f"not proven for {k} of {n} alerts and events",
           "seal_states": {"invalid": "check failed", "mismatch": "changed after sealing",
                           "superseded": "not the newest sealed version", "unverified": "not confirmed",
                           "pending": "not covered by a checkpoint yet", "unsealed": "not sealed"},
           "evidence_id": "Package ID", "evidence_blocks": "Blocks"},
}


def _step_line(s: dict, IL: dict, ph: str) -> str:
    when = _fmt_time(s["ts_ms"])
    if s["type"] == "edge":
        detail = f"`{s['edge_kind']}`" if s.get("edge_kind") else ""
        if "tacticLabel" in s["verdict"]["reasons"]:
            detail += f", {IL['mitre_label']}"
        who = f"{s['from_label']} → {s['to_label']}"
        inner = ", ".join(x for x in (detail, who) if x)
        return f"- **{when}** — {s['verdict']['kind']} ({inner}): {s['rule_title'] or ph} ({s['level'] or '?'})"
    if s["type"] == "link":
        v = s["verdict"]
        basis = IL["bases"].get(s.get("basis"), s.get("basis") or "?")
        inner = f"{basis}, {IL['scope']} {s.get('trust') or '?'}, {IL['order']} {s.get('order') or '?'}"
        if v["declared"]:
            inner += f"; {IL['declared']}"
        if v["kind"] == "reconstructed":
            grade = s.get("grade") if s.get("grade") in IL["grades"] else "lifetime_untracked"
            inner += f"; {IL['grades'][grade]}"
            hops = s.get("hops")
            if isinstance(hops, int) and not isinstance(hops, bool) and hops > 1:
                inner += f"; {IL['via_unalerted'](hops - 1)}"
        frm = s.get("from_rule") or s.get("from_event_id") or ph
        to = s.get("to_rule") or s.get("to_event_id") or ph
        kind = IL["kind_names"].get(v["kind"], v["kind"])
        arrow = "↔" if s.get("basis") == evidence_kind.SAME_PROCESS_BASIS else "→"  # no direction to show
        return f"- **{when}** — {kind} ({inner}): {frm} {arrow} {to}"
    return f"- **{when}** — {IL['no_link']}: {s['rule_title'] or ph} ({s['level'] or '?'})"


def _gaps(pkg: dict) -> dict[str, list[str]]:
    """What the incident and its alerts name and the package does not hold, by kind; {} when nothing.
    Recomputed from the blocks, like the offline verifier does."""
    blocks = pkg.get("blocks")
    missing = evidence_package.missing_events_of(blocks)
    gaps = {"alerts": evidence_package.missing_alerts_of(blocks), "events": list(missing["event_ids"]),
            "alerts_without_events": [str(a["alert_id"]) for a in missing["alerts_without_evidence"]]}
    return gaps if any(gaps.values()) else {}


def _ids(ids: list[str]) -> str:
    """The first ten ids as inline code; an id can hold anything, so no backtick or line break gets out."""
    shown = ", ".join("`" + " ".join(i.split()).replace("`", "'") + "`" for i in ids[:10])
    return shown + (", ..." if len(ids) > 10 else "")


def _partial(pkg: dict) -> bool:
    """Whether the package is less than the incident: something named is not in it, or a cap cut it."""
    return bool(_gaps(pkg)) or evidence_package.is_cut(evidence_package.cut_of(pkg.get("blocks")))


def _completeness_line(pkg: dict, IL: dict) -> str:
    parts = [f"{len(ids)} {IL['gaps'][kind]} ({_ids(ids)})" for kind, ids in _gaps(pkg).items() if ids]
    cut = evidence_package.cut_of(pkg.get("blocks"))
    if cut["member_cap_reached"]:
        parts.append(IL["capped"](cut["alerts_kept"]))
    if cut["older_alerts_missing"]:
        parts.append(IL["older"])
    if cut["uncited_events"]:
        parts.append(IL["uncited"](cut["uncited_events"]))
    line = IL["incomplete"] + "; ".join(parts) if parts else IL["complete"]
    early = evidence_package.starts_before_alerts(pkg.get("blocks"))
    return f"{line}. {IL['starts'](early)}" if early else line


def _seal_line(counts: dict[str, int], IL: dict, gap: bool) -> str:
    """What the package's seal statuses prove, one count per status that is not `sealed`. With a gap
    or a cut incident, "all" means those the package holds."""
    total = sum(counts.values())
    if not total:
        return IL["seal_none"]
    unproven = total - counts.get("sealed", 0)
    if not unproven:
        return IL["seal_proven"](total) + (IL["in_package"] if gap else "")
    parts = [f"{counts[s]} × {text} (`{s}`)" for s, text in IL["seal_states"].items() if counts.get(s)]
    return f"{IL['seal_open'](unproven, total)}: {', '.join(parts)}"


def render_incident_report(pkg: dict, chain_intact: bool, *, lang: str = "de") -> str:
    if lang not in LANGUAGES:
        _warn(f"nis2 render_incident_report lang {lang!r} is not one of {LANGUAGES}; "
              "coercing to 'de' default")
        lang = "de"
    L = _LABELS[lang]
    IL = _INCIDENT_LABELS[lang]
    ph = _ph(lang)

    blocks = pkg.get("blocks") or []
    incident: dict = next((b["content"] for b in blocks if b.get("type") == "incident"), {})
    alerts = [b["content"] for b in blocks if b.get("type") == "alert"]
    graph = next((b["content"] for b in blocks if b.get("type") == "graph"), None)
    steps = _timeline_steps(alerts, graph)

    step_lines = [_step_line(st, IL, ph) for st in steps]
    timeline = "\n".join(step_lines) if step_lines else f"- {ph}"
    # one gloss per kind that actually occurs, in ADR-012's order; never a gloss for a kind the draft does not use
    # a same_process link has its own gloss: the key-linked one (flow key, open order, ...) does not describe it
    present = {"same_process" if st.get("basis") == evidence_kind.SAME_PROCESS_BASIS else st["verdict"]["kind"]
               for st in steps if st.get("verdict")}
    order = ("entity-linked", "reconstructed", "same_process", "key-linked", "causal")
    glosses = [IL["gloss"][k] for k in order if k in present]

    lines = [
        f"# {L['title']} — Incident",
        "",
        f"_{_DISCLAIMER[lang]}_",
        "",
        _SCOPE_CAVEAT[lang],
        "",
        L["entity_section"],
        f"- {L['entity_name']}: {ph}",
        f"- {L['entity_class']}: {ph}",
        f"- {L['entity_authority']}: {ph}",
        "",
        L["incident_section"],
        f"- {L['incident_title']}: {incident.get('entity_value') or ph} "
        f"({incident.get('entity_type') or ph})",
        f"- {L['detected_at']}: {_fmt_time(incident.get('first_seen'))}",
        f"- {L['severity']}: {incident.get('severity') or 'unknown'}",
        f"- {L['significant']}: {ph}",
        "",
        IL["timeline"],
        IL["timeline_note"],
        *[f"- {g}" for g in glosses],
        "",
        timeline,
        "",
        IL["evidence_section"],
        f"- {IL['chain']}: {IL['chain_states'][0 if chain_intact else 1]}",
        f"- {IL['seal']}: {_seal_line(evidence_package.seal_counts(pkg), IL, _partial(pkg))}",
        f"- {IL['completeness']}: {_completeness_line(pkg, IL)}",
        f"- {IL['evidence_id']}: `{pkg.get('package_id', ph)}`",
        f"- {IL['evidence_blocks']}: {(pkg.get('chain') or {}).get('block_count', 0)}",
    ]
    return "\n".join(lines)


def build_incident_report(pkg: dict, chain_intact: bool, *, lang: str = "de",
                          requested_at: float | None = None) -> dict:
    """The incident-level draft's own envelope -- own report_id format
    (never `{alert_id}:report`, contracts/reporting.md's frozen shape),
    own required fields. `chain_intact` must come from a caller that has
    ALREADY run evidence_package.verify_evidence_package(pkg) -- this
    function renders what it's told, it does not re-verify (same "verify
    before serving, not after" discipline the evidence route itself
    holds, kept in the caller so this stays a pure renderer).

    An intact chain only shows that the package is consistent.
    `evidence_verified` is true when, besides, the package holds every alert the incident names and
    every event those alerts cite (`evidence_gaps` names what is missing), no cap cut the incident
    (`evidence_cut` says which did; `evidence_complete` needs both) and every alert and event in it is
    `sealed` (evidence_seal.plan checked them); `evidence_seals` counts them."""
    if lang not in LANGUAGES:
        _warn(f"nis2 build_incident_report lang {lang!r} is not one of "
              f"{LANGUAGES}; coercing to 'de' default")
        lang = "de"
    requested_at = time.time() if requested_at is None else requested_at
    incident_id = pkg.get("incident_id")
    seals = evidence_package.seal_counts(pkg)
    gaps = _gaps(pkg)
    cut = evidence_package.cut_of(pkg.get("blocks"))
    whole = not gaps and not evidence_package.is_cut(cut)
    return {
        "report_id": f"{incident_id}:incident-report",
        "incident_id": incident_id,
        "format": "markdown",
        "body": render_incident_report(pkg, chain_intact, lang=lang),
        "status": "draft",
        "disclaimer": _DISCLAIMER[lang],
        "generated_at": int(requested_at * 1000),
        "backend": "template-nis2-incident-de",
        "evidence_verified": chain_intact and whole and set(seals) == {"sealed"},
        "evidence_chain_intact": chain_intact,
        "evidence_seals": seals,
        "evidence_complete": whole,
        "evidence_gaps": {"alerts": [], "events": [], "alerts_without_events": [], **gaps},
        "evidence_cut": cut,
        "evidence_package_id": pkg.get("package_id"),
        "language": lang,
        "citations": _citations(),
    }
