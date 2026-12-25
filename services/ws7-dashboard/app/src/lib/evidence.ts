// What a graph edge or link actually is, in ADR-012's fixed vocabulary
// (docs/design/adr/012-causal-evidence-keys.md, section 1 and the claim-wording table).
//
//   entity-linked  shared actor/ip/device in one alert (every entity edge, forever)
//   time-ordered   ADR-011 intervals strictly ordered, no key (a path through an entity edge at best)
//   reconstructed  ADR-012 S13: FENGARDE rebuilt a parent-to-child link from host, process id and start time
//                  (Windows 4688 without Sysmon). A terminal tier: never causal, whatever trust or order say
//   key-linked     an accepted key joins the two alerts, but not every causal condition holds
//   causal         key condition + order condition + every hop keyed, at scope trust "observed"
//
// The derivation is strict and fails closed: an unknown basis, trust or order never upgrades.
import type { GraphEdge, GraphLink } from "../data/api";

export type Kind = "entity-linked" | "time-ordered" | "reconstructed" | "key-linked" | "causal";
export type Reason =
  | "entityEdge"        // an entity edge is never causal (ADR-012 s.1)
  | "tacticLabel"       // its typed kind comes from a MITRE tactic label, not evidence
  | "noAcceptedKey"     // basis outside process_tree / network_flow / agent_session
  | "logonNoBootEpoch"  // logon_session: not claimable until a boot-epoch source exists
  | "sameProgram"       // same_process: one process raised both alerts, which says no cause
  | "scopeAsserted"     // scope comes only from the log record, sender not authenticated
  | "scopeNotObserved"  // weaker than observed for another reason (e.g. a declared endpoint)
  | "declaredByAgent"   // agent_session: the id is set by the monitored agent itself
  | "orderConflict"     // the directed pair is logged in reverse
  | "orderUnknown"      // an event time is missing, the order cannot be checked
  | "orderConcurrent"   // tie on a symmetric basis: key-linked, not ordered
  | "pathEntityHop"     // a path hop is an entity edge
  | "pathHopNotCausal"  // a path hop is a key link that is not causal itself
  | "pathTooLong"       // longer than ADR-012's maximum of 8 hops
  | "reconstructedByFengarde" // S13: rebuilt from host + process id + start time, not a key the source assigned
  | "lifetimeUntracked";      // S13: the parent's lifetime is not tracked (no process-exit events from the host)

export interface Verdict { kind: Kind; declared: boolean; reasons: Reason[] }

export const BASES = ["process_tree", "network_flow", "agent_session"] as const;
/** ADR-012 S13: the reconstructed tier's basis. Deliberately NOT in BASES (it is never a key basis). */
export const RECONSTRUCTED_BASIS = "process_reconstructed";
export type Basis = (typeof BASES)[number];
/** ADR-012 amendment 2026-12-25: "the same program". Deliberately NOT in BASES: it never reads causal. */
export const SAME_PROCESS_BASIS = "same_process";
const DIRECTED: ReadonlySet<string> = new Set(["process_tree"]);
/** WS-8 typed edge kinds, all derived from MITRE tactic/technique labels (correlator.py::_typed_kind). */
export const TACTIC_KINDS: ReadonlySet<string> = new Set(["caused_by", "invoked", "authenticated_as", "wrote_to", "changed"]);
export const MAX_HOPS = 8;
const RANK: Record<Kind, number> = { "entity-linked": 0, "time-ordered": 1, reconstructed: 2, "key-linked": 3, causal: 4 };

export function edgeVerdict(e: GraphEdge): Verdict {
  return { kind: "entity-linked", declared: false, reasons: TACTIC_KINDS.has(e.kind) ? ["entityEdge", "tacticLabel"] : ["entityEdge"] };
}

export function linkVerdict(l: GraphLink): Verdict {
  // S13: terminal tier. No trust, order or grade upgrades it; only a different source (Sysmon) gives a key link.
  if (l.basis === RECONSTRUCTED_BASIS) {
    const reasons: Reason[] = ["reconstructedByFengarde"];
    if (l.grade !== "lifetime_tracked") reasons.push("lifetimeUntracked"); // unknown grades fail closed too
    return { kind: "reconstructed", declared: false, reasons };
  }
  if (l.basis === SAME_PROCESS_BASIS) {
    const reasons: Reason[] = ["sameProgram"];
    if (l.trust === "declared") reasons.push("scopeNotObserved");
    else if (l.trust !== "observed") reasons.push("scopeAsserted");
    if (l.order === "conflict") reasons.push("orderConflict");
    else if (l.order !== "forward" && l.order !== "concurrent") reasons.push("orderUnknown");
    return { kind: "key-linked", declared: l.trust === "declared", reasons };
  }
  if (l.basis === "logon_session") return { kind: "entity-linked", declared: false, reasons: ["logonNoBootEpoch"] };
  if (!(BASES as readonly string[]).includes(l.basis)) return { kind: "entity-linked", declared: false, reasons: ["noAcceptedKey"] };
  const reasons: Reason[] = [];
  const agent = l.basis === "agent_session";
  // Agent sessions are self-declared: always "declared by the agent", never causal, whatever the trust says.
  if (agent) reasons.push("declaredByAgent");
  else if (l.trust === "declared") reasons.push("scopeNotObserved");
  else if (l.trust !== "observed") reasons.push("scopeAsserted"); // "asserted" and anything unknown
  if (l.order === "conflict") reasons.push("orderConflict");
  else if (l.order === "concurrent") { if (!DIRECTED.has(l.basis)) reasons.push("orderConcurrent"); } // ADR-012 s.1 cond. 2: a tie is allowed on a directed basis
  else if (l.order !== "forward") reasons.push("orderUnknown"); // "unordered" and anything unknown
  return { kind: reasons.length ? "key-linked" : "causal", declared: agent || l.trust === "declared", reasons };
}

export type Hop = { edge: GraphEdge } | { link: GraphLink };
const span = (h: Hop): [number | null | undefined, number | null | undefined] =>
  "edge" in h ? [h.edge.first_ts_ms, h.edge.last_ts_ms] : [h.link.from_ts_ms, h.link.to_ts_ms];

/** A path is causal only if EVERY hop is a causal key link (ADR-012 s.1 condition 3), at most 8 hops.
 *  A path through an entity edge is at best time-ordered (every hop timed and strictly ordered), else entity-linked. */
export function pathVerdict(hops: Hop[]): Verdict {
  if (hops.length === 0) return { kind: "entity-linked", declared: false, reasons: ["noAcceptedKey"] };
  const reasons = new Set<Reason>();
  let declared = false;
  if (hops.some((h) => "edge" in h)) {
    reasons.add("pathEntityHop");
    let ordered = true;
    for (let i = 0; i < hops.length; i++) {
      const [a, b] = span(hops[i]);
      if (a == null || b == null) { ordered = false; break; }
      if (i > 0) { const prevEnd = span(hops[i - 1])[1]; if (prevEnd == null || !(prevEnd < a)) { ordered = false; break; } }
    }
    for (const h of hops) if ("link" in h && linkVerdict(h.link).declared) declared = true;
    if (hops.length > MAX_HOPS) reasons.add("pathTooLong");
    return { kind: ordered ? "time-ordered" : "entity-linked", declared, reasons: [...reasons] };
  }
  let kind: Kind = "causal";
  for (const h of hops) {
    const v = linkVerdict((h as { link: GraphLink }).link);
    if (RANK[v.kind] < RANK[kind]) kind = v.kind;
    if (v.declared) declared = true;
    if (v.kind !== "causal") { reasons.add("pathHopNotCausal"); v.reasons.forEach((r) => reasons.add(r)); }
  }
  if (hops.length > MAX_HOPS) { reasons.add("pathTooLong"); if (kind === "causal") kind = "key-linked"; }
  return { kind, declared, reasons: [...reasons] };
}

/** A 16-hex key digest shortened for display; the full value stays available as a tooltip. */
export const shortHash = (h: string) => (h.length > 8 ? `${h.slice(0, 8)}…` : h);
