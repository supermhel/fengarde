import { describe, expect, it } from "vitest";
import type { GraphEdge, GraphLink } from "../data/api";
import { edgeVerdict, linkVerdict, pathVerdict, shortHash } from "./evidence";

const link = (over: Partial<GraphLink> = {}): GraphLink => ({
  from_event_id: "ev-1", to_event_id: "ev-2", basis: "process_tree", order: "forward",
  from_ts_ms: 1000, to_ts_ms: 2000, trust: "observed", ...over,
});
const edge = (over: Partial<GraphEdge> = {}): GraphEdge => ({
  from: "a", to: "b", kind: "used_ip", event_id: "ev-1", ts_ms: 1500, first_ts_ms: 1500, last_ts_ms: 1500, ...over,
});

describe("linkVerdict (ADR-012 s.1)", () => {
  it("is causal only for a keyed, forward, observed process_tree or network_flow link", () => {
    expect(linkVerdict(link())).toEqual({ kind: "causal", declared: false, reasons: [] });
    expect(linkVerdict(link({ basis: "network_flow" })).kind).toBe("causal");
  });
  it("allows a tie on the directed process_tree basis (condition 2), not on a symmetric one", () => {
    expect(linkVerdict(link({ order: "concurrent", to_ts_ms: 1000 })).kind).toBe("causal");
    expect(linkVerdict(link({ basis: "network_flow", order: "concurrent" }))).toEqual({ kind: "key-linked", declared: false, reasons: ["orderConcurrent"] });
  });
  it("caps an asserted scope at key-linked", () => {
    expect(linkVerdict(link({ trust: "asserted" }))).toEqual({ kind: "key-linked", declared: false, reasons: ["scopeAsserted"] });
  });
  it("treats a declared trust on a non-agent basis as not observed", () => {
    expect(linkVerdict(link({ trust: "declared" }))).toEqual({ kind: "key-linked", declared: true, reasons: ["scopeNotObserved"] });
  });
  it("fails closed on an unknown trust or order", () => {
    expect(linkVerdict(link({ trust: "trusted-by-me" })).reasons).toEqual(["scopeAsserted"]);
    expect(linkVerdict(link({ order: "backwards?" })).reasons).toEqual(["orderUnknown"]);
  });
  it("never labels a conflict order causal, even when observed", () => {
    expect(linkVerdict(link({ order: "conflict", from_ts_ms: 3000 }))).toEqual({ kind: "key-linked", declared: false, reasons: ["orderConflict"] });
  });
  it("needs both event times: unordered is key-linked", () => {
    expect(linkVerdict(link({ order: "unordered", to_ts_ms: null })).reasons).toEqual(["orderUnknown"]);
  });
  it("shows an agent session as declared by the agent and never causal, whatever its trust", () => {
    expect(linkVerdict(link({ basis: "agent_session", trust: "declared" }))).toEqual({ kind: "key-linked", declared: true, reasons: ["declaredByAgent"] });
    expect(linkVerdict(link({ basis: "agent_session", trust: "observed" })).kind).toBe("key-linked");
  });
  it("collects every shortfall, not only the first", () => {
    expect(linkVerdict(link({ trust: "asserted", order: "conflict" })).reasons).toEqual(["scopeAsserted", "orderConflict"]);
  });
  it("gives a key outside the accepted table, and logon_session, no more than entity-linked", () => {
    expect(linkVerdict(link({ basis: "logon_session" }))).toEqual({ kind: "entity-linked", declared: false, reasons: ["logonNoBootEpoch"] });
    expect(linkVerdict(link({ basis: "pid_only" }))).toEqual({ kind: "entity-linked", declared: false, reasons: ["noAcceptedKey"] });
  });
});

describe("same-program links (ADR-012 amendment 2026-12-25)", () => {
  const same = (over: Partial<GraphLink> = {}) => link({ basis: "same_process", ...over });
  it("is key-linked at most, at any trust or order", () => {
    expect(linkVerdict(same())).toEqual({ kind: "key-linked", declared: false, reasons: ["sameProgram"] });
    expect(linkVerdict(same({ trust: "asserted", order: "unordered" })).reasons).toEqual(["sameProgram", "scopeAsserted", "orderUnknown"]);
  });
  it("never lifts a path to causal", () => {
    expect(pathVerdict([{ link: link() }, { link: same() }]).kind).toBe("key-linked");
  });
});

describe("edgeVerdict", () => {
  it("keeps every entity edge entity-linked, and flags tactic-derived kinds as labels", () => {
    expect(edgeVerdict(edge())).toEqual({ kind: "entity-linked", declared: false, reasons: ["entityEdge"] });
    expect(edgeVerdict(edge({ kind: "caused_by" })).reasons).toEqual(["entityEdge", "tacticLabel"]);
    expect(edgeVerdict(edge({ kind: "invoked", evidence_count: 99 })).kind).toBe("entity-linked");
  });
});

describe("pathVerdict (condition 3: every hop keyed)", () => {
  it("is causal when every hop is a causal link", () => {
    expect(pathVerdict([{ link: link() }, { link: link({ from_ts_ms: 2000, to_ts_ms: 3000 }) }]).kind).toBe("causal");
  });
  it("a mixed path through an entity edge is never causal (time-ordered at best)", () => {
    const mixed = pathVerdict([{ link: link() }, { edge: edge({ first_ts_ms: 2500, last_ts_ms: 2600 }) }]);
    expect(mixed).toEqual({ kind: "time-ordered", declared: false, reasons: ["pathEntityHop"] });
    // overlapping or untimed hops: not even time-ordered
    expect(pathVerdict([{ link: link() }, { edge: edge({ first_ts_ms: 1500 }) }]).kind).toBe("entity-linked");
    expect(pathVerdict([{ edge: edge({ first_ts_ms: null, last_ts_ms: null }) }, { link: link() }]).kind).toBe("entity-linked");
  });
  it("one weak hop caps the whole path and says why", () => {
    const v = pathVerdict([{ link: link() }, { link: link({ trust: "asserted", from_ts_ms: 2000, to_ts_ms: 3000 }) }]);
    expect(v.kind).toBe("key-linked");
    expect(v.reasons).toEqual(["pathHopNotCausal", "scopeAsserted"]);
    const d = pathVerdict([{ link: link() }, { link: link({ basis: "agent_session", trust: "declared" }) }]);
    expect(d.declared).toBe(true);
    expect(d.kind).toBe("key-linked");
  });
  it("caps paths longer than 8 hops", () => {
    const hops = Array.from({ length: 9 }, () => ({ link: link() }));
    expect(pathVerdict(hops)).toEqual({ kind: "key-linked", declared: false, reasons: ["pathTooLong"] });
    expect(pathVerdict(hops.slice(0, 8)).kind).toBe("causal");
  });
  it("an empty path claims nothing", () => {
    expect(pathVerdict([]).kind).toBe("entity-linked");
  });
});

describe("reconstructed process links (ADR-012 S13)", () => {
  const rec = (over: Partial<GraphLink> = {}) =>
    link({ basis: "process_reconstructed", hops: 1, grade: "lifetime_tracked", ...over });
  it("is its own terminal kind: never causal, even observed and forward", () => {
    expect(linkVerdict(rec())).toEqual({ kind: "reconstructed", declared: false, reasons: ["reconstructedByFengarde"] });
    expect(linkVerdict(rec({ order: "concurrent" })).kind).toBe("reconstructed");
    expect(linkVerdict(rec({ trust: "asserted", order: "conflict" })).kind).toBe("reconstructed");
  });
  it("says when the parent lifetime is not tracked, and fails closed on an unknown grade", () => {
    expect(linkVerdict(rec({ grade: "lifetime_untracked" })).reasons).toEqual(["reconstructedByFengarde", "lifetimeUntracked"]);
    expect(linkVerdict(rec({ grade: "trust-me" })).reasons).toContain("lifetimeUntracked");
    expect(linkVerdict(rec({ grade: undefined })).reasons).toContain("lifetimeUntracked");
  });
  it("caps any path that contains a reconstructed hop at reconstructed", () => {
    const v = pathVerdict([{ link: link() }, { link: rec({ from_ts_ms: 2000, to_ts_ms: 3000 }) }]);
    expect(v.kind).toBe("reconstructed");
    expect(v.reasons).toEqual(["pathHopNotCausal", "reconstructedByFengarde"]);
    // weaker hops still win: an asserted key hop is key-linked, but the reconstructed hop is weaker still
    expect(pathVerdict([{ link: link({ trust: "asserted" }) }, { link: rec() }]).kind).toBe("reconstructed");
    // a path through an entity edge stays at time-ordered / entity-linked
    expect(pathVerdict([{ link: rec() }, { edge: edge({ first_ts_ms: 2500, last_ts_ms: 2600 }) }]).kind).toBe("time-ordered");
  });
});

describe("shortHash", () => {
  it("shortens a 16-hex digest and leaves short values alone", () => {
    expect(shortHash("0123456789abcdef")).toBe("01234567…");
    expect(shortHash("abc")).toBe("abc");
  });
});
