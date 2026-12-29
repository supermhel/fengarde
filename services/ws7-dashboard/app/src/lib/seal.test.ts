import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { EvidencePackage } from "../data/api";
import { EvidenceSeal } from "../views/EvidenceSeal";
import { hasGap, isCut, olderAlertsMissing, sealSummary, startsBeforeAlerts } from "./seal";

let lang: "en" | "de" = "en";
vi.mock("../store", () => ({ useConsole: () => ({ lang }) }));

const block = (id: string, status?: string, reason?: string) => ({ block_id: id, ...(status ? { seal: { status, reason } } : {}) });
const pkg = (...docs: ReturnType<typeof block>[]) => ({ blocks: [block("incident"), ...docs, block("graph"), block("manifest")] });

describe("sealSummary (roadmap C4)", () => {
  it("is proven only when every alert and event is sealed", () => {
    expect(sealSummary(pkg(block("alert:a", "sealed"), block("event:e", "sealed")))).toEqual({ total: 2, unproven: 0, open: [] });
  });
  it.each(["invalid", "unverified", "superseded", "pending", "unsealed", "mismatch", "something new"])("one %s block leaves it open", (status) => {
    expect(sealSummary(pkg(block("alert:a", "sealed"), block("event:e", status, "why"))))
      .toEqual({ total: 2, unproven: 1, open: [{ status, count: 1, reason: "why" }] });
  });
  it("counts by status, the most serious first, with the first reason", () => {
    const s = sealSummary(pkg(block("event:1", "unsealed", "r1"), block("event:2", "invalid", "r2"), block("event:3", "invalid", "r3")));
    expect(s).toEqual({ total: 3, unproven: 3, open: [{ status: "invalid", count: 2, reason: "r2" }, { status: "unsealed", count: 1, reason: "r1" }] });
  });
  it("a package without seals (v1) proves nothing about the documents", () => {
    expect(sealSummary(pkg(block("alert:a"), block("event:e")))).toMatchObject({ total: 2, unproven: 2, open: [{ status: "unsealed", count: 2 }] });
  });
  it("a package without alerts and events proves nothing either", () => {
    expect(sealSummary(pkg())).toEqual({ total: 0, unproven: 0, open: [] });
  });
});

describe("EvidenceSeal", () => {
  const render = (l: "en" | "de", ...docs: ReturnType<typeof block>[]) => {
    lang = l;
    return renderToStaticMarkup(createElement(EvidenceSeal, { pkg: pkg(...docs) as EvidencePackage }));
  };
  it("is green only when every block is sealed", () => {
    expect(render("en", block("alert:a", "sealed"), block("event:e", "sealed"))).toMatch(/ok-text.*Seal proven for all 2 alerts and events/);
    expect(render("de", block("alert:a", "sealed"))).toContain("Versiegelung nachgewiesen für alle 1 Alarme und Ereignisse");
  });
  it("says which check failed, as an alert, and never calls it proven or verified", () => {
    const html = render("en", block("alert:a", "invalid", "key id 12 is not a trusted key"), block("event:e", "sealed"));
    expect(html).toContain('role="alert"');
    expect(html).toContain("Seal not proven for 1 of 2 alerts and events");
    expect(html).toContain("1 × check failed");
    expect(html).toContain("key id 12 is not a trusted key");
    expect(html).not.toMatch(/ok-text|proven for all|verified/i);
    expect(render("de", block("alert:a", "invalid"))).toMatch(/nicht nachgewiesen für 1 von 1.*Prüfung fehlgeschlagen/);
  });
  it("shows an unverified block as open, not as an alarm", () => {
    const html = render("en", block("alert:a", "unverified", "no key"));
    expect(html).toContain('role="status"');
    expect(html).toMatch(/1 × not confirmed.*: no key/);
    expect(html).not.toContain("ok-text");
  });
  it("shows a status it does not know by its name, and nothing for a package without documents", () => {
    expect(render("en", block("alert:a", "brand-new"))).toContain("1 × brand-new");
    expect(render("en")).toBe("");
  });
});

describe("a package with a gap", () => {
  const none = { count: 0, event_ids: [], by_alert: [], alerts_without_evidence: [], uncited_by_cap: 9 };
  const render = (l: "en" | "de", extra: Partial<EvidencePackage>, ...docs: ReturnType<typeof block>[]) => {
    lang = l;
    return renderToStaticMarkup(createElement(EvidenceSeal, { pkg: { ...pkg(...docs), ...extra } as EvidencePackage }));
  };
  it("is told from a missing member alert, a missing event and an eventless alert, not from the cap", () => {
    expect(hasGap({ missing_events: none })).toBe(false);
    expect(hasGap({})).toBe(false);
    expect(hasGap({ missing_events: none, missing_alerts: ["a-2"] })).toBe(true);
    expect(hasGap({ missing_events: { ...none, count: 1, event_ids: ["e"] } })).toBe(true);
    expect(hasGap({ missing_events: { ...none, alerts_without_evidence: [{ alert_id: "a", reason: "r" }] } })).toBe(true);
  });
  it("names the missing member alerts and shows no green, although every block is sealed", () => {
    const html = render("en", { missing_events: none, missing_alerts: ["a-2"] }, block("alert:a", "sealed"));
    expect(html).toContain("Seal proven for all 1 alerts and events in the package");
    expect(html).toMatch(/<b>1<\/b> alert\(s\) the incident names are not in this package: <span class="mono">a-2/);
    expect(html).not.toContain("ok-text");
    expect(render("de", { missing_alerts: ["a-2"] }, block("alert:a", "sealed"))).toMatch(/im Paket.*Alarm\(e\) des Vorfalls fehlen/);
  });
  it("shows no green for a cut incident, and says when the member cap cut it", () => {
    const kept = block("alert:a", "sealed");
    const incident = { block_id: "incident", content: { truncated: true } };
    const capped = render("en", { blocks: [incident, kept] });
    expect(capped).toContain("Cut: the incident reached its member cap");
    expect(capped).toContain("alerts and events in the package");
    expect(capped).not.toContain("ok-text");
    expect(render("de", { blocks: [incident, kept] })).toContain("Gekürzt: Der Vorfall hat seine Obergrenze erreicht");
    const uncited = render("en", { missing_events: none }, kept); // none.uncited_by_cap is 9
    expect(uncited).not.toContain("ok-text");
    expect(uncited).not.toContain("member cap");
    const whole = render("en", { missing_events: { ...none, uncited_by_cap: 0 } }, kept);
    expect(whole).toContain("ok-text");
    expect(isCut({ blocks: [{ block_id: "incident", content: { truncated: false } }] })).toBe(false);
  });
  it("notices alerts that left by time: a tactic without an alert, or 24 h and no alert at the first time", () => {
    const day = 24 * 3600 * 1000;
    const incident = (first_seen: number, ...tactics: string[]) => ({ block_id: "incident", content: { truncated: false, first_seen, last_seen: day + 20, tactics } });
    const kept = { block_id: "alert:a", content: { time: day + 20, mitre: { tactic: "TA0002" } }, seal: { status: "sealed" } };
    expect(olderAlertsMissing({ blocks: [incident(day + 20, "TA0002"), kept] })).toBe(false);
    expect(olderAlertsMissing({ blocks: [incident(20, "TA0002"), kept] })).toBe(true); // at 24 h
    expect(olderAlertsMissing({ blocks: [incident(21, "TA0002"), kept] })).toBe(false); // just below
    expect(olderAlertsMissing({ blocks: [incident(day + 20, "TA0001", "TA0002"), kept] })).toBe(true);
    expect(olderAlertsMissing({ blocks: [incident(20, "TA0001"), kept], missing_alerts: ["a-0"] })).toBe(false);
    const html = render("en", { blocks: [incident(20, "TA0002"), kept] });
    expect(html).toContain("Cut: older alerts are missing");
    expect(html).not.toContain("ok-text");
    expect(render("de", { blocks: [incident(20, "TA0002"), kept] })).toContain("Gekürzt: Ältere Alarme fehlen");
    expect(startsBeforeAlerts({ blocks: [incident(21, "TA0002"), kept] })).toBe(86400);
    expect(startsBeforeAlerts({ blocks: [incident(20, "TA0002"), kept] })).toBe(0);
    const noted = render("en", { blocks: [incident(day - 4980, "TA0002"), kept] });
    expect(noted).toContain("starts 5 s before its earliest listed alert");
    expect(noted).toContain("ok-text");
  });
  it("shows no green for missing events either", () => {
    const html = render("en", { missing_events: { ...none, count: 1, event_ids: ["e"] } }, block("alert:a", "sealed"));
    expect(html).toContain("in the package");
    expect(html).not.toContain("ok-text");
  });
  it("names them also when no alert or event is left, or some seals are open", () => {
    expect(render("en", { missing_alerts: ["a-1", "a-2"] })).toContain("<b>2</b> alert(s) the incident names");
    const html = render("en", { missing_alerts: ["a-2"] }, block("alert:a", "unsealed"));
    expect(html).toContain("Seal not proven for 1 of 1");
    expect(html).toContain("a-2");
  });
});
