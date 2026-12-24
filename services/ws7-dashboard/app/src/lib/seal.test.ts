import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it, vi } from "vitest";
import type { EvidencePackage } from "../data/api";
import { EvidenceSeal } from "../views/EvidenceSeal";
import { sealSummary } from "./seal";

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
