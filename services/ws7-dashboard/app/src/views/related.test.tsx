import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { IncidentDetail, RelatedCut, RelatedIncident } from "../data/api";
import { R } from "./incidents.i18n";
import { RelatedIncidents } from "./RelatedIncidents";

const rel = (name: string, extra: Partial<RelatedIncident> = {}): RelatedIncident => ({
  incident_id: `t:ip:${name}:1`, entity_type: "ip", entity_value: name, first_seen: 1, last_seen: 2, tactics: [],
  severity: 90, member_count: 3, link: "direct", shared_alert_ids: ["a1"], shared_alert_count: 1, ...extra,
});
const html = (list: RelatedIncident[], cut: RelatedCut[] = [], lang: "en" | "de" = "en") =>
  renderToStaticMarkup(<RelatedIncidents lang={lang}
    res={{ ok: true, data: { related_incidents: list, related_incidents_cut: cut } as unknown as IncidentDetail }} />);

describe("RelatedIncidents", () => {
  it("names the link as a shared alert and points to the incident", () => {
    const out = html([rel("10.0.0.1")]);
    expect(out).toContain("linked by a shared alert");
    expect(out).toContain('href="#/incidents/t%3Aip%3A10.0.0.1%3A1"');
    expect(out).toContain("1 shared alert<");
  });
  it("shows a chain as a chain, with the incident between", () => {
    const out = html([rel("10.0.0.1"), rel("deploy", { link: "chain", via_incident_id: "t:ip:10.0.0.1:1", shared_alert_count: 2 })]);
    expect(out).toContain("linked by a shared alert through 10.0.0.1 · 2 shared alerts");
  });
  it("says it in German", () => {
    const out = html([rel("10.0.0.1")], ["max_incidents"], "de");
    expect(out).toContain("durch einen gemeinsamen Alarm verknüpft");
    expect(out).toContain("Diese Liste kann unvollständig sein:");
  });
  it("says when a limit cut the list, and never says 'none' then", () => {
    expect(html([])).toContain(R.en.none);
    const out = html([], ["member_list_cut"]);
    expect(out).toContain(R.en.cut.member_list_cut);
    expect(out).not.toContain(R.en.none);
  });
  it("says that old alerts may be gone, and names the gap it cannot see", () => {
    expect(html([], ["member_list_aged"])).toContain(R.en.cut.member_list_aged);
    expect(html([], ["member_list_aged"], "de")).toContain(R.de.cut.member_list_aged);
    expect(html([])).toContain("has dropped the shared alert from its list is not found");
    expect(html([rel("10.0.0.1")], [], "de")).toContain("aus seiner Liste entfernt hat, wird nicht gefunden");
  });
  it("claims no cause and shows no severity", () => {
    for (const lang of ["en", "de"] as const) {
      const out = html([rel("10.0.0.1"), rel("x", { link: "chain", via_incident_id: "t:ip:10.0.0.1:1" })], ["max_incidents", "max_searches", "member_list_cut", "member_list_aged"], lang);
      expect(out).not.toMatch(/caus|verursach|ausgelöst|\b90\b/i);
    }
  });
});
