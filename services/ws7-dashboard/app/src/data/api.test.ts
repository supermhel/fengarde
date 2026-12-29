import { afterEach, expect, test, vi } from "vitest";
import { api, setTenant } from "./api";

const ARN = "acme:actor:arn:aws:iam::123456789012:user/alice:27400000";

/** The URL a browser puts on the wire: it resolves dot segments in the path, also encoded ones. */
async function sent(run: () => Promise<unknown>): Promise<string> {
  let url = "";
  vi.stubGlobal("fetch", async (u: string) => { url = u; return new Response("{}"); });
  await run();
  const u = new URL(url, "http://console.test");
  return u.pathname + u.search;
}

/** How WS-3 reads the id (triage_api.py, _decoded_id): split the path first, then decode once. */
function idOf(url: string, before: string, after: string): string | null {
  const u = new URL(url, "http://console.test");
  if (!u.pathname.startsWith(before) || !u.pathname.endsWith(after)) return null;
  const part = u.pathname.slice(before.length, u.pathname.length - after.length);
  if (part.includes("/")) return null;
  return part === "-" && u.searchParams.has("id") ? u.searchParams.get("id") : decodeURIComponent(part);
}

afterEach(() => { vi.unstubAllGlobals(); setTenant(null); });

test("each route with an id sends exactly that id, whatever it holds", async () => {
  const routes: [(id: string) => Promise<unknown>, string, string][] = [
    [api.incidentGraph, "/api/incidents/", "/graph"],
    [api.incidentEvidence, "/api/incidents/", "/evidence"],
    [(id) => api.incidentReport(id, "de"), "/api/incidents/", "/report"],
    [api.entity, "/api/entities/", ""],
    [(id) => api.setTriage(id, "closed", ""), "/api/triage/alerts/", "/triage"],
    [(id) => api.report(id, "?template=nis2&lang=en"), "/api/triage/alerts/", "/report"],
    [(id) => api.updateUser(id, {}), "/api/triage/users/", ""],
    [(id) => api.setRuleEnabled(id, true), "/api/triage/rules/", "/enabled"],
  ];
  for (const id of ["plain", ARN, "corp\\bob", "two words", "müller/漢字", "a%2Fb", "q?id=x&y", "h#f", "x/graph", "-", "..", ".",
    "one/../up", "one/./dot", "x/../../../../../auth/check", "../lead"]) {
    for (const [run, before, after] of routes) expect(idOf(await sent(() => run(id)), before, after), before + after).toBe(id);
  }
});

test("the other parameters stay next to the id", async () => {
  setTenant("acme");
  expect(await sent(() => api.incidentReport(ARN, "en"))).toBe(`/api/incidents/${encodeURIComponent(ARN)}/report?lang=en&tenant_id=acme`);
  expect(await sent(() => api.incidentReport("a/../b", "en"))).toBe("/api/incidents/-/report?id=a%2F..%2Fb&lang=en&tenant_id=acme");
  expect(await sent(() => api.report("a/../b", "?template=nis2&stage=notification"))).toBe(
    "/api/triage/alerts/-/report?id=a%2F..%2Fb&template=nis2&stage=notification");
});
