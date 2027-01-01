import { afterEach, expect, test, vi } from "vitest";
import { api, onSessionEnd, setTenant } from "./api";

/* Answers of the backend by path; every other path gives 200 {}. */
function backend(status: Record<string, number>) {
  const asked: string[] = [];
  vi.stubGlobal("fetch", async (path: string) => {
    asked.push(path);
    const code = status[path] ?? 200;
    return new Response(JSON.stringify(code < 400 ? {} : { error: "not logged in" }), { status: code });
  });
  return asked;
}

afterEach(() => { onSessionEnd(null); setTenant(null); vi.unstubAllGlobals(); });

test("a session that has ended is reported once, before the refused panels get their answer", async () => {
  const asked = backend({ "/api/auth/me": 401, "/api/rules": 401, "/api/incidents": 401 });
  const order: string[] = [];
  onSessionEnd(() => order.push("end"));
  await Promise.all([api.rules(), api.incidents()].map((c) => c.then((r) => order.push(r.ok ? "ok" : "refused"))));
  expect(order).toEqual(["end", "refused", "refused"]);
  expect(asked.filter((p) => p === "/api/auth/me")).toHaveLength(1);
});

test("a 401 with a live session is not the end of it", async () => {
  backend({ "/api/auth/mfa/enable": 401 }); // the wrong password in the second-factor form
  const end = vi.fn();
  onSessionEnd(end);
  expect(await api.mfaEnable("wrong")).toMatchObject({ ok: false, status: 401 });
  expect(end).not.toHaveBeenCalled();
});

test("neither a backend that does not answer nor a failed sign-in ends a session", async () => {
  const end = vi.fn();
  onSessionEnd(end);
  backend({ "/api/rules": 401, "/api/auth/me": 502 });
  await api.rules();
  const asked = backend({ "/api/auth/login": 401 });
  await api.login("ana", "wrong");
  expect(asked).toEqual(["/api/auth/login"]);
  expect(end).not.toHaveBeenCalled();
});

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
