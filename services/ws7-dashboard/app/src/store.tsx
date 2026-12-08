import { createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { DEMO } from "./demo/flag";
import { api, setTenant, type Alert, type Incident, type OcsfEvent, type OpsMetrics, type Result, type Rule, type Session } from "./data/api";
import { dicts, initialLang, type Dict, type Lang } from "./lib/i18n";
import { RANGES, type RangeKey } from "./lib/time";
import { attachAi } from "./lib/attachAi";

const POLL_MS = DEMO ? 3_000 : 10_000;
export const OPS_KEYS = ["ws1", "ws2", "ws4", "ws8", "ws3", "ws5"] as const;
export type OpsKey = (typeof OPS_KEYS)[number];

export interface ConsoleData {
  alerts: Result<Alert[]> | null;
  events: Result<OcsfEvent[]> | null;
  incidents: Result<{ incidents: Incident[]; count: number }> | null;
  rules: Result<{ rules: Rule[]; count: number }> | null;
  ops: Partial<Record<OpsKey, Result<OpsMetrics>>>;
  fetchedAt: number;
}

interface Ctx {
  t: Dict; lang: Lang; setLang: (l: Lang) => void;
  range: RangeKey; setRange: (r: RangeKey) => void; from: number; to: number;
  session: Session | null; rbac: boolean; setSession: (s: Session | null) => void;
  data: ConsoleData; refresh: () => void;
  triage: Record<string, { status: string; note: string }>;
  setLocalTriage: (id: string, v: { status: string; note: string }) => void;
  /** Admin-chosen tenant scope ("" = the session's own tenant). */
  tenant: string; setTenantScope: (t: string) => void; tenants: string[];
  /** The six /api/ops/* feeds are admin-only server-side (403 for analyst/read_only); false = not polled. */
  opsAllowed: boolean;
}

const C = createContext<Ctx | null>(null);
export const useConsole = () => {
  const c = useContext(C);
  if (!c) throw new Error("useConsole outside provider");
  return c;
};

export function ConsoleProvider({ session, rbac, setSession, children }: {
  session: Session | null; rbac: boolean; setSession: (s: Session | null) => void; children: ReactNode;
}) {
  const [lang, setLangState] = useState<Lang>(initialLang);
  const [range, setRange] = useState<RangeKey>("24h");
  const [data, setData] = useState<ConsoleData>({ alerts: null, events: null, incidents: null, rules: null, ops: {}, fetchedAt: 0 });
  const [triage, setTriage] = useState<Record<string, { status: string; note: string }>>({});
  const [now, setNow] = useState(Date.now());
  const [tenant, setTenantScope] = useState("");
  const inflight = useRef(false);
  // RBAC off (session null) keeps the old behaviour: ops are polled and the server decides.
  const opsAllowed = !session || session.role === "admin";

  const setLang = (l: Lang) => {
    setLangState(l);
    try { localStorage.setItem("fg.lang", l); } catch { /* storage blocked: still switches for this tab */ }
    document.documentElement.lang = l;
  };

  const refresh = useCallback(async () => {
    if (inflight.current) return;
    inflight.current = true;
    const t = Date.now();
    const gte = t - RANGES[range];
    setTenant(tenant || session?.tenant_id || null);
    // Ops feeds are admin-only: other roles (or a failed role lookup) would just collect 403s.
    const opsList = opsAllowed ? OPS_KEYS : [];
    const [rawAlerts, events, incidents, rules, ai, ...ops] = await Promise.all([
      api.alerts(gte, tenant), api.events(gte, tenant), api.incidents(), api.rules(), api.aiTriage(tenant), ...opsList.map((k) => api.ops(k)),
    ]);
    // ws3 narrows alerts/events/ai-triage to the chosen tenant (?tenant_id=); the client-side
    // filter below is only a fallback for a backend that ignores the parameter (the demo adapter).
    const inTenant = (x: { tenant_id?: string; siem?: { tenant?: string } }) => !tenant || (x.tenant_id || x.siem?.tenant || "default") === tenant;
    const alerts = rawAlerts.ok
      ? { ...rawAlerts, data: attachAi(rawAlerts.data.filter(inTenant), ai.ok ? ai.data : []) }
      : rawAlerts;
    // Data refresh never touches view state (selection, open faceplate, built evidence).
    const scopedEvents = events.ok ? { ...events, data: events.data.filter(inTenant) } : events;
    setData({ alerts, events: scopedEvents, incidents, rules, ops: Object.fromEntries(opsList.map((k, i) => [k, ops[i]])), fetchedAt: t });
    setNow(t);
    inflight.current = false;
  }, [range, tenant, session, opsAllowed]);

  // S3b: an enrolment-only admin session gets 403 on every data route; do not poll until it verifies.
  const enrolling = session?.mfa_setup_required === true;
  useEffect(() => {
    if (enrolling) return;
    refresh();
    const id = setInterval(() => { if (!document.hidden) refresh(); }, POLL_MS);
    return () => clearInterval(id);
  }, [refresh, enrolling]);

  // Demo build: the replay adapter ticks whenever something new becomes visible.
  useEffect(() => {
    if (!DEMO) return;
    const on = () => refresh();
    window.addEventListener("fengarde-demo-tick", on);
    return () => window.removeEventListener("fengarde-demo-tick", on);
  }, [refresh]);

  // Tenants accumulate across refreshes: once scoped, the filtered data no longer shows the others.
  const seen = useRef(new Set<string>());
  const tenants = useMemo(() => {
    if (session?.tenant_id) seen.current.add(session.tenant_id);
    for (const a of data.alerts?.ok ? data.alerts.data : []) if (a.tenant_id) seen.current.add(a.tenant_id);
    return [...seen.current].sort();
  }, [data.alerts, session]);

  const value = useMemo<Ctx>(() => ({
    t: dicts[lang], lang, setLang, range, setRange, from: now - RANGES[range], to: now,
    session, rbac, setSession, data, refresh,
    triage, setLocalTriage: (id, v) => setTriage((m) => ({ ...m, [id]: v })),
    tenant, setTenantScope, tenants, opsAllowed,
  }), [lang, range, now, session, rbac, data, refresh, triage, setSession, tenant, tenants, opsAllowed]);

  return <C.Provider value={value}>{children}</C.Provider>;
}

/** Effective triage status: a local write this session wins over the indexed copy. */
export function triageOf(a: Alert, local: Ctx["triage"]): { status: string; note: string } {
  return local[a.alert_id] || { status: a.triage?.status || "new", note: a.triage?.note || "" };
}
