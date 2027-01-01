import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import { api, onSessionEnd, setCsrf, type Session } from "./data/api";
import { DEMO } from "./demo/flag";
import { AlarmShape, Icon, Shield } from "./hmi/hmi";
import { askAgain, authFrom, RETRY_MS, type Auth } from "./lib/session";
import { isAbnormal, rank } from "./lib/severity";
import { unit } from "./lib/i18n";
import { RANGES, ago, type RangeKey } from "./lib/time";
import { ConsoleProvider, triageOf, useConsole } from "./store";
import { Account } from "./views/Account";
import { Alarms } from "./views/Alarms";
import { Audit } from "./views/Audit";
import { Coverage } from "./views/Coverage";
import { Events } from "./views/Events";
import { Incidents } from "./views/Incidents";
import { Inventory } from "./views/Inventory";
import { Login } from "./views/Login";
import { Operations } from "./views/Operations";
import { Overview } from "./views/Overview";
import { Settings } from "./views/Settings";
import { Sources } from "./views/Sources";

const DemoBar = import.meta.env.VITE_DEMO === "1" ? lazy(() => import("./demo/DemoBar")) : null;

export function App() {
  const [auth, setAuth] = useState<Auth>({ state: "checking" });

  useEffect(() => {
    let timer = 0, gone = false;
    const ask = () => api.me().then((r) => {
      if (gone) return;
      if (r.ok) setCsrf(r.data.csrf_token || null);
      const next = authFrom(r);
      // Never over a sign-in that went through in the meantime.
      setAuth((now) => (now.state === "in" ? now : next));
      if (askAgain(next)) timer = window.setTimeout(ask, RETRY_MS);
    });
    ask();
    return () => { gone = true; window.clearTimeout(timer); };
  }, []);

  const setSession = useCallback((s: Session | null) => {
    if (!s) { setCsrf(null); setAuth({ state: "login" }); }
  }, []);

  useEffect(() => {
    onSessionEnd(() => setSession(null));
    return () => onSessionEnd(null);
  }, [setSession]);

  if (auth.state === "checking") return null;
  if (auth.state === "login") return <Login error={auth.error} down={auth.down} onIn={(s) => { setCsrf(s.csrf_token || null); setAuth({ state: "in", session: s, rbac: true }); }} />;
  return (
    <ConsoleProvider session={auth.session} rbac={auth.rbac} setSession={setSession}>
      <Shell />
    </ConsoleProvider>
  );
}

function useHash(): [string, (h: string) => void] {
  const [h, setH] = useState(location.hash || "#/overview");
  useEffect(() => {
    const on = () => setH(location.hash || "#/overview");
    window.addEventListener("hashchange", on);
    return () => window.removeEventListener("hashchange", on);
  }, []);
  return [h, useCallback((n: string) => { if (location.hash !== n) location.hash = n; }, [])];
}

function useTheme(): [string, () => void] {
  const [theme, setTheme] = useState<string>(() => { try { return localStorage.getItem("fg.theme") || "light"; } catch { return "light"; } });
  useEffect(() => { document.documentElement.dataset.theme = theme; try { localStorage.setItem("fg.theme", theme); } catch { /* blocked */ } }, [theme]);
  return [theme, () => setTheme((x) => (x === "light" ? "dark" : "light"))];
}

function Shell() {
  const { t, lang, setLang, range, setRange, data, session, rbac, setSession, triage, tenant, setTenantScope, tenants } = useConsole();
  const [hash, go] = useHash();
  const [theme, toggleTheme] = useTheme();
  const [, view, arg] = hash.split("/");
  const sel = arg ? decodeURIComponent(arg) : undefined;

  const alerts = data.alerts?.ok ? data.alerts.data : [];
  const active = alerts.filter((a) => isAbnormal(a.level, triageOf(a, triage).status)).sort((a, b) => rank(b.level) - rank(a.level) || b.time - a.time);
  const unack = active.filter((a) => triageOf(a, triage).status === "new").length;
  const incidents = data.incidents?.ok ? data.incidents.data.count : 0;
  const live = data.alerts?.ok === true;
  const isAdmin = rbac && session?.role === "admin";
  // S3b: WS-3 refuses everything but MFA enrolment for this session, so show only the Account page.
  const mfaSetup = rbac && session?.mfa_setup_required === true;

  type Item = [key: string, label: string, count?: number, alarm?: boolean];
  const operate: Item[] = [["sources", t.sources], ["inventory", t.inventory], ["operations", t.operations], ["audit", t.audit]];
  if (isAdmin) operate.push(["settings", t.settings]);
  const groups: [string, Item[]][] = [
    [t.detect, [["overview", t.overview], ["alarms", t.alarms, active.length, true], ["incidents", t.incidents, incidents]]],
    [t.investigate, [["events", t.events], ["coverage", t.coverage]]],
    [t.operate, operate],
  ];

  return (
    <div className="shell">
      <span className="brand"><Shield /> FENGARDE</span>
      <header className="top">
        <span className={`chip ${data.alerts === null ? "" : live ? "ok" : "down"}`}><span className="dot" />{data.alerts === null ? "…" : live ? `${t.live} · ${ago(data.fetchedAt, lang)}` : t.unavailable}</span>
        {DemoBar && <Suspense fallback={null}><DemoBar /></Suspense>}
        <span className="spacer" />
        {isAdmin && tenants.length > 1 && (
          <select className="ctl" aria-label={t.tenant} value={tenant} onChange={(e) => setTenantScope(e.target.value)}>
            <option value="">{t.allTenants}</option>
            {tenants.map((x) => <option key={x} value={x}>{x}</option>)}
          </select>
        )}
        <select className="ctl" aria-label={t.time} value={range} onChange={(e) => setRange(e.target.value as RangeKey)}>
          {(Object.keys(RANGES) as RangeKey[]).map((r) => <option key={r} value={r}>{r}</option>)}
        </select>
        <span className="seg" role="group" aria-label="Language">
          <button aria-pressed={lang === "de"} onClick={() => setLang("de")}>DE</button>
          <button aria-pressed={lang === "en"} onClick={() => setLang("en")}>EN</button>
        </span>
        <button className="ctl icon-btn" onClick={toggleTheme} aria-label="Toggle dark theme" aria-pressed={theme === "dark"}><Icon name={theme === "dark" ? "moon" : "sun"} size={16} /></button>
        {rbac && session && (
          <>
            <a className="chip user" href="#/account"><span className="av">{session.username.slice(0, 2)}</span>{session.username} · {session.role}</a>
            {!DEMO && <button className="ctl" onClick={async () => { await api.logout(); setSession(null); }}>{t.signOut}</button>}
          </>
        )}
      </header>

      <div className={`banner ${active.length ? "active" : "quiet"}`} role="status" aria-live="polite">
        <span className="label">{active.length ? <><span className="n">{active.length}</span>{unit(lang, active.length, "alarmsActive", t.alarmsActive)} · {unack} {t.unack}</> : t.noAlarms}</span>
        <span className="items">
          {active.length === 0 ? (
            <span className="muted">{live ? `${alerts.length} ${unit(lang, alerts.length, "alarms", t.alarms.toLowerCase())} · ${t.checked} ${ago(data.fetchedAt, lang)}` : t.unavailable}</span>
          ) : active.slice(0, 4).map((a) => (
            <button key={a.alert_id} className={`item${triageOf(a, triage).status === "new" ? " unack" : ""}`} onClick={() => go(`#/alarms/${encodeURIComponent(a.alert_id)}`)}>
              <AlarmShape level={a.level} />{a.rule_title}<span className="muted mono">{a.src_endpoint?.ip}</span>
            </button>
          ))}
        </span>
        {active.length > 0 && <button className="btn" onClick={() => go(`#/alarms/${encodeURIComponent(active[0].alert_id)}`)}>{t.openTop}</button>}
      </div>

      <nav className="nav" aria-label="Views">
        {groups.map(([g, items]) => (
          <div key={g} style={{ display: "contents" }}>
            <span className="group">{g}</span>
            {items.map(([k, label, n, alarm]) => (
              <a key={k} href={`#/${k}`} aria-current={view === k ? "page" : undefined}>
                <Icon name={k} />{label}{n ? <span className={`count${alarm ? " alarm" : ""}`}>{n}</span> : null}
              </a>
            ))}
          </div>
        ))}
        {!DEMO && <a className="classic" href="legacy/"><Icon name="classic" size={16} />{t.classic}</a>}
      </nav>

      <main>
        {mfaSetup || view === "account" ? <Account />
          : view === "alarms" ? <Alarms selected={sel} go={go} />
          : view === "incidents" ? <Incidents selected={sel} go={go} />
          : view === "events" ? <Events />
          : view === "coverage" ? <Coverage />
          : view === "sources" ? <Sources />
          : view === "inventory" ? <Inventory selected={sel} go={go} />
          : view === "operations" ? <Operations />
          : view === "audit" ? <Audit />
          : view === "settings" ? <Settings />
          : <Overview go={go} />}
      </main>
    </div>
  );
}
