import { useState, type FormEvent } from "react";
import { api } from "../data/api";
import { useConsole } from "../store";

/* Opt-in TOTP enrolment (POST /auth/mfa/enable + /verify, password re-auth on both). The secret
   is shown as text for manual entry: that is all a QR code encodes, and it needs no library. */
export function Account() {
  const { t, session, rbac } = useConsole();
  const [password, setPassword] = useState("");
  const [secret, setSecret] = useState<string | null>(null);
  const [code, setCode] = useState("");
  const [current, setCurrent] = useState("");
  const [err, setErr] = useState("");
  const [done, setDone] = useState(false);
  const [busy, setBusy] = useState(false);

  // S3b: replacing an active authenticator needs a current code from it (WS-3 answers 409 otherwise).
  const active = session?.mfa_active === true && !session?.mfa_setup_required;
  if (!rbac || !session) return (<><h1 className="view-title">{t.account}</h1><section className="panel"><p className="empty">{t.rbacOff}</p></section></>);

  async function enable(e: FormEvent) {
    e.preventDefault(); setBusy(true); setErr("");
    const r = await api.mfaEnable(password, active ? current.trim() : undefined);
    setBusy(false); setCurrent("");
    if (!r.ok) return setErr(r.status === 429 ? t.tooMany : r.reason);
    setSecret(new URL(r.data.otpauth_uri).searchParams.get("secret") || r.data.otpauth_uri);
  }
  async function verify(e: FormEvent) {
    e.preventDefault(); setBusy(true); setErr("");
    const r = await api.mfaVerify(password, code.trim());
    setBusy(false);
    if (!r.ok) return setErr(r.status === 429 ? t.tooMany : r.reason);
    setDone(true); setPassword(""); setSecret(null);
    if (r.data.warning) { setErr(r.data.warning); window.alert(r.data.warning); } // the page may reload below
    // S3b: this session presented the code, so it is a full one now (WS-3 ended the account's other
    // sessions); reload so /auth/me and the data refetch.
    if (session?.mfa_setup_required || active) { location.hash = "#/overview"; location.reload(); }
  }

  return (
    <>
      <h1 className="view-title">{t.account}</h1>
      {session.mfa_setup_required && <p className="err" role="alert">{t.mfaRequired}</p>}
      <div className="grid g2" style={{ alignItems: "start" }}>
        <section className="panel">
          <h2>{t.signedInAs}</h2>
          <dl className="kv">
            <dt>{t.username}</dt><dd><b>{session.username}</b></dd>
            <dt>{t.role}</dt><dd>{session.role}</dd>
            <dt>{t.tenant}</dt><dd>{session.tenant_id || "default"}</dd>
          </dl>
        </section>
        <section className="panel">
          <h2>{t.mfa}</h2>
          {done ? <p className="ok-text" role="status">{t.mfaOn}</p> : secret === null ? (
            <form onSubmit={enable}>
              {active && <p className="ok-text" role="status">{t.mfaOn}</p>}
              <p className="hint">{active ? t.mfaReplaceIntro : t.mfaIntro}</p>
              <input className="ctl" style={{ width: "100%", padding: 9 }} type="password" autoComplete="current-password" aria-label={t.password} placeholder={t.password} value={password} onChange={(e) => setPassword(e.target.value)} required />
              {active && <input className="ctl" style={{ width: "100%", padding: 9, marginTop: 8 }} inputMode="numeric" autoComplete="one-time-code" aria-label={t.mfaCurrentCode} placeholder={t.mfaCurrentCode} value={current} onChange={(e) => setCurrent(e.target.value)} required />}
              <div className="actions"><button className="btn primary" disabled={busy}>{active ? t.mfaReplace : t.mfaGenerate}</button></div>
            </form>
          ) : (
            <form onSubmit={verify}>
              <p className="hint">{t.mfaAdd}</p>
              <p className="hint">{t.mfaNextCode}</p>
              <dl className="kv"><dt>{t.secret}</dt><dd className="mono" style={{ wordBreak: "break-all" }}>{secret}</dd></dl>
              <input className="ctl" style={{ width: "100%", padding: 9 }} inputMode="numeric" autoComplete="one-time-code" aria-label={t.mfaCode} placeholder={t.mfaCode} value={code} onChange={(e) => setCode(e.target.value)} required />
              <div className="actions"><button className="btn primary" disabled={busy}>{t.mfaVerify}</button></div>
            </form>
          )}
          <p className="err" role="alert">{err}</p>
        </section>
      </div>
    </>
  );
}
