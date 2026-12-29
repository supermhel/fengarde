import type { EvidencePackage } from "../data/api";
import { hasGap, isCut, memberCapReached, olderAlertsMissing, sealSummary, startsBeforeAlerts } from "../lib/seal";
import { useConsole } from "../store";

// Same words as the incident report (services/ws3-indexer/nis2_template.py, seal_states).
const S = {
  en: {
    proven: (n: number) => `Seal proven for all ${n} alerts and events`,
    inPackage: " in the package",
    starts: (s: number) => `Note: the incident starts ${s} s before its earliest listed alert. Usually that alert was raised again with a later time; an alert that left the incident cannot be ruled out.`,
    capped: "Cut: the incident reached its member cap, older alerts are not in this package.",
    older: "Cut: older alerts are missing (no listed alert carries the incident's first time or each of its tactics).",
    gone: "alert(s) the incident names are not in this package:",
    open: (k: number, n: number) => `Seal not proven for ${k} of ${n} alerts and events`,
    states: { invalid: "check failed", mismatch: "changed after sealing", superseded: "not the newest sealed version", unverified: "not confirmed", pending: "not covered by a checkpoint yet", unsealed: "not sealed" } as Record<string, string>,
  },
  de: {
    proven: (n: number) => `Versiegelung nachgewiesen für alle ${n} Alarme und Ereignisse`,
    inPackage: " im Paket",
    starts: (s: number) => `Hinweis: Der Vorfall beginnt ${s} s vor seinem frühesten aufgeführten Alarm. Meist wurde dieser Alarm mit späterem Zeitpunkt erneut ausgelöst; ein Alarm, der den Vorfall verlassen hat, ist nicht auszuschließen.`,
    capped: "Gekürzt: Der Vorfall hat seine Obergrenze erreicht, ältere Alarme sind nicht in diesem Paket.",
    older: "Gekürzt: Ältere Alarme fehlen (kein aufgeführter Alarm trägt den ersten Zeitpunkt des Vorfalls oder jede seiner Taktiken).",
    gone: "Alarm(e) des Vorfalls fehlen in diesem Paket:",
    open: (k: number, n: number) => `Versiegelung nicht nachgewiesen für ${k} von ${n} Alarmen und Ereignissen`,
    states: { invalid: "Prüfung fehlgeschlagen", mismatch: "nach der Versiegelung geändert", superseded: "nicht die neueste versiegelte Fassung", unverified: "nicht bestätigt", pending: "noch von keinem Checkpoint erfasst", unsealed: "nicht versiegelt" } as Record<string, string>,
  },
};

/** Whether the seals prove the package's alerts and events, which member alerts it lacks and whether the member
 *  cap cut the incident (missing and uncited events are listed by the view). The intact hash chain is a separate
 *  statement. Green only for a whole, sealed package. */
export function EvidenceSeal({ pkg }: { pkg: EvidencePackage }) {
  const { lang } = useConsole();
  const { total, unproven, open } = sealSummary(pkg);
  const s = S[lang];
  const gone = pkg.missing_alerts ?? [];
  const partial = hasGap(pkg) || isCut(pkg);
  const early = startsBeforeAlerts(pkg);
  return (
    <>
      {total === 0 ? null : unproven === 0 ? (
        <p className="note evidence-seal">{partial ? <b>{s.proven(total)}{s.inPackage}</b> : <b className="ok-text">{s.proven(total)}</b>}</p>
      ) : (
        <div className="note evidence-seal" role={open.some((o) => o.status === "invalid") ? "alert" : "status"}>
          <b>{s.open(unproven, total)}</b>
          {open.map((o) => <div key={o.status}>{o.count} × {s.states[o.status] ?? o.status} (<span className="mono">{o.status}</span>){o.reason ? `: ${o.reason}` : ""}</div>)}
        </div>
      )}
      {memberCapReached(pkg) && <p className="note evidence-cut" role="status">{s.capped}</p>}
      {olderAlertsMissing(pkg) && <p className="note evidence-cut" role="status">{s.older}</p>}
      {early > 0 && <p className="note evidence-note">{s.starts(early)}</p>}
      {gone.length > 0 && (
        <p className="note evidence-missing" role="status">
          <b>{gone.length}</b> {s.gone} <span className="mono">{gone.slice(0, 6).join(", ")}{gone.length > 6 ? " …" : ""}</span>
        </p>
      )}
    </>
  );
}
