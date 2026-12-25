import type { IncidentDetail, Result } from "../data/api";
import type { Lang } from "../lib/i18n";
import { fmtTime } from "../lib/time";
import { R } from "./incidents.i18n";

/** The incidents that share an alert with the opened one, as WS-3 worked them out on this read. */
export function RelatedIncidents({ res, lang }: { res: Result<IncidentDetail> | null; lang: Lang }) {
  const r = R[lang];
  if (res === null) return <p className="note">…</p>;
  if (!res.ok) return <p className="note" role="alert">{r.unavailable}: {res.reason}</p>;
  const list = res.data.related_incidents;
  const cut = res.data.related_incidents_cut;
  const name = (id?: string) => list.find((x) => x.incident_id === id)?.entity_value ?? id ?? "";
  return (
    <div className="related">
      {list.length === 0 && cut.length === 0 && <p className="note">{r.none}</p>}
      {list.length > 0 && (
        <ul>
          {list.map((x) => (
            <li key={x.incident_id} data-link={x.link}>
              <a href={`#/incidents/${encodeURIComponent(x.incident_id)}`}><b>{x.entity_value}</b></a>{" "}
              <span className="muted">{x.entity_type} · {fmtTime(x.last_seen, lang)}</span>
              <div className="note" title={x.shared_alert_ids.join("\n")}>
                {r.linked}{x.link === "chain" && ` ${r.via(name(x.via_incident_id))}`} · {r.shared(x.shared_alert_count)}
              </div>
            </li>
          ))}
        </ul>
      )}
      {cut.length > 0 && (
        <p className="note related-cut" role="status">
          <b>{list.length > 0 ? r.incomplete : r.noneFound}</b> {cut.map((c) => r.cut[c] ?? c).join(" ")}
        </p>
      )}
      {list.length > 0 && <p className="note">{r.hint}</p>}
    </div>
  );
}
