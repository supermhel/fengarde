// Edge / link evidence panel (ADR-012 WP 9): what an incident-graph edge or key link actually is.
// Kind, basis, keys, ADR-011 interval, scope trust, order, and a plain "not causal because ..." list.
import { useEffect, useRef } from "react";
import type { GraphEdge, GraphLink, GraphNode } from "../data/api";
import { SAME_PROCESS_BASIS, edgeVerdict, linkVerdict, shortHash, type Kind, type Verdict } from "../lib/evidence";
import { fmtTime } from "../lib/time";
import { useConsole } from "../store";
import { G } from "./graph.i18n";

export type Picked = { type: "edge"; index: number } | { type: "link"; index: number };

const shortId = (s: string) => (s.length > 22 ? `${s.slice(0, 21)}…` : s);
/** A same-program link has no direction, so it gets no arrow. */
const arrow = (l: GraphLink) => (l.basis === SAME_PROCESS_BASIS ? "↔" : "→");

function KindTag({ kind }: { kind: Kind }) {
  const { lang } = useConsole();
  // ADR-012 S13: the reconstructed chip is always written out (never colour only) and never styled like causal.
  return <span className={`kind-tag k-${kind}`} data-kind={kind}>{G[lang].kindName[kind] ?? kind}</span>;
}

/** S13 sub-line of a reconstructed link: "(ungraded)", the lifetime grade, and "via N unalerted processes". */
function ReconstructedNote({ l }: { l: GraphLink }) {
  const { lang } = useConsole();
  const g = G[lang];
  const parts = [g.ungraded, g.grades[l.grade ?? ""] ?? g.grades.lifetime_untracked];
  if (typeof l.hops === "number" && l.hops > 1) parts.push(g.viaUnalerted(l.hops - 1));
  return <span className="muted recon-note"> · {parts.join(" · ")}</span>;
}

export function LinksTable({ links, truncated, picked, onPick }: {
  links: GraphLink[]; truncated?: boolean; picked: Picked | null; onPick: (index: number) => void;
}) {
  const { lang } = useConsole();
  const g = G[lang];
  if (links.length === 0) return <p className="note links-empty">{g.noLinks}</p>;
  return (
    <>
      <div className="table-wrap">
        <table className="data links">
          <thead><tr><th>{g.kind}</th><th>{g.basis}</th><th>{g.from} → {g.to}</th><th>{g.order}</th><th>{g.trust}</th></tr></thead>
          <tbody>
            {links.map((l, i) => {
              const v = linkVerdict(l);
              const sel = picked?.type === "link" && picked.index === i;
              return (
                <tr key={i} className="clk" tabIndex={0} aria-selected={sel}
                  aria-label={`${g.bases[l.basis] || l.basis}: ${l.from_event_id} ${arrow(l)} ${l.to_event_id}, ${v.kind}`}
                  onClick={() => onPick(i)}
                  onKeyDown={(e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); onPick(i); } }}>
                  <td><KindTag kind={v.kind} />{v.declared && <span className="muted"> · {g.declared}</span>}{v.kind === "reconstructed" && <ReconstructedNote l={l} />}</td>
                  <td>{g.bases[l.basis] || l.basis}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{shortId(l.from_event_id)} {arrow(l)} {shortId(l.to_event_id)}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{l.order}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{l.trust}</td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {truncated && <p className="note">{g.linksTruncated}</p>}
    </>
  );
}

function Why({ v, causalText, heading, reasons }: { v: Verdict; causalText: string; heading: string; reasons: Record<string, string> }) {
  if (v.kind === "causal") return <p className="note why-causal">{causalText}</p>;
  return (
    <div className="why-block">
      <b>{heading}</b>
      <ul className="why">{v.reasons.map((r) => <li key={r} data-reason={r}>{reasons[r]}</li>)}</ul>
    </div>
  );
}

export function EvidenceDetail({ picked, edges, links, nodes, onClose }: {
  picked: Picked; edges: GraphEdge[]; links: GraphLink[]; nodes: GraphNode[]; onClose: () => void;
}) {
  const { lang, t: tc } = useConsole();
  const g = G[lang];
  const t = (ms: number | null | undefined) => (ms == null ? g.noTime : fmtTime(ms, lang));
  const close = <span className="aside"><button className="btn" onClick={onClose}>{g.closePanel}</button></span>;
  const ref = useRef<HTMLElement>(null);
  // the faceplate is long: bring the panel into view on every new selection (it opens below the graph and the list)
  useEffect(() => { ref.current?.scrollIntoView?.({ block: "nearest" }); }, [picked.type, picked.index]);

  if (picked.type === "edge") {
    const e = edges[picked.index];
    if (!e) return null;
    const v = edgeVerdict(e);
    const name = (id: string) => { const n = nodes.find((x) => x.entity_id === id); return n ? `${n.entity_type} ${n.entity_value}` : shortId(id); };
    return (
      <section ref={ref} className={`evidence-detail k-${v.kind}`} aria-live="polite" aria-label={g.detail} data-kind={v.kind}>
        <h3>{g.detail}{close}</h3>
        <dl className="kv">
          <dt>{g.kind}</dt><dd><KindTag kind={v.kind} /> <span className="muted">{g.kindGloss[v.kind]}</span></dd>
          <dt>{g.basis}</dt><dd>{g.bases.entity}</dd>
          <dt>{g.edgeKind}</dt><dd className="mono">{e.kind}</dd>
          <dt>{g.from}</dt><dd>{name(e.from)}</dd>
          <dt>{g.to}</dt><dd>{name(e.to)}</dd>
          <dt>{g.keys}</dt><dd className="muted">{g.noKeys}</dd>
          <dt>{g.interval}</dt>
          <dd>
            {e.first_ts_ms == null && e.last_ts_ms == null && e.ts_ms == null ? g.noTime
              : e.first_ts_ms != null || e.last_ts_ms != null ? <>{t(e.first_ts_ms)} – {t(e.last_ts_ms)}</> : t(e.ts_ms)}
            {e.evidence_count != null && <span className="muted"> · {g.evidenceCount(e.evidence_count, e.timed_evidence_count ?? 0)}</span>}
          </dd>
          <dt>{g.trust}</dt><dd className="muted">—</dd>
          <dt>{g.order}</dt><dd className="muted">{g.edgeOrder}</dd>
          {e.event_id && <><dt>{tc.event}</dt><dd className="mono">{e.event_id}</dd></>}
        </dl>
        <Why v={v} causalText={g.isCausal} heading={g.notCausal} reasons={g.reasons} />
      </section>
    );
  }

  const l = links[picked.index];
  if (!l) return null;
  const v = linkVerdict(l);
  return (
    <section ref={ref} className={`evidence-detail k-${v.kind}`} aria-live="polite" aria-label={g.detail} data-kind={v.kind}>
      <h3>{g.detail}{close}</h3>
      <dl className="kv">
        <dt>{g.kind}</dt>
        <dd><KindTag kind={v.kind} />{v.declared && <b className="declared"> · {g.declared}</b>} <span className="muted">{g.kindGloss[v.kind]}</span></dd>
        <dt>{g.basis}</dt><dd>{g.bases[l.basis] || l.basis}</dd>
        {v.kind === "reconstructed" && <><dt>{g.grade}</dt><dd><ReconstructedNote l={l} /></dd></>}
        <dt>{g.from}</dt><dd className="mono">{l.from_event_id}{l.from_alert_ids?.length ? <span className="muted"> · {g.alerts}: {l.from_alert_ids.map(shortId).join(", ")}</span> : null}</dd>
        <dt>{g.to}</dt><dd className="mono">{l.to_event_id}{l.to_alert_ids?.length ? <span className="muted"> · {g.alerts}: {l.to_alert_ids.map(shortId).join(", ")}</span> : null}</dd>
        <dt>{g.keys}</dt>
        <dd>
          {l.keys && l.keys.length > 0 ? (
            <>
              <ul className="keys" style={{ margin: 0, paddingLeft: 16 }}>
                {l.keys.map((k) => (
                  <li key={k.ns + k.h}>
                    {g.ns[k.ns] || k.ns} · <span className="mono">{k.from_role} → {k.to_role}</span> · <code className="mono" title={k.h}>{shortHash(k.h)}</code>
                  </li>
                ))}
              </ul>
              <span className="muted" style={{ fontSize: 12 }}>{g.keysNote}</span>
            </>
          ) : <span className="muted">{v.kind === "reconstructed" ? g.keysReconstructed : g.keysNone}</span>}
        </dd>
        <dt>{g.interval}</dt><dd>{t(l.from_ts_ms)} → {t(l.to_ts_ms)}</dd>
        <dt>{g.trust}</dt><dd>{g.trusts[l.trust] || l.trust}</dd>
        <dt>{g.order}</dt><dd>{g.orders[l.order] || l.order}</dd>
      </dl>
      <Why v={v} causalText={g.isCausal} heading={g.notCausal} reasons={g.reasons} />
    </section>
  );
}
