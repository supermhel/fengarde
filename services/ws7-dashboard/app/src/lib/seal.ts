// What the seal statuses of an evidence package prove (services/ws3-indexer/INTERFACE.md, "What WS-3 checks itself").
// An intact hash chain only shows that the package is consistent. That the stored alerts and events are what was
// sealed is shown by `sealed` alone; every other status, and one this console does not know, leaves it open.
import type { EvidencePackage } from "../data/api";

/** Every status but `sealed`, the most serious first. */
export const OPEN_STATUSES = ["invalid", "mismatch", "superseded", "unverified", "pending", "unsealed"] as const;

export interface OpenSeal { status: string; count: number; reason?: string }

/** Alerts and events in the package, and those whose seal is not proven, by status with the first reason given. */
export function sealSummary(pkg: Pick<EvidencePackage, "blocks">): { total: number; unproven: number; open: OpenSeal[] } {
  const docs = pkg.blocks.filter((b) => /^(alert|event):/.test(b.block_id));
  const open = new Map<string, OpenSeal>();
  for (const b of docs) {
    const status = b.seal ? String(b.seal.status) : "unsealed"; // a v1 package has no seals
    if (status === "sealed") continue;
    const seen = open.get(status);
    if (seen) seen.count++;
    else open.set(status, { status, count: 1, reason: b.seal?.reason });
  }
  const rank = (s: string) => (OPEN_STATUSES as readonly string[]).indexOf(s); // unknown: -1, first
  const list = [...open.values()].sort((a, b) => rank(a.status) - rank(b.status));
  return { total: docs.length, unproven: list.reduce((n, o) => n + o.count, 0), open: list };
}

/** Whether WS-8's member cap cut the incident: older alerts are no longer named by it. */
export function memberCapReached(pkg: Pick<EvidencePackage, "blocks">): boolean {
  const content = pkg.blocks.find((b) => b.block_id === "incident")?.content as { truncated?: unknown } | undefined;
  return !!content?.truncated;
}

/** WS-8's default horizon, which the package does not carry. */
const HORIZON_MS = 24 * 3600 * 1000;

function incidentAndAlerts(pkg: Pick<EvidencePackage, "blocks">) {
  const incident = (pkg.blocks.find((b) => b.block_id === "incident")?.content ?? {}) as
    { first_seen?: unknown; last_seen?: unknown; tactics?: unknown };
  const alerts = pkg.blocks.filter((b) => b.block_id.startsWith("alert:"))
    .map((b) => (b.content ?? {}) as { time?: unknown; mitre?: { tactic?: unknown } });
  const ms = (v: unknown) => (typeof v === "number" ? Math.trunc(v) : null);
  const times = alerts.map((a) => ms(a.time)).filter((t): t is number => t !== null);
  return { incident, alerts, times, first: ms(incident.first_seen), last: ms(incident.last_seen) };
}

/** Whether older alerts left the incident without it saying so: a tactic has no listed alert, or no listed
 *  alert has its first_seen and it spans 24 h or more. Same rule as evidence_package.cut_of; not asked while
 *  a listed alert is missing from the package. */
export function olderAlertsMissing(pkg: Pick<EvidencePackage, "blocks" | "missing_alerts">): boolean {
  if (pkg.missing_alerts?.length) return false;
  const { incident, alerts, times, first, last } = incidentAndAlerts(pkg);
  const held = new Set(alerts.map((a) => a.mitre?.tactic));
  if (Array.isArray(incident.tactics) && incident.tactics.some((t) => !held.has(t))) return true;
  if (first === null || times.includes(first)) return false;
  return last === null || last - first >= HORIZON_MS;
}

/** Seconds (rounded up) by which an incident under 24 h starts before its earliest listed alert, else 0. */
export function startsBeforeAlerts(pkg: Pick<EvidencePackage, "blocks" | "missing_alerts">): number {
  const { times, first, last } = incidentAndAlerts(pkg);
  if (pkg.missing_alerts?.length || first === null || last === null || last - first >= HORIZON_MS || !times.length) return 0;
  return Math.max(0, Math.ceil((Math.min(...times) - first) / 1000));
}

/** Whether the incident was cut (member cap, older alerts missing, or events the alerts did not cite): the
 *  package is not all of it. */
export function isCut(pkg: Pick<EvidencePackage, "blocks" | "missing_events" | "missing_alerts">): boolean {
  return memberCapReached(pkg) || olderAlertsMissing(pkg) || !!pkg.missing_events?.uncited_by_cap;
}

/** Whether something the incident or its alerts name is not in the package: then "all" is not everything. */
export function hasGap(pkg: Pick<EvidencePackage, "missing_events" | "missing_alerts">): boolean {
  const m = pkg.missing_events;
  return !!(pkg.missing_alerts?.length || m?.count || m?.alerts_without_evidence?.length);
}
