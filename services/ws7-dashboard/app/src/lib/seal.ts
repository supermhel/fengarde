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

/** Whether a cap cut the incident (member cap, or events the alerts did not cite): the package is not all of it. */
export function isCut(pkg: Pick<EvidencePackage, "blocks" | "missing_events">): boolean {
  return memberCapReached(pkg) || !!pkg.missing_events?.uncited_by_cap;
}

/** Whether something the incident or its alerts name is not in the package: then "all" is not everything. */
export function hasGap(pkg: Pick<EvidencePackage, "missing_events" | "missing_alerts">): boolean {
  const m = pkg.missing_events;
  return !!(pkg.missing_alerts?.length || m?.count || m?.alerts_without_evidence?.length);
}
