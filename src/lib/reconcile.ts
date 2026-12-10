import type { DetectedFinding, Severity } from "@/lib/scanner/types";
import type { Finding } from "@/lib/types";

const ALERT_SEVERITIES: Severity[] = ["critical", "high", "medium"];

export interface AlertItem {
  code: string;
  severity: Severity;
}

export interface ReconcilePlan {
  inserts: DetectedFinding[];
  /** Existing rows that were detected again. `reopen` = it had been resolved and is back. */
  updates: { id: string; finding: DetectedFinding; reopen: boolean }[];
  /** Existing rows no longer detected: mark resolved. */
  resolves: { id: string; code: string; severity: Severity }[];
  newIssues: AlertItem[];
  resolved: AlertItem[];
}

/**
 * Pure diff between what's in the database and what the latest scan found.
 *  - new code               → insert (open)
 *  - resolved code is back  → reopen
 *  - open / in progress / accepted code is gone → resolve
 * Accepted risks stay accepted while still detected.
 */
export function reconcileFindings(existing: Pick<Finding, "id" | "code" | "status" | "severity">[], detected: DetectedFinding[]): ReconcilePlan {
  const byCode = new Map(existing.map((f) => [f.code, f]));
  const seen = new Map<string, DetectedFinding>();
  for (const f of detected) if (!seen.has(f.code)) seen.set(f.code, f);

  const plan: ReconcilePlan = { inserts: [], updates: [], resolves: [], newIssues: [], resolved: [] };
  const alertable = (s: Severity) => ALERT_SEVERITIES.includes(s);

  for (const [code, f] of seen) {
    const prev = byCode.get(code);
    if (!prev) {
      plan.inserts.push(f);
      if (alertable(f.severity)) plan.newIssues.push({ code, severity: f.severity });
    } else {
      const reopen = prev.status === "resolved";
      plan.updates.push({ id: prev.id, finding: f, reopen });
      if (reopen && alertable(f.severity)) plan.newIssues.push({ code, severity: f.severity });
    }
  }
  for (const prev of existing) {
    if (!seen.has(prev.code) && prev.status !== "resolved") {
      plan.resolves.push({ id: prev.id, code: prev.code, severity: prev.severity });
      if (alertable(prev.severity)) plan.resolved.push({ code: prev.code, severity: prev.severity });
    }
  }
  return plan;
}
