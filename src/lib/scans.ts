import "server-only";
import { sendChangeAlert } from "@/lib/alerts";
import { reconcileFindings, type AlertItem } from "@/lib/reconcile";
import { runScan } from "@/lib/scanner";
import { nodeScanDeps } from "@/lib/scanner/net";
import { createAdminClient } from "@/lib/supabase/admin";
import type { Domain, Finding } from "@/lib/types";

export interface ScanOutcome {
  ok: boolean;
  error?: string;
  score?: number;
  newIssues: AlertItem[];
  resolved: AlertItem[];
}

/**
 * Runs a scan for a verified domain and reconciles findings:
 *  - newly detected issue      → insert as "open"
 *  - previously resolved issue → reopen
 *  - issue no longer detected  → auto-resolve
 * Callers MUST have already checked the user may access this domain (or be the cron job).
 */
export async function scanDomain(domainId: string, trigger: "manual" | "scheduled"): Promise<ScanOutcome> {
  const db = createAdminClient();
  const { data: domain } = await db.from("domains").select("*").eq("id", domainId).single<Domain>();
  if (!domain) return { ok: false, error: "Domain not found", newIssues: [], resolved: [] };
  if (!domain.verified_at) return { ok: false, error: "Domain is not verified", newIssues: [], resolved: [] };

  const { data: scan } = await db
    .from("scans")
    .insert({ org_id: domain.org_id, domain_id: domain.id, trigger })
    .select("id")
    .single<{ id: string }>();
  if (!scan) return { ok: false, error: "Could not start scan", newIssues: [], resolved: [] };

  let report;
  try {
    report = await runScan(domain.name, nodeScanDeps);
  } catch (err) {
    const message = (err as Error)?.message ?? "Scan failed";
    await db.from("scans").update({ status: "failed", error: message, finished_at: new Date().toISOString() }).eq("id", scan.id);
    // Record the attempt so the scheduler doesn't retry this domain in a tight loop.
    await db.from("domains").update({ last_scan_at: new Date().toISOString() }).eq("id", domain.id);
    return { ok: false, error: message, newIssues: [], resolved: [] };
  }

  const now = report.finishedAt;
  const { data: existingRows } = await db.from("findings").select("id,code,status,severity").eq("domain_id", domain.id);
  const existing = (existingRows ?? []) as Pick<Finding, "id" | "code" | "status" | "severity">[];
  const plan = reconcileFindings(existing, report.findings);

  if (plan.inserts.length) {
    await db.from("findings").insert(
      plan.inserts.map((f) => ({
        org_id: domain.org_id,
        domain_id: domain.id,
        code: f.code,
        severity: f.severity,
        evidence: f.evidence,
        first_seen: now,
        last_seen: now,
      })),
    );
  }
  await Promise.all([
    ...plan.updates.map(({ id, finding, reopen }) =>
      db
        .from("findings")
        .update({
          severity: finding.severity,
          evidence: finding.evidence,
          last_seen: now,
          ...(reopen ? { status: "open", resolved_at: null } : {}),
        })
        .eq("id", id),
    ),
    ...plan.resolves.map(({ id }) => db.from("findings").update({ status: "resolved", resolved_at: now }).eq("id", id)),
  ]);
  const { newIssues, resolved } = plan;

  await db
    .from("scans")
    .update({ status: "completed", score: report.score, grade: report.grade, report, finished_at: now })
    .eq("id", scan.id);
  await db.from("domains").update({ score: report.score, grade: report.grade, last_scan_at: now }).eq("id", domain.id);

  // Only email on scheduled scans; for manual scans the user is looking at the screen.
  // Skip the very first scan (no history yet) to avoid an alarming first email.
  const isFirstScan = existing.length === 0 && !domain.last_scan_at;
  if (trigger === "scheduled" && !isFirstScan && (newIssues.length || resolved.length)) {
    const { data: org } = await db.from("organisations").select("alert_email").eq("id", domain.org_id).single<{ alert_email: string | null }>();
    if (org?.alert_email) {
      await sendChangeAlert({ to: org.alert_email, domain: domain.name, domainId: domain.id, score: report.score, newIssues, resolved }).catch(
        (e) => console.error("[alerts]", e),
      );
    }
  }

  return { ok: true, score: report.score, newIssues, resolved };
}
