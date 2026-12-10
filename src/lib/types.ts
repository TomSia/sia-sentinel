import type { ScanReport, Severity } from "@/lib/scanner/types";

export type FindingStatus = "open" | "in_progress" | "resolved" | "accepted";

export interface Organisation {
  id: string;
  name: string;
  alert_email: string | null;
  created_at: string;
}

export interface Domain {
  id: string;
  org_id: string;
  name: string;
  verification_token: string;
  verified_at: string | null;
  last_scan_at: string | null;
  score: number | null;
  grade: string | null;
  created_at: string;
}

export interface Scan {
  id: string;
  org_id: string;
  domain_id: string;
  trigger: "manual" | "scheduled";
  status: "running" | "completed" | "failed";
  score: number | null;
  grade: string | null;
  report: ScanReport | null;
  error: string | null;
  started_at: string;
  finished_at: string | null;
}

export interface Finding {
  id: string;
  org_id: string;
  domain_id: string;
  code: string;
  severity: Severity;
  status: FindingStatus;
  evidence: Record<string, unknown>;
  note: string | null;
  first_seen: string;
  last_seen: string;
  resolved_at: string | null;
}

export const STATUS_LABEL: Record<FindingStatus, string> = {
  open: "Open",
  in_progress: "In progress",
  resolved: "Resolved",
  accepted: "Accepted risk",
};
