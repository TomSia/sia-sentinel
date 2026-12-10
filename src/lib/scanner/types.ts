export type Severity = "critical" | "high" | "medium" | "low" | "info";

export const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low", "info"];

/** A single issue detected by a check. `code` keys into the finding library. */
export interface DetectedFinding {
  code: string;
  severity: Severity;
  /** Raw facts that back up the finding, shown to the customer as evidence. */
  evidence: Record<string, string | number | boolean | string[] | null>;
}

export interface CheckResult {
  /** Stable check identifier, e.g. "spf". */
  check: string;
  label: string;
  passed: boolean;
  findings: DetectedFinding[];
  /** Short human summary of what was observed, e.g. "v=spf1 include:_spf.google.com ~all". */
  observed?: string;
}

export interface TlsProbeResult {
  authorized: boolean;
  authorizationError: string | null;
  validTo: Date;
  validFrom: Date;
  issuer: string;
  subject: string;
  protocol: string | null;
}

export interface HttpProbeResult {
  status: number;
  headers: Record<string, string>;
  location: string | null;
}

/**
 * Everything the scanner touches on the network goes through this interface.
 * That keeps the checks pure and lets tests supply fake DNS/TLS/HTTP responses.
 */
export interface ScanDeps {
  resolveTxt(name: string): Promise<string[]>;
  resolveMx(name: string): Promise<{ exchange: string; priority: number }[]>;
  /** Used as a pre-flight to prove the domain exists and DNS is working. */
  resolveNs(name: string): Promise<string[]>;
  tlsProbe(host: string): Promise<TlsProbeResult>;
  httpProbe(url: string): Promise<HttpProbeResult>;
  now(): Date;
}

export interface ScanReport {
  domain: string;
  startedAt: string;
  finishedAt: string;
  score: number;
  grade: "A" | "B" | "C" | "D" | "F";
  checks: CheckResult[];
  findings: DetectedFinding[];
}

/** DNS "no such record" errors are expected answers, not failures. */
export function isNoRecordError(err: unknown): boolean {
  const code = (err as { code?: string })?.code;
  return code === "ENODATA" || code === "ENOTFOUND" || code === "NXDOMAIN";
}

/** Thrown when a scan can't produce trustworthy results (e.g. DNS is down or the domain doesn't exist). */
export class ScanAbortedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ScanAbortedError";
  }
}
