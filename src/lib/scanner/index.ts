import { checkDkim, checkDmarc, checkMx, checkSpf } from "./checks/email";
import { checkHttps, checkTls } from "./checks/web";
import { type CheckResult, type DetectedFinding, type ScanDeps, type ScanReport, type Severity, ScanAbortedError } from "./types";

export * from "./types";
export { FINDING_LIBRARY, getFindingDefinition } from "./library";

const PENALTY: Record<Severity, number> = { critical: 30, high: 15, medium: 8, low: 3, info: 0 };

export function scoreFindings(findings: Pick<DetectedFinding, "severity">[]): { score: number; grade: ScanReport["grade"] } {
  const score = Math.max(0, 100 - findings.reduce((sum, f) => sum + PENALTY[f.severity], 0));
  const grade = score >= 90 ? "A" : score >= 75 ? "B" : score >= 60 ? "C" : score >= 40 ? "D" : "F";
  return { score, grade };
}

/** Wraps a check so one failing check (e.g. DNS timeout) doesn't abort the whole scan. */
async function safe(check: string, label: string, fn: () => Promise<CheckResult>): Promise<CheckResult> {
  try {
    return await fn();
  } catch (err) {
    return {
      check,
      label,
      passed: false,
      findings: [],
      observed: `Check could not be completed: ${(err as Error)?.message ?? "unknown error"}`,
    };
  }
}

/**
 * Missing-record findings are only trustworthy if DNS itself is working.
 * NXDOMAIN or a resolver failure here aborts the scan instead of reporting
 * a page of false "record missing" alarms.
 */
async function preflight(domain: string, deps: ScanDeps): Promise<void> {
  try {
    await deps.resolveNs(domain);
  } catch (err) {
    const code = (err as { code?: string })?.code;
    if (code === "ENODATA") return; // name exists, just has no NS of its own (normal for subdomains)
    if (code === "ENOTFOUND" || code === "NXDOMAIN") {
      throw new ScanAbortedError(`${domain} does not exist in DNS (or our DNS resolver is unavailable).`);
    }
    throw new ScanAbortedError(`DNS lookup for ${domain} failed (${code ?? "unknown error"}). Try again shortly.`);
  }
}

export async function runScan(domain: string, deps: ScanDeps): Promise<ScanReport> {
  const startedAt = deps.now().toISOString();
  await preflight(domain, deps);

  const [spf, dmarc, dkim, mx, tls] = await Promise.all([
    safe("spf", "SPF record", () => checkSpf(domain, deps)),
    safe("dmarc", "DMARC policy", () => checkDmarc(domain, deps)),
    safe("dkim", "DKIM signing", () => checkDkim(domain, deps)),
    safe("mx", "Mail servers (MX)", () => checkMx(domain, deps)),
    safe("tls", "Website certificate", () => checkTls(domain, deps)),
  ]);
  const host = (tls as CheckResult & { host?: string | null }).host ?? null;
  const https = await safe("https", "HTTPS & security headers", () => checkHttps(domain, host, deps));

  const checks = [spf, dmarc, dkim, mx, tls, https].map(({ check, label, passed, findings, observed }) => ({
    check,
    label,
    passed,
    findings,
    observed,
  }));
  const findings = checks.flatMap((c) => c.findings);
  const { score, grade } = scoreFindings(findings);

  return { domain, startedAt, finishedAt: deps.now().toISOString(), score, grade, checks, findings };
}
