import { type CheckResult, type DetectedFinding, type ScanDeps, isNoRecordError } from "../types";

async function txt(deps: ScanDeps, name: string): Promise<string[]> {
  try {
    return await deps.resolveTxt(name);
  } catch (err) {
    if (isNoRecordError(err)) return [];
    throw err;
  }
}

const isSpf = (r: string) => /^v=spf1(\s|$)/i.test(r.trim());

// ---------------------------------------------------------------- SPF

const LOOKUP_MECHANISMS = /^[+\-~?]?(include:|a$|a:|a\/|mx$|mx:|mx\/|ptr|exists:)/i;

/** Counts DNS-querying terms in an SPF record, following include: and redirect= (RFC 7208 §4.6.4). */
export async function countSpfLookups(
  deps: ScanDeps,
  record: string,
  visited = new Set<string>(),
  depth = 0,
): Promise<number> {
  if (depth > 10) return 99;
  let count = 0;
  const terms = record.trim().split(/\s+/).slice(1);
  for (const term of terms) {
    const lower = term.toLowerCase();
    let target: string | null = null;
    if (LOOKUP_MECHANISMS.test(lower)) {
      count++;
      const m = lower.match(/^[+\-~?]?include:(.+)$/);
      if (m) target = m[1];
    } else if (lower.startsWith("redirect=")) {
      count++;
      target = lower.slice("redirect=".length);
    }
    if (target && !visited.has(target)) {
      visited.add(target);
      const child = (await txt(deps, target)).find(isSpf);
      if (child) count += await countSpfLookups(deps, child, visited, depth + 1);
    }
    if (count > 10) return count;
  }
  return count;
}

export async function checkSpf(domain: string, deps: ScanDeps): Promise<CheckResult> {
  const records = (await txt(deps, domain)).filter(isSpf);
  const findings: DetectedFinding[] = [];
  const base = { check: "spf", label: "SPF record" };

  if (records.length === 0) {
    return { ...base, passed: false, findings: [{ code: "SPF_MISSING", severity: "high", evidence: { domain } }] };
  }
  if (records.length > 1) {
    return {
      ...base,
      passed: false,
      observed: records.join(" | "),
      findings: [{ code: "SPF_MULTIPLE", severity: "high", evidence: { records } }],
    };
  }

  const record = records[0];
  const terms = record.trim().split(/\s+/).slice(1).map((t) => t.toLowerCase());
  const allTerm = terms.find((t) => /^[+\-~?]?all$/.test(t));
  const hasRedirect = terms.some((t) => t.startsWith("redirect="));

  if (allTerm === "+all" || allTerm === "all") {
    findings.push({ code: "SPF_PASS_ALL", severity: "critical", evidence: { record } });
  } else if (allTerm === "?all") {
    findings.push({ code: "SPF_NEUTRAL", severity: "medium", evidence: { record } });
  } else if (!allTerm && !hasRedirect) {
    findings.push({ code: "SPF_NO_ALL", severity: "medium", evidence: { record } });
  } else if (allTerm === "~all") {
    findings.push({ code: "SPF_SOFTFAIL", severity: "info", evidence: { record } });
  }

  if (terms.some((t) => /^[+\-~?]?ptr(:|$)/.test(t))) {
    findings.push({ code: "SPF_PTR", severity: "low", evidence: { record } });
  }

  const lookups = await countSpfLookups(deps, record, new Set([domain]));
  if (lookups > 10) {
    findings.push({ code: "SPF_TOO_MANY_LOOKUPS", severity: "high", evidence: { record, lookups } });
  }

  return {
    ...base,
    observed: record,
    passed: findings.every((f) => f.severity === "info"),
    findings,
  };
}

// ---------------------------------------------------------------- DMARC

export function parseDmarc(record: string): Record<string, string> {
  const tags: Record<string, string> = {};
  for (const part of record.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim().toLowerCase();
    const value = part.slice(idx + 1).trim();
    if (key) tags[key] = value;
  }
  return tags;
}

export async function checkDmarc(domain: string, deps: ScanDeps): Promise<CheckResult> {
  const records = (await txt(deps, `_dmarc.${domain}`)).filter((r) => /^v=dmarc1\s*(;|$)/i.test(r.trim()));
  const base = { check: "dmarc", label: "DMARC policy" };

  if (records.length === 0) {
    return { ...base, passed: false, findings: [{ code: "DMARC_MISSING", severity: "high", evidence: { domain } }] };
  }
  if (records.length > 1) {
    return { ...base, passed: false, findings: [{ code: "DMARC_MULTIPLE", severity: "high", evidence: { records } }] };
  }

  const record = records[0];
  const tags = parseDmarc(record);
  const policy = tags.p?.toLowerCase();
  const findings: DetectedFinding[] = [];

  if (!policy || !["none", "quarantine", "reject"].includes(policy)) {
    return { ...base, observed: record, passed: false, findings: [{ code: "DMARC_INVALID", severity: "high", evidence: { record } }] };
  }

  if (policy === "none") {
    findings.push({ code: "DMARC_POLICY_NONE", severity: "medium", evidence: { record, policy } });
  } else {
    const pct = tags.pct !== undefined ? Number(tags.pct) : 100;
    if (Number.isFinite(pct) && pct < 100) {
      findings.push({ code: "DMARC_PARTIAL", severity: "low", evidence: { record, pct } });
    }
    if (tags.sp?.toLowerCase() === "none") {
      findings.push({ code: "DMARC_SUBDOMAIN_NONE", severity: "low", evidence: { record } });
    }
  }

  if (!tags.rua) {
    findings.push({ code: "DMARC_NO_REPORTING", severity: "low", evidence: { record } });
  }

  return { ...base, observed: record, passed: findings.length === 0, findings };
}

// ---------------------------------------------------------------- DKIM

/** Selectors used by the most common NZ SME mail platforms and senders. */
export const COMMON_DKIM_SELECTORS = [
  "selector1", // Microsoft 365
  "selector2", // Microsoft 365
  "google", // Google Workspace
  "default",
  "dkim",
  "mail",
  "k1", // Mailchimp / Mandrill
  "k2",
  "s1", // SendGrid
  "s2",
  "mxvault",
  "zoho",
  "everlytickey1",
  "smtp",
];

/** Approximate RSA modulus size from a DKIM p= value (base64 SubjectPublicKeyInfo). */
export function estimateRsaBits(p: string): number {
  const bytes = Buffer.from(p.replace(/\s+/g, ""), "base64").length;
  // SPKI wrapping adds ~38 bytes for RSA (≈ 162 bytes ⇒ 1024-bit, ≈ 294 bytes ⇒ 2048-bit)
  return Math.max(0, Math.round(((bytes - 38) * 8) / 1024) * 1024);
}

export async function checkDkim(domain: string, deps: ScanDeps, selectors = COMMON_DKIM_SELECTORS): Promise<CheckResult> {
  const base = { check: "dkim", label: "DKIM signing" };
  const found: { selector: string; bits: number | null }[] = [];

  const results = await Promise.all(
    selectors.map(async (selector) => {
      try {
        const recs = await txt(deps, `${selector}._domainkey.${domain}`);
        return { selector, recs };
      } catch {
        return { selector, recs: [] as string[] };
      }
    }),
  );

  for (const { selector, recs } of results) {
    for (const rec of recs) {
      const pMatch = rec.match(/(?:^|;)\s*p=([^;]*)/i);
      if (!pMatch || pMatch[1].trim() === "") continue; // empty p= means revoked
      const isRsa = !/k=ed25519/i.test(rec);
      found.push({ selector, bits: isRsa ? estimateRsaBits(pMatch[1]) : null });
    }
  }

  if (found.length === 0) {
    return {
      ...base,
      passed: false,
      findings: [{ code: "DKIM_NOT_FOUND", severity: "medium", evidence: { selectorsChecked: selectors } }],
    };
  }

  const weak = found.filter((f) => f.bits !== null && f.bits < 2048);
  const findings: DetectedFinding[] = weak.length
    ? [
        {
          code: "DKIM_WEAK_KEY",
          severity: "medium",
          evidence: { selectors: weak.map((w) => `${w.selector} (~${w.bits} bits)`) },
        },
      ]
    : [];

  return {
    ...base,
    observed: `Found selector(s): ${found.map((f) => f.selector).join(", ")}`,
    passed: findings.length === 0,
    findings,
  };
}

// ---------------------------------------------------------------- MX

export async function checkMx(domain: string, deps: ScanDeps): Promise<CheckResult> {
  const base = { check: "mx", label: "Mail servers (MX)" };
  let mx: { exchange: string; priority: number }[] = [];
  try {
    mx = await deps.resolveMx(domain);
  } catch (err) {
    if (!isNoRecordError(err)) throw err;
  }
  // A "null MX" (RFC 7505) is an explicit, valid statement that the domain takes no mail.
  const real = mx.filter((m) => m.exchange && m.exchange !== ".");
  if (real.length === 0) {
    return { ...base, passed: false, findings: [{ code: "MX_MISSING", severity: "low", evidence: { nullMx: mx.length > 0 } }] };
  }
  return {
    ...base,
    passed: true,
    observed: real
      .sort((a, b) => a.priority - b.priority)
      .map((m) => `${m.priority} ${m.exchange}`)
      .join(", "),
    findings: [],
  };
}
