import type { CheckResult, DetectedFinding, ScanDeps, TlsProbeResult } from "../types";

const DAY_MS = 24 * 60 * 60 * 1000;

/** Tries the apex first, then www. Returns the first host that answers. */
async function probeTls(domain: string, deps: ScanDeps): Promise<{ host: string; result: TlsProbeResult } | null> {
  for (const host of [domain, `www.${domain}`]) {
    try {
      return { host, result: await deps.tlsProbe(host) };
    } catch {
      // try next host
    }
  }
  return null;
}

export async function checkTls(domain: string, deps: ScanDeps): Promise<CheckResult & { host: string | null }> {
  const base = { check: "tls", label: "Website certificate" };
  const probe = await probeTls(domain, deps);
  if (!probe) {
    return { ...base, host: null, passed: false, findings: [{ code: "WEB_UNREACHABLE", severity: "info", evidence: { domain } }] };
  }

  const { host, result } = probe;
  const findings: DetectedFinding[] = [];
  const daysLeft = Math.floor((result.validTo.getTime() - deps.now().getTime()) / DAY_MS);
  const evidence = {
    host,
    issuer: result.issuer,
    subject: result.subject,
    expires: result.validTo.toISOString().slice(0, 10),
    daysLeft,
  };

  if (daysLeft < 0) {
    findings.push({ code: "TLS_CERT_EXPIRED", severity: "critical", evidence });
  } else if (!result.authorized) {
    findings.push({
      code: "TLS_CERT_INVALID",
      severity: "critical",
      evidence: { ...evidence, reason: result.authorizationError },
    });
  }
  if (daysLeft >= 0 && daysLeft < 14) {
    findings.push({ code: "TLS_CERT_EXPIRING_SOON", severity: "high", evidence });
  } else if (daysLeft >= 14 && daysLeft < 30) {
    findings.push({ code: "TLS_CERT_EXPIRING", severity: "medium", evidence });
  }
  if (result.protocol && /^(SSLv|TLSv1$|TLSv1\.1$)/.test(result.protocol)) {
    findings.push({ code: "TLS_OLD_PROTOCOL", severity: "high", evidence: { host, protocol: result.protocol } });
  }

  return {
    ...base,
    host,
    passed: findings.length === 0,
    observed: `${result.issuer}, expires ${evidence.expires} (${daysLeft} days), ${result.protocol ?? "unknown protocol"}`,
    findings,
  };
}

const RECOMMENDED_HEADERS: { header: string; satisfiedBy?: (h: Record<string, string>) => boolean }[] = [
  { header: "x-content-type-options" },
  {
    header: "x-frame-options",
    satisfiedBy: (h) => /frame-ancestors/i.test(h["content-security-policy"] ?? ""),
  },
  { header: "content-security-policy" },
  { header: "referrer-policy" },
];

export async function checkHttps(domain: string, host: string | null, deps: ScanDeps): Promise<CheckResult> {
  const base = { check: "https", label: "HTTPS & security headers" };
  if (!host) return { ...base, passed: true, findings: [], observed: "Skipped (no HTTPS website found)" };

  const findings: DetectedFinding[] = [];

  // 1. Does plain HTTP redirect to HTTPS?
  try {
    const http = await deps.httpProbe(`http://${host}/`);
    const redirectsToHttps = http.status >= 300 && http.status < 400 && /^https:\/\//i.test(http.location ?? "");
    if (!redirectsToHttps) {
      findings.push({
        code: "HTTP_NO_REDIRECT",
        severity: "medium",
        evidence: { url: `http://${host}/`, status: http.status, location: http.location },
      });
    }
  } catch {
    // Port 80 closed is fine: nothing is served insecurely.
  }

  // 2. Security headers on the HTTPS response.
  try {
    let res = await deps.httpProbe(`https://${host}/`);
    // Follow one redirect if it stays on the customer's own domain (e.g. apex → www).
    if (res.status >= 300 && res.status < 400 && res.location) {
      try {
        const next = new URL(res.location, `https://${host}/`);
        if (next.protocol === "https:" && (next.hostname === domain || next.hostname.endsWith(`.${domain}`))) {
          res = await deps.httpProbe(next.toString());
        }
      } catch {
        // malformed Location header: keep the original response
      }
    }
    const h = res.headers;

    if (!h["strict-transport-security"]) {
      findings.push({ code: "HSTS_MISSING", severity: "low", evidence: { url: `https://${host}/` } });
    }

    const missing = RECOMMENDED_HEADERS.filter(({ header, satisfiedBy }) => !h[header] && !(satisfiedBy?.(h) ?? false)).map(
      (x) => x.header,
    );
    if (missing.length > 0) {
      findings.push({ code: "SECURITY_HEADERS_MISSING", severity: "low", evidence: { missing } });
    }

    const disclosed = [h["server"], h["x-powered-by"]].filter((v): v is string => !!v && /\d+\.\d+/.test(v));
    if (disclosed.length > 0) {
      findings.push({ code: "SERVER_VERSION_DISCLOSED", severity: "low", evidence: { headers: disclosed } });
    }
  } catch {
    // TLS check already reports reachability problems.
  }

  return { ...base, passed: findings.length === 0, findings };
}
