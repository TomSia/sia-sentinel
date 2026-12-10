import { describe, expect, it } from "vitest";
import { checkDkim, checkDmarc, checkMx, checkSpf, countSpfLookups, estimateRsaBits } from "./checks/email";
import { checkHttps, checkTls } from "./checks/web";
import { hasVerificationRecord, isPrivateAddress, normaliseDomain } from "./domain";
import { runScan, scoreFindings } from "./index";
import { FINDING_LIBRARY } from "./library";
import type { HttpProbeResult, ScanDeps, TlsProbeResult } from "./types";

const NOW = new Date("2026-12-01T00:00:00Z");
const noData = () => Object.assign(new Error("no data"), { code: "ENODATA" });

// 2048-bit and 1024-bit RSA SPKI public keys are 294 and 162 bytes long respectively.
const KEY_2048 = Buffer.alloc(294, 1).toString("base64");
const KEY_1024 = Buffer.alloc(162, 1).toString("base64");

function goodCert(daysLeft = 80, overrides: Partial<TlsProbeResult> = {}): TlsProbeResult {
  return {
    authorized: true,
    authorizationError: null,
    validFrom: new Date(NOW.getTime() - 10 * 86400000),
    validTo: new Date(NOW.getTime() + daysLeft * 86400000),
    issuer: "Let's Encrypt",
    subject: "example.co.nz",
    protocol: "TLSv1.3",
    ...overrides,
  };
}

const SECURE_HEADERS = {
  "strict-transport-security": "max-age=31536000",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "content-security-policy": "default-src 'self'",
  "referrer-policy": "strict-origin-when-cross-origin",
};

function fakeDeps(opts: {
  txt?: Record<string, string[]>;
  mx?: Record<string, { exchange: string; priority: number }[]>;
  tls?: Record<string, TlsProbeResult | Error>;
  http?: Record<string, HttpProbeResult | Error>;
  nxdomain?: boolean;
}): ScanDeps {
  return {
    resolveTxt: async (name) => {
      const r = opts.txt?.[name];
      if (!r) throw noData();
      return r;
    },
    resolveNs: async (name) => {
      if (opts.nxdomain) throw Object.assign(new Error("not found"), { code: "ENOTFOUND" });
      return [`ns1.${name}`];
    },
    resolveMx: async (name) => {
      const r = opts.mx?.[name];
      if (!r) throw noData();
      return r;
    },
    tlsProbe: async (host) => {
      const r = opts.tls?.[host];
      if (!r || r instanceof Error) throw r ?? new Error("ECONNREFUSED");
      return r;
    },
    httpProbe: async (url) => {
      const r = opts.http?.[url];
      if (!r || r instanceof Error) throw r ?? new Error("ECONNREFUSED");
      return r;
    },
    now: () => NOW,
  };
}

const codes = (r: { findings: { code: string }[] }) => r.findings.map((f) => f.code);

describe("SPF", () => {
  it("flags a missing record", async () => {
    expect(codes(await checkSpf("a.nz", fakeDeps({ txt: { "a.nz": ["google-site-verification=x"] } })))).toEqual(["SPF_MISSING"]);
  });
  it("flags multiple records", async () => {
    const r = await checkSpf("a.nz", fakeDeps({ txt: { "a.nz": ["v=spf1 -all", "v=spf1 mx -all"] } }));
    expect(codes(r)).toEqual(["SPF_MULTIPLE"]);
  });
  it("flags +all and bare all as critical", async () => {
    for (const rec of ["v=spf1 +all", "v=spf1 mx all"]) {
      const r = await checkSpf("a.nz", fakeDeps({ txt: { "a.nz": [rec] } }));
      expect(codes(r)).toContain("SPF_PASS_ALL");
    }
  });
  it("flags ?all and missing all", async () => {
    expect(codes(await checkSpf("a.nz", fakeDeps({ txt: { "a.nz": ["v=spf1 mx ?all"] } })))).toEqual(["SPF_NEUTRAL"]);
    expect(codes(await checkSpf("a.nz", fakeDeps({ txt: { "a.nz": ["v=spf1 mx"] } })))).toEqual(["SPF_NO_ALL"]);
  });
  it("accepts redirect= in place of all", async () => {
    const r = await checkSpf("a.nz", fakeDeps({ txt: { "a.nz": ["v=spf1 redirect=_spf.a.nz"], "_spf.a.nz": ["v=spf1 -all"] } }));
    expect(r.passed).toBe(true);
    expect(codes(r)).toEqual([]);
  });
  it("passes -all and treats ~all as informational", async () => {
    const hard = await checkSpf("a.nz", fakeDeps({ txt: { "a.nz": ["v=spf1 include:_spf.google.com -all"], "_spf.google.com": ["v=spf1 ip4:1.2.3.0/24 -all"] } }));
    expect(hard.passed).toBe(true);
    const soft = await checkSpf("a.nz", fakeDeps({ txt: { "a.nz": ["v=spf1 mx ~all"] } }));
    expect(soft.passed).toBe(true);
    expect(codes(soft)).toEqual(["SPF_SOFTFAIL"]);
  });
  it("counts nested lookups and flags more than 10", async () => {
    const txt: Record<string, string[]> = { "a.nz": ["v=spf1 include:i1.nz include:i2.nz -all"] };
    txt["i1.nz"] = ["v=spf1 a mx include:i3.nz include:i4.nz -all"];
    txt["i2.nz"] = ["v=spf1 a mx exists:x.nz include:i5.nz -all"];
    txt["i3.nz"] = ["v=spf1 a mx -all"];
    txt["i4.nz"] = ["v=spf1 ip4:1.1.1.1 -all"];
    txt["i5.nz"] = ["v=spf1 a -all"];
    const deps = fakeDeps({ txt });
    expect(await countSpfLookups(deps, txt["a.nz"][0])).toBe(13);
    expect(codes(await checkSpf("a.nz", deps))).toContain("SPF_TOO_MANY_LOOKUPS");
  });
  it("does not loop forever on circular includes", async () => {
    const deps = fakeDeps({ txt: { "a.nz": ["v=spf1 include:b.nz -all"], "b.nz": ["v=spf1 include:a.nz -all"] } });
    expect(await countSpfLookups(deps, "v=spf1 include:b.nz -all", new Set(["a.nz"]))).toBe(2);
  });
  it("flags ptr", async () => {
    expect(codes(await checkSpf("a.nz", fakeDeps({ txt: { "a.nz": ["v=spf1 ptr -all"] } })))).toContain("SPF_PTR");
  });
});

describe("DMARC", () => {
  const dm = (rec: string) => checkDmarc("a.nz", fakeDeps({ txt: { "_dmarc.a.nz": [rec] } }));
  it("flags a missing record", async () => {
    expect(codes(await checkDmarc("a.nz", fakeDeps({})))).toEqual(["DMARC_MISSING"]);
  });
  it("flags invalid policy", async () => {
    expect(codes(await dm("v=DMARC1; rua=mailto:x@a.nz"))).toEqual(["DMARC_INVALID"]);
    expect(codes(await dm("v=DMARC1; p=maybe"))).toEqual(["DMARC_INVALID"]);
  });
  it("flags p=none and missing reporting", async () => {
    expect(codes(await dm("v=DMARC1; p=none"))).toEqual(["DMARC_POLICY_NONE", "DMARC_NO_REPORTING"]);
  });
  it("flags pct < 100 and sp=none", async () => {
    expect(codes(await dm("v=DMARC1; p=reject; pct=50; sp=none; rua=mailto:d@a.nz"))).toEqual(["DMARC_PARTIAL", "DMARC_SUBDOMAIN_NONE"]);
  });
  it("passes a strong policy", async () => {
    const r = await dm("v=DMARC1; p=reject; rua=mailto:d@a.nz");
    expect(r.passed).toBe(true);
  });
  it("flags multiple records", async () => {
    const r = await checkDmarc("a.nz", fakeDeps({ txt: { "_dmarc.a.nz": ["v=DMARC1; p=none", "v=DMARC1; p=reject"] } }));
    expect(codes(r)).toEqual(["DMARC_MULTIPLE"]);
  });
});

describe("DKIM", () => {
  it("estimates RSA key size", () => {
    expect(estimateRsaBits(KEY_2048)).toBe(2048);
    expect(estimateRsaBits(KEY_1024)).toBe(1024);
  });
  it("finds Microsoft 365 selectors", async () => {
    const r = await checkDkim("a.nz", fakeDeps({ txt: { "selector1._domainkey.a.nz": [`v=DKIM1; k=rsa; p=${KEY_2048}`] } }));
    expect(r.passed).toBe(true);
    expect(r.observed).toContain("selector1");
  });
  it("flags weak keys", async () => {
    const r = await checkDkim("a.nz", fakeDeps({ txt: { "google._domainkey.a.nz": [`v=DKIM1; k=rsa; p=${KEY_1024}`] } }));
    expect(codes(r)).toEqual(["DKIM_WEAK_KEY"]);
  });
  it("ignores revoked keys and reports not found", async () => {
    const r = await checkDkim("a.nz", fakeDeps({ txt: { "google._domainkey.a.nz": ["v=DKIM1; p="] } }));
    expect(codes(r)).toEqual(["DKIM_NOT_FOUND"]);
  });
});

describe("MX", () => {
  it("passes with MX records", async () => {
    const r = await checkMx("a.nz", fakeDeps({ mx: { "a.nz": [{ exchange: "a-nz.mail.protection.outlook.com", priority: 0 }] } }));
    expect(r.passed).toBe(true);
  });
  it("flags missing or null MX", async () => {
    expect(codes(await checkMx("a.nz", fakeDeps({})))).toEqual(["MX_MISSING"]);
    expect(codes(await checkMx("a.nz", fakeDeps({ mx: { "a.nz": [{ exchange: ".", priority: 0 }] } })))).toEqual(["MX_MISSING"]);
  });
});

describe("TLS", () => {
  it("passes a healthy cert", async () => {
    const r = await checkTls("a.nz", fakeDeps({ tls: { "a.nz": goodCert() } }));
    expect(r.passed).toBe(true);
    expect(r.host).toBe("a.nz");
  });
  it("falls back to www", async () => {
    const r = await checkTls("a.nz", fakeDeps({ tls: { "www.a.nz": goodCert() } }));
    expect(r.host).toBe("www.a.nz");
  });
  it("grades expiry windows", async () => {
    expect(codes(await checkTls("a.nz", fakeDeps({ tls: { "a.nz": goodCert(-1) } })))).toEqual(["TLS_CERT_EXPIRED"]);
    expect(codes(await checkTls("a.nz", fakeDeps({ tls: { "a.nz": goodCert(5) } })))).toEqual(["TLS_CERT_EXPIRING_SOON"]);
    expect(codes(await checkTls("a.nz", fakeDeps({ tls: { "a.nz": goodCert(20) } })))).toEqual(["TLS_CERT_EXPIRING"]);
  });
  it("flags untrusted certs and old protocols", async () => {
    const r = await checkTls(
      "a.nz",
      fakeDeps({ tls: { "a.nz": goodCert(80, { authorized: false, authorizationError: "DEPTH_ZERO_SELF_SIGNED_CERT", protocol: "TLSv1.1" }) } }),
    );
    expect(codes(r)).toEqual(["TLS_CERT_INVALID", "TLS_OLD_PROTOCOL"]);
  });
  it("reports unreachable sites as info", async () => {
    const r = await checkTls("a.nz", fakeDeps({}));
    expect(r.findings[0]).toMatchObject({ code: "WEB_UNREACHABLE", severity: "info" });
  });
});

describe("HTTPS", () => {
  it("passes a well-configured site", async () => {
    const r = await checkHttps(
      "a.nz",
      "a.nz",
      fakeDeps({
        http: {
          "http://a.nz/": { status: 301, headers: {}, location: "https://a.nz/" },
          "https://a.nz/": { status: 200, headers: SECURE_HEADERS, location: null },
        },
      }),
    );
    expect(codes(r)).toEqual([]);
  });
  it("follows an on-domain redirect before checking headers", async () => {
    const r = await checkHttps(
      "a.nz",
      "a.nz",
      fakeDeps({
        http: {
          "https://a.nz/": { status: 301, headers: {}, location: "https://www.a.nz/" },
          "https://www.a.nz/": { status: 200, headers: SECURE_HEADERS, location: null },
        },
      }),
    );
    expect(codes(r)).toEqual([]);
  });
  it("flags missing redirect, headers and version disclosure", async () => {
    const r = await checkHttps(
      "a.nz",
      "a.nz",
      fakeDeps({
        http: {
          "http://a.nz/": { status: 200, headers: {}, location: null },
          "https://a.nz/": { status: 200, headers: { server: "Apache/2.4.29 (Ubuntu)" }, location: null },
        },
      }),
    );
    expect(codes(r)).toEqual(["HTTP_NO_REDIRECT", "HSTS_MISSING", "SECURITY_HEADERS_MISSING", "SERVER_VERSION_DISCLOSED"]);
  });
});

describe("runScan", () => {
  it("produces a full report and survives a failing check", async () => {
    const deps = fakeDeps({
      txt: { "a.nz": ["v=spf1 include:spf.protection.outlook.com -all"], "_dmarc.a.nz": ["v=DMARC1; p=none; rua=mailto:d@a.nz"] },
      mx: { "a.nz": [{ exchange: "mx.a.nz", priority: 10 }] },
      tls: { "a.nz": goodCert() },
    });
    deps.resolveMx = async () => {
      throw Object.assign(new Error("timeout"), { code: "ETIMEOUT" });
    };
    const report = await runScan("a.nz", deps);
    expect(report.checks.map((c) => c.check)).toEqual(["spf", "dmarc", "dkim", "mx", "tls", "https"]);
    expect(report.checks.find((c) => c.check === "mx")?.observed).toMatch(/could not be completed/);
    expect(report.findings.map((f) => f.code)).toEqual(expect.arrayContaining(["DMARC_POLICY_NONE", "DKIM_NOT_FOUND"]));
    expect(report.score).toBe(100 - 8 - 8);
    expect(report.grade).toBe("B");
  });
  it("aborts instead of reporting false 'missing' findings when the domain doesn't resolve", async () => {
    await expect(runScan("a.nz", fakeDeps({ nxdomain: true }))).rejects.toThrow(/does not exist/);
  });
  it("every emitted finding code exists in the library", async () => {
    const report = await runScan("a.nz", fakeDeps({ txt: { "a.nz": ["v=spf1 +all ptr"] }, tls: { "a.nz": goodCert(-3) } }));
    for (const f of report.findings) expect(FINDING_LIBRARY[f.code], f.code).toBeDefined();
  });
});

describe("scoring", () => {
  it("floors at zero and grades", () => {
    expect(scoreFindings([])).toEqual({ score: 100, grade: "A" });
    expect(scoreFindings(Array(5).fill({ severity: "critical" }))).toEqual({ score: 0, grade: "F" });
  });
});

describe("domain helpers", () => {
  it("normalises user input", () => {
    expect(normaliseDomain("https://www.Example.co.nz/about?x=1")).toBe("example.co.nz");
    expect(normaliseDomain("example.nz.")).toBe("example.nz");
    expect(normaliseDomain("user@mail.example.nz:8443")).toBe("mail.example.nz");
  });
  it("rejects non-public names", () => {
    for (const bad of ["localhost", "10.0.0.1", "foo.local", "server.internal", "nodot", "-bad.nz", "a..nz", "x.123"]) {
      expect(normaliseDomain(bad), bad).toBeNull();
    }
  });
  it("detects private addresses", () => {
    for (const ip of ["127.0.0.1", "10.1.2.3", "172.20.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "::1", "fd00::1", "::ffff:10.0.0.1"]) {
      expect(isPrivateAddress(ip), ip).toBe(true);
    }
    for (const ip of ["8.8.8.8", "203.97.1.1", "2606:4700::1111"]) expect(isPrivateAddress(ip), ip).toBe(false);
  });
  it("matches verification records exactly", () => {
    expect(hasVerificationRecord(["v=spf1 -all", "sia-sentinel-verify=abc123"], "abc123")).toBe(true);
    expect(hasVerificationRecord(["sia-sentinel-verify=abc1234"], "abc123")).toBe(false);
  });
});
