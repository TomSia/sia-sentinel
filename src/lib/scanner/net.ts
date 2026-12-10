import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import type { LookupFunction } from "node:net";
import tls from "node:tls";
import { isPrivateAddress } from "./domain";
import type { HttpProbeResult, ScanDeps, TlsProbeResult } from "./types";

const TIMEOUT_MS = 8000;
const resolver = new dns.promises.Resolver({ timeout: 4000, tries: 2 });

/**
 * DNS lookup that refuses private/internal addresses, so a customer can't point
 * a verified domain at 127.0.0.1 or a cloud metadata IP and make us probe it (SSRF).
 * Because it runs at connect time, it also defeats DNS-rebinding tricks.
 */
const safeLookup: LookupFunction = (hostname, options, callback) => {
  dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
    if (err) return callback(err, "", 0);
    const list = (addresses as dns.LookupAddress[]).filter((a) => !isPrivateAddress(a.address));
    if (list.length === 0) {
      const e = Object.assign(new Error(`Refusing to connect to non-public address for ${hostname}`), { code: "EPRIVATE" });
      return callback(e, "", 0);
    }
    if ((options as { all?: boolean }).all) return (callback as unknown as (e: null, a: dns.LookupAddress[]) => void)(null, list);
    callback(null, list[0].address, list[0].family);
  });
};

const first = (v: string | string[] | undefined) => (Array.isArray(v) ? v[0] : v);

function tlsProbe(host: string): Promise<TlsProbeResult> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host,
      port: 443,
      servername: host,
      rejectUnauthorized: false, // we want to inspect bad certs, not fail on them
      lookup: safeLookup,
      timeout: TIMEOUT_MS,
    });
    socket.once("secureConnect", () => {
      const cert = socket.getPeerCertificate();
      const result: TlsProbeResult = {
        authorized: socket.authorized,
        authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        validTo: new Date(cert.valid_to),
        validFrom: new Date(cert.valid_from),
        issuer: first(cert.issuer?.O) ?? first(cert.issuer?.CN) ?? "Unknown issuer",
        subject: first(cert.subject?.CN) ?? host,
        protocol: socket.getProtocol(),
      };
      socket.end();
      resolve(result);
    });
    socket.once("timeout", () => {
      socket.destroy();
      reject(new Error("TLS connection timed out"));
    });
    socket.once("error", reject);
  });
}

function httpProbe(url: string): Promise<HttpProbeResult> {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    const mod = u.protocol === "https:" ? https : http;
    const req = mod.request(
      u,
      {
        method: "GET",
        lookup: safeLookup,
        timeout: TIMEOUT_MS,
        headers: { "user-agent": "SIA-Sentinel/1.0 (+security monitoring; verified domain owner)" },
      },
      (res) => {
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(res.headers)) {
          if (v !== undefined) headers[k.toLowerCase()] = Array.isArray(v) ? v.join(", ") : String(v);
        }
        res.destroy(); // headers only; don't download the page
        resolve({ status: res.statusCode ?? 0, headers, location: headers["location"] ?? null });
      },
    );
    req.once("timeout", () => req.destroy(new Error("HTTP request timed out")));
    req.once("error", reject);
    req.end();
  });
}

export const nodeScanDeps: ScanDeps = {
  resolveTxt: async (name) => (await resolver.resolveTxt(name)).map((chunks) => chunks.join("")),
  resolveMx: (name) => resolver.resolveMx(name),
  resolveNs: (name) => resolver.resolveNs(name),
  tlsProbe,
  httpProbe,
  now: () => new Date(),
};
