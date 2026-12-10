import "server-only";
import { Resend } from "resend";
import { env } from "@/lib/env";
import { getFindingDefinition } from "@/lib/scanner/library";
import type { AlertItem } from "@/lib/reconcile";

const escape = (s: string) => s.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);

/** Emails the organisation when a scheduled scan finds something new, or something gets fixed. */
export async function sendChangeAlert(opts: {
  to: string;
  domain: string;
  domainId: string;
  score: number;
  newIssues: AlertItem[];
  resolved: AlertItem[];
}) {
  const key = env.resendKey();
  if (!key) {
    console.info(`[alerts] RESEND_API_KEY not set; would email ${opts.to} about ${opts.domain}`);
    return;
  }

  const link = `${env.siteUrl()}/dashboard/domains/${opts.domainId}`;
  const list = (items: AlertItem[]) =>
    items.map((i) => `<li><strong>[${i.severity}]</strong> ${escape(getFindingDefinition(i.code).title)}</li>`).join("");

  const html = `
    <div style="font-family:system-ui,sans-serif;max-width:560px">
      <h2 style="margin:0 0 8px">Security changes for ${escape(opts.domain)}</h2>
      <p>Your current score is <strong>${opts.score}/100</strong>.</p>
      ${opts.newIssues.length ? `<h3>Needs attention</h3><ul>${list(opts.newIssues)}</ul>` : ""}
      ${opts.resolved.length ? `<h3>Fixed since last scan ✅</h3><ul>${list(opts.resolved)}</ul>` : ""}
      <p><a href="${link}">View details and how to fix them →</a></p>
      <p style="color:#64748b;font-size:12px">SIA Sentinel checks your public DNS, email and website settings daily.</p>
    </div>`;

  const subject = opts.newIssues.length
    ? `⚠️ ${opts.newIssues.length} new security issue${opts.newIssues.length > 1 ? "s" : ""} on ${opts.domain}`
    : `✅ Security issues fixed on ${opts.domain}`;

  const { error } = await new Resend(key).emails.send({ from: env.alertsFrom(), to: opts.to, subject, html });
  if (error) console.error("[alerts] Resend error", error);
}
