import type { Severity } from "./types";

export type Category = "email" | "website" | "domain";

export interface FindingDefinition {
  code: string;
  category: Category;
  defaultSeverity: Severity;
  title: string;
  /** One or two sentences in plain English: what we found. */
  summary: string;
  /** Why a business owner should care. */
  impact: string;
  /** Ordered remediation steps that work for most providers. */
  fix: string[];
  /** Optional provider-specific tips. */
  providerTips?: { microsoft365?: string; googleWorkspace?: string };
}

const defs: FindingDefinition[] = [
  // ---------------- SPF ----------------
  {
    code: "SPF_MISSING",
    category: "email",
    defaultSeverity: "high",
    title: "No SPF record",
    summary: "Your domain does not publish an SPF record, which lists the servers allowed to send email as you.",
    impact:
      "Without SPF, anyone can send email that claims to be from your domain. Scammers use this to send fake invoices to your customers and suppliers, and your genuine email is more likely to land in spam.",
    fix: [
      "Find out which services send email for you (your mailbox provider plus things like Xero, Mailchimp or your website contact form).",
      "Add a single TXT record at the root of your domain starting with v=spf1, listing each service, and ending with ~all or -all.",
      "Re-run the scan to confirm the record is visible.",
    ],
    providerTips: {
      microsoft365: "For Microsoft 365 the record is usually: v=spf1 include:spf.protection.outlook.com -all",
      googleWorkspace: "For Google Workspace the record is usually: v=spf1 include:_spf.google.com ~all",
    },
  },
  {
    code: "SPF_MULTIPLE",
    category: "email",
    defaultSeverity: "high",
    title: "More than one SPF record",
    summary: "Your domain publishes more than one SPF record. The standard allows only one, so receiving mail servers treat SPF as broken.",
    impact: "When there are two SPF records, SPF fails for all of your email. Genuine messages may be rejected or sent to spam, and spoofing protection is lost.",
    fix: [
      "Look at your DNS TXT records and find every record that starts with v=spf1.",
      "Merge them into one record that contains every include: entry, with a single ~all or -all at the end.",
      "Delete the extra records.",
    ],
  },
  {
    code: "SPF_PASS_ALL",
    category: "email",
    defaultSeverity: "critical",
    title: "SPF allows any server to send as you",
    summary: "Your SPF record ends in +all (or a bare all), which tells the world that every server on the internet may send email as your domain.",
    impact: "This is worse than having no SPF at all. It actively vouches for scammers who spoof your domain.",
    fix: ["Edit your SPF record and change +all to ~all (soft fail) or -all (hard fail).", "Re-run the scan to confirm."],
  },
  {
    code: "SPF_NEUTRAL",
    category: "email",
    defaultSeverity: "medium",
    title: "SPF policy is neutral (?all)",
    summary: "Your SPF record ends in ?all, which tells receivers to make no judgement about unlisted senders.",
    impact: "A neutral policy gives almost no protection against people sending email that pretends to be you.",
    fix: ["Change ?all to ~all once you are confident every legitimate sender is listed, then consider -all."],
  },
  {
    code: "SPF_NO_ALL",
    category: "email",
    defaultSeverity: "medium",
    title: "SPF record has no ending rule",
    summary: "Your SPF record does not end with an 'all' rule, so receivers do not know what to do with unlisted senders.",
    impact: "Mail from unauthorised servers is treated as neutral, which weakens your protection against spoofing.",
    fix: ["Add ~all or -all to the end of your SPF record."],
  },
  {
    code: "SPF_TOO_MANY_LOOKUPS",
    category: "email",
    defaultSeverity: "high",
    title: "SPF record needs too many DNS lookups",
    summary: "Checking your SPF record needs more than 10 DNS lookups, the maximum the standard allows.",
    impact: "Receivers stop checking after 10 lookups and treat SPF as an error, so your genuine email may fail SPF.",
    fix: [
      "Remove include: entries for services you no longer use.",
      "Ask your IT provider about replacing nested includes with direct ip4:/ip6: ranges, or using an SPF flattening service.",
    ],
  },
  {
    code: "SPF_PTR",
    category: "email",
    defaultSeverity: "low",
    title: "SPF uses the deprecated 'ptr' mechanism",
    summary: "Your SPF record uses ptr, which the standard says should not be used.",
    impact: "Some receivers ignore or penalise ptr. It is slow and unreliable.",
    fix: ["Replace ptr with explicit ip4:, ip6: or include: entries."],
  },
  {
    code: "SPF_SOFTFAIL",
    category: "email",
    defaultSeverity: "info",
    title: "SPF uses soft fail (~all)",
    summary: "Your SPF record ends in ~all. That is common and acceptable, especially alongside an enforced DMARC policy.",
    impact: "On its own, soft fail asks receivers to accept but mark suspicious mail. DMARC is what turns this into real protection.",
    fix: ["No action is needed if DMARC is set to quarantine or reject. Otherwise, prioritise fixing DMARC."],
  },

  // ---------------- DMARC ----------------
  {
    code: "DMARC_MISSING",
    category: "email",
    defaultSeverity: "high",
    title: "No DMARC record",
    summary: "Your domain does not publish a DMARC record. DMARC tells receiving mail servers what to do with email that fails SPF or DKIM checks.",
    impact:
      "Without DMARC, fake emails using your exact domain can reach your customers' inboxes. Since 2024, Google and Yahoo also require DMARC from bulk senders.",
    fix: [
      "Add a TXT record named _dmarc with the value: v=DMARC1; p=none; rua=mailto:dmarc@yourdomain.co.nz",
      "Watch the reports for 2–4 weeks to make sure all your genuine email passes.",
      "Then change p=none to p=quarantine, and later to p=reject.",
    ],
  },
  {
    code: "DMARC_MULTIPLE",
    category: "email",
    defaultSeverity: "high",
    title: "More than one DMARC record",
    summary: "There is more than one DMARC record at _dmarc on your domain, so receivers ignore DMARC entirely.",
    impact: "Your DMARC protection is effectively switched off.",
    fix: ["Delete the extra records so only one v=DMARC1 TXT record remains at _dmarc."],
  },
  {
    code: "DMARC_INVALID",
    category: "email",
    defaultSeverity: "high",
    title: "DMARC record is invalid",
    summary: "Your DMARC record exists but is missing a valid policy (p=none, p=quarantine or p=reject).",
    impact: "Receivers ignore a DMARC record without a valid policy, so you get no protection.",
    fix: ["Correct the record so it starts: v=DMARC1; p=quarantine; and includes a rua= reporting address."],
  },
  {
    code: "DMARC_POLICY_NONE",
    category: "email",
    defaultSeverity: "medium",
    title: "DMARC is in monitor-only mode (p=none)",
    summary: "Your DMARC policy is p=none, so receivers report on fake email but still deliver it.",
    impact: "p=none is a good first step, but it does not stop anyone impersonating your domain.",
    fix: [
      "Check your DMARC reports to confirm your genuine senders pass SPF or DKIM.",
      "Change the policy to p=quarantine, then to p=reject once you are confident.",
    ],
  },
  {
    code: "DMARC_PARTIAL",
    category: "email",
    defaultSeverity: "low",
    title: "DMARC applies to only part of your email",
    summary: "Your DMARC record uses pct= below 100, so the policy applies to only some failing messages.",
    impact: "The remaining failing messages are delivered as if no policy existed.",
    fix: ["Raise pct to 100 (or remove the pct tag) once you are confident in your setup."],
  },
  {
    code: "DMARC_NO_REPORTING",
    category: "email",
    defaultSeverity: "low",
    title: "DMARC reporting is not set up",
    summary: "Your DMARC record has no rua= address, so you receive no reports about who is sending email as you.",
    impact: "You cannot see spoofing attempts or spot genuine services that are failing authentication.",
    fix: ["Add rua=mailto:dmarc@yourdomain.co.nz (or a DMARC reporting service address) to the record."],
  },
  {
    code: "DMARC_SUBDOMAIN_NONE",
    category: "email",
    defaultSeverity: "low",
    title: "Subdomains are not protected by DMARC",
    summary: "Your DMARC record enforces your main domain but sets sp=none, which leaves subdomains unprotected.",
    impact: "Attackers can spoof addresses like billing.yourdomain.co.nz.",
    fix: ["Remove sp=none, or set sp=quarantine or sp=reject."],
  },

  // ---------------- DKIM ----------------
  {
    code: "DKIM_NOT_FOUND",
    category: "email",
    defaultSeverity: "medium",
    title: "No DKIM signing key found",
    summary:
      "We could not find a DKIM key at the common selector names. DKIM adds a digital signature to your outgoing email. Your provider may use a custom selector we did not check.",
    impact: "Without DKIM, your email is easier to forge, and DMARC has to rely on SPF alone, which breaks when mail is forwarded.",
    fix: [
      "Turn on DKIM signing in your email provider's admin console.",
      "Publish the DNS record(s) it gives you.",
      "If you already use DKIM with a custom selector, you can mark this finding as accepted.",
    ],
    providerTips: {
      microsoft365: "In the Microsoft Defender portal go to Email authentication settings → DKIM, select your domain, then publish the two CNAME records (selector1 and selector2) and enable signing.",
      googleWorkspace: "In the Google Admin console go to Apps → Google Workspace → Gmail → Authenticate email, generate a 2048-bit key, publish the TXT record, then click Start authentication.",
    },
  },
  {
    code: "DKIM_WEAK_KEY",
    category: "email",
    defaultSeverity: "medium",
    title: "DKIM key is shorter than 2048 bits",
    summary: "At least one of your DKIM keys is 1024 bits or shorter.",
    impact: "Short keys are increasingly considered weak and could be cracked by a determined attacker.",
    fix: ["Generate a new 2048-bit DKIM key in your email provider, publish it, and retire the old one."],
  },

  // ---------------- MX ----------------
  {
    code: "MX_MISSING",
    category: "email",
    defaultSeverity: "low",
    title: "Domain has no mail servers (MX records)",
    summary: "Your domain has no MX records, so it cannot receive email.",
    impact: "If you do not use this domain for email, attackers can still pretend to send from it unless you lock it down.",
    fix: [
      "If the domain should receive email, add the MX records from your email provider.",
      "If it never sends or receives email, publish v=spf1 -all and a DMARC record with p=reject to block spoofing.",
    ],
  },

  // ---------------- TLS / website ----------------
  {
    code: "TLS_CERT_EXPIRED",
    category: "website",
    defaultSeverity: "critical",
    title: "Website certificate has expired",
    summary: "The security certificate on your website has expired.",
    impact: "Visitors see a full-page security warning, and most will leave. Online forms and payments stop working.",
    fix: ["Contact your web host or developer and renew the certificate today.", "Ask them to set up automatic renewal (for example, Let's Encrypt)."],
  },
  {
    code: "TLS_CERT_EXPIRING_SOON",
    category: "website",
    defaultSeverity: "high",
    title: "Website certificate expires within 14 days",
    summary: "Your website's security certificate is about to expire.",
    impact: "When it expires, visitors will see security warnings and may not be able to use your site.",
    fix: ["Confirm with your web host that the certificate will renew automatically, or renew it manually now."],
  },
  {
    code: "TLS_CERT_EXPIRING",
    category: "website",
    defaultSeverity: "medium",
    title: "Website certificate expires within 30 days",
    summary: "Your website's security certificate expires in the next month.",
    impact: "Most certificates renew automatically. This is a reminder to check that yours will.",
    fix: ["Check with your web host that auto-renewal is turned on."],
  },
  {
    code: "TLS_CERT_INVALID",
    category: "website",
    defaultSeverity: "critical",
    title: "Website certificate is not trusted",
    summary: "Browsers do not trust the certificate on your website. It may be self-signed, issued for a different name, or missing part of its chain.",
    impact: "Visitors see a security warning, and attackers could more easily intercept traffic.",
    fix: ["Ask your web host to install a valid certificate that covers your domain name, including the full certificate chain."],
  },
  {
    code: "TLS_OLD_PROTOCOL",
    category: "website",
    defaultSeverity: "high",
    title: "Website uses an outdated encryption protocol",
    summary: "Your website negotiated an outdated TLS version (older than TLS 1.2).",
    impact: "Old protocols have known weaknesses, and modern browsers are dropping support for them.",
    fix: ["Ask your web host to disable TLS 1.0 and 1.1 and enable TLS 1.2 and 1.3."],
  },
  {
    code: "WEB_UNREACHABLE",
    category: "website",
    defaultSeverity: "info",
    title: "Website not reachable over HTTPS",
    summary: "We could not connect to a website on this domain over HTTPS (port 443).",
    impact: "If you have a website here, visitors may not be able to reach it securely. If you don't, you can ignore this.",
    fix: ["If this domain hosts a website, ask your web host to enable HTTPS.", "If it doesn't, mark this finding as accepted."],
  },
  {
    code: "HTTP_NO_REDIRECT",
    category: "website",
    defaultSeverity: "medium",
    title: "Website does not redirect to HTTPS",
    summary: "Visiting your site with http:// does not send visitors to the secure https:// version.",
    impact: "Some visitors will use an unencrypted connection, where their information can be read or changed in transit.",
    fix: ["Ask your web host or developer to set up a permanent (301) redirect from http:// to https://."],
  },
  {
    code: "HSTS_MISSING",
    category: "website",
    defaultSeverity: "low",
    title: "HSTS is not enabled",
    summary: "Your website does not send the Strict-Transport-Security header.",
    impact: "Without HSTS, browsers may connect over plain HTTP first, which leaves room for interception on public Wi-Fi.",
    fix: ["Ask your developer to add the header: Strict-Transport-Security: max-age=31536000"],
  },
  {
    code: "SECURITY_HEADERS_MISSING",
    category: "website",
    defaultSeverity: "low",
    title: "Recommended security headers are missing",
    summary: "Your website is missing one or more standard security headers that help protect visitors' browsers.",
    impact: "These headers reduce the impact of common attacks such as clickjacking and content sniffing.",
    fix: ["Share this finding with your web developer; the missing headers are listed in the evidence."],
  },
  {
    code: "SERVER_VERSION_DISCLOSED",
    category: "website",
    defaultSeverity: "low",
    title: "Web server reveals its software version",
    summary: "Your web server announces its exact software version in its responses.",
    impact: "This makes it easier for attackers to look up known weaknesses in that version.",
    fix: ["Ask your web host to hide version numbers in the Server and X-Powered-By headers.", "Make sure the server software is up to date."],
  },
];

export const FINDING_LIBRARY: Record<string, FindingDefinition> = Object.fromEntries(defs.map((d) => [d.code, d]));

export function getFindingDefinition(code: string): FindingDefinition {
  return (
    FINDING_LIBRARY[code] ?? {
      code,
      category: "domain",
      defaultSeverity: "info",
      title: code,
      summary: "Unknown finding.",
      impact: "",
      fix: [],
    }
  );
}
