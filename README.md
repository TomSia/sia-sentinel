# SIA Sentinel

**Know your risks. Secure your business.**
Security monitoring for New Zealand small businesses: email authentication, website certificates and HTTPS, explained in plain English.

## What's in the MVP

| Module | What it does | Where |
|---|---|---|
| Domain Watch | Add domains and prove ownership with a DNS TXT record. Nothing is scanned until it's verified. | `src/app/dashboard/domains` |
| Email Shield | SPF (incl. the 10-lookup limit), DMARC, DKIM (common selectors and key strength), MX | `src/lib/scanner/checks/email.ts` |
| Website checks | TLS certificate validity and expiry, protocol, HTTP→HTTPS redirect, HSTS, security headers, version disclosure | `src/lib/scanner/checks/web.ts` |
| Risk Centre | 0–100 score, A–F grade, findings by severity, what was checked | domain page |
| Action Centre | Open → In progress → Resolved / Accepted risk, with notes. Auto-resolves when a scan stops seeing the issue, and reopens if it returns. | `src/app/dashboard/findings` |
| Monitoring | Daily scheduled scan through Vercel Cron, with email alerts via Resend when something changes | `src/app/api/cron/scan`, `src/lib/scans.ts` |
| Reports | Monthly one-page report, saved as PDF from the browser | `src/app/report/[id]` |

The plain-English content for every finding (summary, impact, fix steps, Microsoft 365 and Google Workspace tips) lives in **`src/lib/scanner/library.ts`**. That file is the product, so edit it freely.

**Not built yet:** Stripe billing, Microsoft 365/Google Workspace integrations, PhishGuard, team invites.

## Setup (about 15 minutes)

1. **Install:** `npm install`
2. **Create a Supabase project** at supabase.com (choose the Sydney region for NZ customers).
3. **Create the database:** in Supabase go to **SQL Editor**, paste the contents of `supabase/migrations/0001_init.sql` and click **Run**.
   (Or, with the Supabase CLI: `supabase link` then `supabase db push`.)
4. **Configure auth:** in Supabase go to **Authentication → URL Configuration**. Set Site URL to `http://localhost:3000` and add `http://localhost:3000/auth/callback` to Redirect URLs. Add your production URL too when you deploy.
5. **Environment:** `cp .env.example .env.local`, then fill in the keys from **Project Settings → API**.
6. **Run:** `npm run dev` and open http://localhost:3000

### Try the scanner without the app

```bash
npm run scan -- yourbusiness.co.nz
npm run scan -- yourbusiness.co.nz --json
```

Only scan domains you own or have permission to test.

## Deploying to Vercel

1. Push the repo to GitHub and import it in Vercel.
2. Add every variable from `.env.example` in the Vercel project settings. Set `NEXT_PUBLIC_SITE_URL` to your real URL and `CRON_SECRET` to a long random string (`openssl rand -hex 32`).
3. `vercel.json` schedules the scan job daily at 14:00 UTC (3am NZDT). Vercel sends `CRON_SECRET` automatically.
4. Vercel's free Hobby plan is for non-commercial use and limits cron to once a day. Move to Pro before charging customers. On Pro you can raise `maxDuration` and run the cron hourly.
5. For alert emails, verify your sending domain in Resend and set `RESEND_API_KEY` and `ALERTS_FROM_EMAIL`. Without a key, alerts are written to the logs instead.

## Tests

```bash
npm test          # 43 unit tests: every check, scoring, domain parsing, SSRF guard, findings reconciliation
npm run typecheck
npm run lint
```

Database security tests (needs a local Postgres, run against an empty database):

```bash
psql -d test -f supabase/tests/stub_supabase.sql \
             -f supabase/migrations/0001_init.sql \
             -f supabase/tests/rls_test.sql
```

These tests prove that one customer can't read or change another customer's data, that users can't mark their own domain as verified, and that users can't change a finding's severity.

## How it's put together

```
src/
  lib/scanner/        Scan engine. Plain TypeScript, no Next.js, fully unit-tested.
    checks/email.ts   SPF / DMARC / DKIM / MX
    checks/web.ts     TLS / HTTPS / headers
    library.ts        Plain-English finding library
    net.ts            Real DNS/TLS/HTTP, with a guard that refuses private/internal IPs (SSRF)
    domain.ts         Domain normalisation, private-IP detection, verification matching
  lib/scans.ts        Runs a scan, stores results, reconciles findings, sends alerts
  lib/reconcile.ts    Pure diff of old vs new findings (tested)
  lib/supabase/       User client (RLS) and admin client (service role, server-only)
  app/                Next.js pages and server actions
supabase/migrations/  Schema, row level security, column-level grants
```

### Security design notes

- **Row level security** on every table. Users only see rows from organisations they belong to.
- **Column grants:** users can set only a domain's name and a finding's status and note. `verified_at`, scores and severities can only be written by the server.
- **Ownership before scanning:** scans are refused for unverified domains.
- **Passive checks only:** DNS lookups, one TLS handshake and two HTTP GETs that read headers only. No port scanning or vulnerability probing.
- **SSRF guard:** every outbound connection re-resolves DNS and refuses loopback, private, link-local, CGNAT and metadata addresses.
- **No false alarms on DNS outages:** a pre-flight lookup aborts the scan rather than reporting records as "missing".
- **Rate limit:** manual scans are limited to one every 2 minutes per domain.

## Next steps on the roadmap

1. Stripe Checkout and customer portal, gating domains by plan
2. Team invites (the `members` table already supports multiple users per organisation)
3. Let customers add custom DKIM selectors
4. Score trend chart and a scheduled monthly report email
5. Background queue (Inngest or Trigger.dev) once you have more than about 100 domains
6. Terms of service and privacy policy covering the NZ Privacy Act 2020
# sia-sentinel
