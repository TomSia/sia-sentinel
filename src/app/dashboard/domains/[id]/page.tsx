import Link from "next/link";
import { notFound } from "next/navigation";
import { ConfirmButton } from "@/components/confirm-button";
import { SubmitButton } from "@/components/submit-button";
import {
  ButtonLink,
  Card,
  Flash,
  PageHeader,
  ScoreRing,
  SeverityBadge,
  StatusBadge,
  formatDate,
  timeAgo,
} from "@/components/ui";
import { getSession } from "@/lib/org";
import { VERIFY_PREFIX } from "@/lib/scanner/domain";
import { getFindingDefinition } from "@/lib/scanner/library";
import { SEVERITY_ORDER } from "@/lib/scanner/types";
import type { Domain, Finding, Scan } from "@/lib/types";
import { deleteDomain, scanNow, verifyDomain } from "../../actions";

// Scans run inside the server action, so give this route enough time.
export const maxDuration = 60;

export default async function DomainPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<Record<string, string | undefined>>;
}) {
  const { id } = await params;
  const { error, success } = await searchParams;
  const { supabase } = await getSession();

  const { data: domain } = await supabase.from("domains").select("*").eq("id", id).maybeSingle<Domain>();
  if (!domain) notFound();

  const flash = (
    <div className="mb-6 space-y-2">
      {error && <Flash kind="error">{error}</Flash>}
      {success && <Flash kind="success">{success}</Flash>}
    </div>
  );

  if (!domain.verified_at) return <VerifyStep domain={domain} flash={flash} />;

  const [{ data: findingRows }, { data: scanRows }] = await Promise.all([
    supabase.from("findings").select("*").eq("domain_id", id),
    supabase.from("scans").select("*").eq("domain_id", id).order("started_at", { ascending: false }).limit(10),
  ]);
  const findings = ((findingRows ?? []) as Finding[]).sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
  );
  const scans = (scanRows ?? []) as Scan[];
  const latest = scans.find((s) => s.status === "completed");
  const active = findings.filter((f) => f.status === "open" || f.status === "in_progress");
  const other = findings.filter((f) => f.status === "accepted" || f.status === "resolved");

  return (
    <>
      <PageHeader
        title={domain.name}
        description={`Verified ${formatDate(domain.verified_at)} · last scanned ${timeAgo(domain.last_scan_at)}`}
        actions={
          <>
            <ButtonLink href={`/report/${domain.id}`} variant="secondary">
              Monthly report
            </ButtonLink>
            <form action={scanNow}>
              <input type="hidden" name="domainId" value={domain.id} />
              <SubmitButton pendingText="Scanning… (up to 30s)">Scan now</SubmitButton>
            </form>
          </>
        }
      />
      {flash}

      <div className="grid gap-6 lg:grid-cols-3">
        <div className="space-y-6 lg:col-span-2">
          <Card className="p-0">
            <div className="border-b border-slate-100 px-5 py-3">
              <h2 className="font-semibold">Risk Centre</h2>
              <p className="text-xs text-slate-500">Issues found on this domain, most serious first.</p>
            </div>
            {active.length === 0 ? (
              <p className="px-5 py-8 text-center text-sm text-slate-500">No open issues. Nice work. 🎉</p>
            ) : (
              <ul className="divide-y divide-slate-100">
                {active.map((f) => (
                  <FindingRow key={f.id} f={f} />
                ))}
              </ul>
            )}
            {other.length > 0 && (
              <details className="border-t border-slate-100">
                <summary className="cursor-pointer px-5 py-3 text-sm text-slate-600">
                  {other.length} resolved or accepted
                </summary>
                <ul className="divide-y divide-slate-100">
                  {other.map((f) => (
                    <FindingRow key={f.id} f={f} />
                  ))}
                </ul>
              </details>
            )}
          </Card>

          {latest?.report && (
            <Card className="p-0">
              <div className="border-b border-slate-100 px-5 py-3">
                <h2 className="font-semibold">What we checked</h2>
              </div>
              <ul className="divide-y divide-slate-100">
                {latest.report.checks.map((c) => (
                  <li key={c.check} className="flex gap-3 px-5 py-3 text-sm">
                    <span aria-hidden>{c.passed ? "✅" : c.findings.length ? "⚠️" : "➖"}</span>
                    <div className="min-w-0">
                      <div className="font-medium text-slate-900">{c.label}</div>
                      {c.observed && <div className="break-all font-mono text-xs text-slate-500">{c.observed}</div>}
                    </div>
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </div>

        <div className="space-y-6">
          <Card className="flex flex-col items-center text-center">
            <ScoreRing score={domain.score} grade={domain.grade} size={120} />
            <p className="mt-3 text-sm text-slate-600">
              {domain.score === null ? "Not scanned yet" : domain.score >= 90 ? "Strong configuration" : domain.score >= 60 ? "Some issues to fix" : "Needs attention"}
            </p>
          </Card>

          <Card className="p-0">
            <h2 className="border-b border-slate-100 px-5 py-3 font-semibold">Scan history</h2>
            <ul className="divide-y divide-slate-100 text-sm">
              {scans.map((s) => (
                <li key={s.id} className="flex items-center justify-between px-5 py-2">
                  <span className="text-slate-600">{formatDate(s.started_at, true)}</span>
                  {s.status === "completed" ? (
                    <span className="font-semibold">{s.score}</span>
                  ) : (
                    <span className={s.status === "failed" ? "text-red-600" : "text-slate-400"} title={s.error ?? ""}>
                      {s.status}
                    </span>
                  )}
                </li>
              ))}
              {scans.length === 0 && <li className="px-5 py-3 text-slate-500">No scans yet.</li>}
            </ul>
          </Card>

          <form action={deleteDomain} className="text-right">
            <input type="hidden" name="domainId" value={domain.id} />
            <ConfirmButton message={`Stop monitoring ${domain.name} and delete its history?`}>Remove domain</ConfirmButton>
          </form>
        </div>
      </div>
    </>
  );
}

function FindingRow({ f }: { f: Finding }) {
  const def = getFindingDefinition(f.code);
  return (
    <li>
      <Link href={`/dashboard/findings/${f.id}`} className="flex items-start gap-3 px-5 py-3 hover:bg-slate-50">
        <SeverityBadge severity={f.severity} />
        <div className="min-w-0 flex-1">
          <div className="text-sm font-medium text-slate-900">{def.title}</div>
          <div className="line-clamp-1 text-xs text-slate-500">{def.summary}</div>
        </div>
        <StatusBadge status={f.status} />
      </Link>
    </li>
  );
}

function VerifyStep({ domain, flash }: { domain: Domain; flash: React.ReactNode }) {
  const value = `${VERIFY_PREFIX}${domain.verification_token}`;
  return (
    <div className="mx-auto max-w-2xl">
      <PageHeader title={domain.name} description="Verify that you own this domain so we can start monitoring it." />
      {flash}
      <Card className="space-y-5">
        <ol className="list-decimal space-y-4 pl-5 text-sm text-slate-700">
          <li>
            Sign in to wherever your domain&apos;s DNS is managed (often your domain registrar, such as Crazy Domains, 1st Domains or
            GoDaddy, or Cloudflare). If you&apos;re not sure, ask your IT provider. You can forward them this page.
          </li>
          <li>
            Add a new <strong>TXT</strong> record:
            <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-4 gap-y-2 rounded-lg bg-slate-50 p-4 font-mono text-xs">
              <dt className="text-slate-500">Type</dt>
              <dd>TXT</dd>
              <dt className="text-slate-500">Name / Host</dt>
              <dd>
                @ <span className="font-sans text-slate-500">(or {domain.name}, or leave blank, depending on your provider)</span>
              </dd>
              <dt className="text-slate-500">Value</dt>
              <dd className="select-all break-all font-semibold text-slate-900">{value}</dd>
              <dt className="text-slate-500">TTL</dt>
              <dd>Default / 1 hour</dd>
            </dl>
          </li>
          <li>Save it, wait a few minutes, then click the button below.</li>
        </ol>
        <form action={verifyDomain} className="flex items-center gap-3">
          <input type="hidden" name="domainId" value={domain.id} />
          <SubmitButton pendingText="Checking DNS and scanning…">Verify &amp; run first scan</SubmitButton>
        </form>
        <p className="text-xs text-slate-500">
          This record doesn&apos;t affect your email or website. You can remove it after verification, but keeping it lets us re-confirm
          ownership later.
        </p>
      </Card>
      <form action={deleteDomain} className="mt-4 text-right">
        <input type="hidden" name="domainId" value={domain.id} />
        <ConfirmButton message={`Remove ${domain.name}?`}>Remove domain</ConfirmButton>
      </form>
    </div>
  );
}
