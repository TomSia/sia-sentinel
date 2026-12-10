import Link from "next/link";
import { notFound } from "next/navigation";
import { PrintButton } from "@/components/print-button";
import { ScoreRing, SeverityBadge, ShieldLogo, formatDate } from "@/components/ui";
import { getSession } from "@/lib/org";
import { getFindingDefinition } from "@/lib/scanner/library";
import { SEVERITY_ORDER, type Severity } from "@/lib/scanner/types";
import type { Domain, Finding, Scan } from "@/lib/types";

export const metadata = { title: "Security report" };

export default async function Report({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  const { supabase, org } = await getSession();
  const { data: domain } = await supabase.from("domains").select("*").eq("id", id).maybeSingle<Domain>();
  if (!domain || !org) notFound();

  const since = new Date(Date.now() - 30 * 86400000).toISOString();
  const [{ data: fRows }, { data: sRows }] = await Promise.all([
    supabase.from("findings").select("*").eq("domain_id", id),
    supabase.from("scans").select("*").eq("domain_id", id).eq("status", "completed").gte("started_at", since).order("started_at"),
  ]);
  const findings = ((fRows ?? []) as Finding[]).sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
  const scans = (sRows ?? []) as Scan[];
  const open = findings.filter((f) => (f.status === "open" || f.status === "in_progress") && f.severity !== "info");
  const fixed = findings.filter((f) => f.status === "resolved" && f.resolved_at && f.resolved_at >= since);
  const accepted = findings.filter((f) => f.status === "accepted");
  const latest = scans.at(-1);
  const first = scans[0];
  const counts = (["critical", "high", "medium", "low"] as Severity[]).map((s) => [s, open.filter((f) => f.severity === s).length] as const);

  return (
    <div className="mx-auto max-w-3xl bg-white px-8 py-10 print:px-0 print:py-0">
      <div className="no-print mb-8 flex items-center justify-between">
        <Link href={`/dashboard/domains/${id}`} className="text-sm text-teal-700 hover:underline">
          ← Back
        </Link>
        <PrintButton />
      </div>

      <header className="flex items-start justify-between border-b border-slate-200 pb-6">
        <div>
          <div className="flex items-center gap-2 text-sm font-semibold text-teal-800">
            <ShieldLogo className="h-5 w-5" /> SIA Sentinel · Monthly security report
          </div>
          <h1 className="mt-2 text-2xl font-bold text-slate-900">{domain.name}</h1>
          <p className="text-sm text-slate-600">
            {org.name} · generated {formatDate(new Date().toISOString())}
          </p>
        </div>
        <ScoreRing score={domain.score} grade={domain.grade} size={96} />
      </header>

      <section className="mt-6">
        <h2 className="text-lg font-semibold">Summary</h2>
        <p className="mt-2 text-sm text-slate-700">
          {first && latest && first.id !== latest.id
            ? `Over the last 30 days your score moved from ${first.score} to ${latest.score}. `
            : ""}
          There {open.length === 1 ? "is" : "are"} <strong>{open.length}</strong> open issue{open.length === 1 ? "" : "s"}
          {fixed.length ? (
            <>
              , and <strong>{fixed.length}</strong> {fixed.length === 1 ? "was" : "were"} fixed this month
            </>
          ) : null}
          . We ran {scans.length} scan{scans.length === 1 ? "" : "s"} in this period.
        </p>
        <div className="mt-4 grid grid-cols-4 gap-3 text-center">
          {counts.map(([sev, n]) => (
            <div key={sev} className="rounded-lg border border-slate-200 p-3">
              <div className="text-2xl font-bold">{n}</div>
              <div className="text-xs uppercase tracking-wide text-slate-500">{sev}</div>
            </div>
          ))}
        </div>
      </section>

      {latest?.report && (
        <section className="mt-8">
          <h2 className="text-lg font-semibold">Checks</h2>
          <table className="mt-2 w-full text-sm">
            <tbody className="divide-y divide-slate-100">
              {latest.report.checks.map((c) => (
                <tr key={c.check}>
                  <td className="py-2 pr-3">{c.passed ? "✅" : "⚠️"}</td>
                  <td className="py-2 pr-3 font-medium">{c.label}</td>
                  <td className="break-all py-2 font-mono text-xs text-slate-500">{c.observed ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      <section className="mt-8">
        <h2 className="text-lg font-semibold">Recommended actions</h2>
        {open.length === 0 && <p className="mt-2 text-sm text-slate-600">No open issues. Keep it up.</p>}
        <ol className="mt-3 space-y-4">
          {open.map((f, i) => {
            const def = getFindingDefinition(f.code);
            return (
              <li key={f.id} className="break-inside-avoid rounded-lg border border-slate-200 p-4">
                <div className="flex items-center gap-2">
                  <span className="text-sm font-semibold text-slate-400">{i + 1}.</span>
                  <SeverityBadge severity={f.severity} />
                  <span className="font-semibold">{def.title}</span>
                </div>
                <p className="mt-2 text-sm text-slate-700">{def.impact}</p>
                <ul className="mt-2 list-disc pl-5 text-sm text-slate-700">
                  {def.fix.map((s) => (
                    <li key={s}>{s}</li>
                  ))}
                </ul>
              </li>
            );
          })}
        </ol>
      </section>

      {(fixed.length > 0 || accepted.length > 0) && (
        <section className="mt-8 grid gap-6 sm:grid-cols-2">
          {fixed.length > 0 && (
            <div>
              <h2 className="text-lg font-semibold">Fixed this month ✅</h2>
              <ul className="mt-2 list-disc pl-5 text-sm">
                {fixed.map((f) => (
                  <li key={f.id}>{getFindingDefinition(f.code).title}</li>
                ))}
              </ul>
            </div>
          )}
          {accepted.length > 0 && (
            <div>
              <h2 className="text-lg font-semibold">Accepted risks</h2>
              <ul className="mt-2 list-disc pl-5 text-sm">
                {accepted.map((f) => (
                  <li key={f.id}>
                    {getFindingDefinition(f.code).title}
                    {f.note ? <span className="text-slate-500">: {f.note}</span> : null}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      )}

      <footer className="mt-10 border-t border-slate-200 pt-4 text-xs text-slate-500">
        This report covers publicly visible configuration of {domain.name} (DNS, email authentication and website HTTPS). It helps
        identify common weaknesses but is not a guarantee of security or a substitute for a full security assessment.
      </footer>
    </div>
  );
}
