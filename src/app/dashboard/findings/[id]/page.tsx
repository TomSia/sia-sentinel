import Link from "next/link";
import { notFound } from "next/navigation";
import { SubmitButton } from "@/components/submit-button";
import { Card, Flash, SeverityBadge, StatusBadge, formatDate } from "@/components/ui";
import { getSession } from "@/lib/org";
import { getFindingDefinition } from "@/lib/scanner/library";
import { STATUS_LABEL, type Domain, type Finding, type FindingStatus } from "@/lib/types";
import { updateFinding } from "../../actions";

function formatEvidence(v: unknown): string {
  if (Array.isArray(v)) return v.join(", ");
  if (v === null || v === undefined) return "—";
  return String(v);
}

export default async function FindingPage({
  params,
  searchParams,
}: {
  params: Promise<{ id: string }>;
  searchParams: Promise<Record<string, string | undefined>>;
}) {
  const { id } = await params;
  const { error, success } = await searchParams;
  const { supabase } = await getSession();

  const { data: finding } = await supabase.from("findings").select("*").eq("id", id).maybeSingle<Finding>();
  if (!finding) notFound();
  const { data: domain } = await supabase.from("domains").select("id,name").eq("id", finding.domain_id).single<Pick<Domain, "id" | "name">>();
  const def = getFindingDefinition(finding.code);

  return (
    <div className="mx-auto max-w-3xl">
      <Link href={`/dashboard/domains/${finding.domain_id}`} className="text-sm text-teal-700 hover:underline">
        ← {domain?.name}
      </Link>
      <div className="mb-6 mt-3 flex flex-wrap items-center gap-3">
        <SeverityBadge severity={finding.severity} />
        <StatusBadge status={finding.status} />
        <span className="text-xs text-slate-500">
          First seen {formatDate(finding.first_seen)} · last seen {formatDate(finding.last_seen)}
        </span>
      </div>
      <h1 className="text-2xl font-semibold tracking-tight text-slate-900">{def.title}</h1>
      <p className="mt-2 text-slate-700">{def.summary}</p>

      <div className="mt-6 space-y-5">
        {(error || success) && <Flash kind={error ? "error" : "success"}>{error ?? success}</Flash>}

        <Card>
          <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">Why it matters</h2>
          <p className="mt-2 text-sm text-slate-700">{def.impact}</p>
        </Card>

        <Card>
          <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">How to fix it</h2>
          <ol className="mt-3 list-decimal space-y-2 pl-5 text-sm text-slate-700">
            {def.fix.map((step) => (
              <li key={step}>{step}</li>
            ))}
          </ol>
          {def.providerTips && (
            <div className="mt-4 grid gap-3 sm:grid-cols-2">
              {def.providerTips.microsoft365 && (
                <div className="rounded-lg bg-sky-50 p-3 text-sm">
                  <div className="font-semibold text-sky-900">Microsoft 365</div>
                  <p className="mt-1 break-words text-sky-900/80">{def.providerTips.microsoft365}</p>
                </div>
              )}
              {def.providerTips.googleWorkspace && (
                <div className="rounded-lg bg-emerald-50 p-3 text-sm">
                  <div className="font-semibold text-emerald-900">Google Workspace</div>
                  <p className="mt-1 break-words text-emerald-900/80">{def.providerTips.googleWorkspace}</p>
                </div>
              )}
            </div>
          )}
          <p className="mt-4 text-xs text-slate-500">
            Once you&apos;ve made the change, click <strong>Scan now</strong> on the domain page. Fixed issues are marked resolved automatically.
          </p>
        </Card>

        <Card>
          <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">Evidence</h2>
          <dl className="mt-3 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
            {Object.entries(finding.evidence).map(([k, v]) => (
              <div key={k} className="contents">
                <dt className="text-slate-500">{k}</dt>
                <dd className="break-all font-mono text-xs leading-5 text-slate-800">{formatEvidence(v)}</dd>
              </div>
            ))}
          </dl>
        </Card>

        <Card>
          <h2 className="text-sm font-semibold uppercase tracking-wide text-slate-500">Track this issue</h2>
          <form action={updateFinding} className="mt-3 space-y-3">
            <input type="hidden" name="findingId" value={finding.id} />
            <label className="block text-sm font-medium text-slate-700">
              Status
              <select
                name="status"
                defaultValue={finding.status}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm sm:w-64"
              >
                {(Object.keys(STATUS_LABEL) as FindingStatus[]).map((s) => (
                  <option key={s} value={s}>
                    {STATUS_LABEL[s]}
                  </option>
                ))}
              </select>
            </label>
            <label className="block text-sm font-medium text-slate-700">
              Notes <span className="font-normal text-slate-400">(e.g. &quot;Sent to IT provider 12 Dec&quot;)</span>
              <textarea
                name="note"
                rows={3}
                maxLength={2000}
                defaultValue={finding.note ?? ""}
                className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
              />
            </label>
            <SubmitButton>Save</SubmitButton>
          </form>
        </Card>
      </div>
    </div>
  );
}
