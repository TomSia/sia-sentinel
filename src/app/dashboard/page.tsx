import Link from "next/link";
import { SubmitButton } from "@/components/submit-button";
import { ButtonLink, Card, Flash, PageHeader, ScoreRing, SeverityBadge, timeAgo } from "@/components/ui";
import { getSession } from "@/lib/org";
import { getFindingDefinition } from "@/lib/scanner/library";
import { SEVERITY_ORDER } from "@/lib/scanner/types";
import type { Domain, Finding } from "@/lib/types";
import { createOrganisation } from "./actions";

export const metadata = { title: "Overview" };

export default async function Overview({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const { error } = await searchParams;
  const { supabase, org } = await getSession();

  if (!org) {
    return (
      <div className="mx-auto max-w-md">
        <Card>
          <h1 className="text-lg font-semibold">Welcome to SIA Sentinel 👋</h1>
          <p className="mt-1 text-sm text-slate-600">First, tell us your business name.</p>
          <form action={createOrganisation} className="mt-4 space-y-3">
            {error && <Flash kind="error">{error}</Flash>}
            <input
              name="name"
              required
              maxLength={120}
              placeholder="e.g. Kauri Construction Ltd"
              className="w-full rounded-lg border border-slate-300 px-3 py-2 text-sm outline-none focus:border-teal-600 focus:ring-2 focus:ring-teal-100"
            />
            <SubmitButton className="w-full">Continue</SubmitButton>
          </form>
        </Card>
      </div>
    );
  }

  const [{ data: domains }, { data: findings }] = await Promise.all([
    supabase.from("domains").select("*").order("created_at"),
    supabase.from("findings").select("*").in("status", ["open", "in_progress"]).neq("severity", "info"),
  ]);
  const doms = (domains ?? []) as Domain[];
  const open = ((findings ?? []) as Finding[]).sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
  );
  const scored = doms.filter((d) => d.score !== null);
  const avg = scored.length ? Math.round(scored.reduce((s, d) => s + (d.score ?? 0), 0) / scored.length) : null;
  const urgent = open.filter((f) => f.severity === "critical" || f.severity === "high").length;
  const domainName = new Map(doms.map((d) => [d.id, d.name]));

  return (
    <>
      <PageHeader
        title={org.name}
        description="Your security posture at a glance."
        actions={<ButtonLink href="/dashboard/domains/new">Add domain</ButtonLink>}
      />

      {doms.length === 0 ? (
        <Card className="py-12 text-center">
          <h2 className="text-lg font-semibold">Add your first domain</h2>
          <p className="mx-auto mt-2 max-w-md text-sm text-slate-600">
            Start with the domain you use for email and your website, e.g. <code>yourbusiness.co.nz</code>.
          </p>
          <ButtonLink href="/dashboard/domains/new" className="mt-5">
            Add domain
          </ButtonLink>
        </Card>
      ) : (
        <>
          <div className="grid gap-4 sm:grid-cols-3">
            <Card className="flex items-center gap-4">
              <ScoreRing score={avg} size={72} />
              <div>
                <div className="text-sm text-slate-500">Overall score</div>
                <div className="text-xs text-slate-400">Average across domains</div>
              </div>
            </Card>
            <Card>
              <div className="text-sm text-slate-500">Urgent issues</div>
              <div className={`mt-1 text-3xl font-bold ${urgent ? "text-red-600" : "text-emerald-600"}`}>{urgent}</div>
              <div className="text-xs text-slate-400">Critical or high severity</div>
            </Card>
            <Card>
              <div className="text-sm text-slate-500">Open actions</div>
              <div className="mt-1 text-3xl font-bold text-slate-900">{open.length}</div>
              <Link href="/dashboard/findings" className="text-xs text-teal-700 hover:underline">
                Go to Action Centre →
              </Link>
            </Card>
          </div>

          <h2 className="mb-3 mt-8 text-sm font-semibold uppercase tracking-wide text-slate-500">Domains</h2>
          <div className="grid gap-4 md:grid-cols-2">
            {doms.map((d) => {
              const count = open.filter((f) => f.domain_id === d.id).length;
              return (
                <Link key={d.id} href={`/dashboard/domains/${d.id}`}>
                  <Card className="flex items-center gap-4 transition hover:border-teal-300 hover:shadow">
                    <ScoreRing score={d.score} grade={d.grade} size={64} />
                    <div className="min-w-0">
                      <div className="truncate font-semibold text-slate-900">{d.name}</div>
                      {d.verified_at ? (
                        <div className="text-sm text-slate-500">
                          {count} open issue{count === 1 ? "" : "s"} · scanned {timeAgo(d.last_scan_at)}
                        </div>
                      ) : (
                        <div className="text-sm font-medium text-amber-700">Waiting for verification</div>
                      )}
                    </div>
                  </Card>
                </Link>
              );
            })}
          </div>

          {open.length > 0 && (
            <>
              <h2 className="mb-3 mt-8 text-sm font-semibold uppercase tracking-wide text-slate-500">Top priorities</h2>
              <Card className="divide-y divide-slate-100 p-0">
                {open.slice(0, 5).map((f) => (
                  <Link key={f.id} href={`/dashboard/findings/${f.id}`} className="flex items-center gap-3 px-5 py-3 hover:bg-slate-50">
                    <SeverityBadge severity={f.severity} />
                    <span className="flex-1 text-sm font-medium text-slate-900">{getFindingDefinition(f.code).title}</span>
                    <span className="text-xs text-slate-500">{domainName.get(f.domain_id)}</span>
                  </Link>
                ))}
              </Card>
            </>
          )}
        </>
      )}
    </>
  );
}
