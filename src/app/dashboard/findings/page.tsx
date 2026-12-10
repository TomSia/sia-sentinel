import Link from "next/link";
import { Card, PageHeader, SeverityBadge, StatusBadge, cn, formatDate } from "@/components/ui";
import { getSession } from "@/lib/org";
import { getFindingDefinition } from "@/lib/scanner/library";
import { SEVERITY_ORDER } from "@/lib/scanner/types";
import type { Domain, Finding } from "@/lib/types";

export const metadata = { title: "Action Centre" };

const TABS = [
  { key: "active", label: "To do", statuses: ["open", "in_progress"] },
  { key: "accepted", label: "Accepted risk", statuses: ["accepted"] },
  { key: "resolved", label: "Resolved", statuses: ["resolved"] },
] as const;

export default async function ActionCentre({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const { tab: tabParam } = await searchParams;
  const tab = TABS.find((t) => t.key === tabParam) ?? TABS[0];
  const { supabase } = await getSession();

  const [{ data: rows }, { data: domains }] = await Promise.all([
    supabase.from("findings").select("*").in("status", [...tab.statuses]).order("first_seen", { ascending: false }),
    supabase.from("domains").select("id,name"),
  ]);
  const names = new Map(((domains ?? []) as Pick<Domain, "id" | "name">[]).map((d) => [d.id, d.name]));
  const findings = ((rows ?? []) as Finding[]).sort(
    (a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity),
  );

  return (
    <>
      <PageHeader title="Action Centre" description="Every issue across your domains. Work through them from the top." />
      <div className="mb-4 flex gap-1 border-b border-slate-200">
        {TABS.map((t) => (
          <Link
            key={t.key}
            href={`/dashboard/findings?tab=${t.key}`}
            className={cn(
              "-mb-px border-b-2 px-4 py-2 text-sm font-medium",
              t.key === tab.key ? "border-teal-700 text-teal-800" : "border-transparent text-slate-500 hover:text-slate-800",
            )}
          >
            {t.label}
          </Link>
        ))}
      </div>
      <Card className="overflow-x-auto p-0">
        {findings.length === 0 ? (
          <p className="px-5 py-10 text-center text-sm text-slate-500">Nothing here.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 text-xs uppercase tracking-wide text-slate-500">
              <tr>
                <th className="px-5 py-2 font-medium">Severity</th>
                <th className="px-5 py-2 font-medium">Issue</th>
                <th className="px-5 py-2 font-medium">Domain</th>
                <th className="px-5 py-2 font-medium">First seen</th>
                <th className="px-5 py-2 font-medium">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100">
              {findings.map((f) => (
                <tr key={f.id} className="hover:bg-slate-50">
                  <td className="px-5 py-3">
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td className="px-5 py-3">
                    <Link href={`/dashboard/findings/${f.id}`} className="font-medium text-slate-900 hover:text-teal-800 hover:underline">
                      {getFindingDefinition(f.code).title}
                    </Link>
                  </td>
                  <td className="px-5 py-3 text-slate-600">{names.get(f.domain_id)}</td>
                  <td className="whitespace-nowrap px-5 py-3 text-slate-600">{formatDate(f.first_seen)}</td>
                  <td className="px-5 py-3">
                    <StatusBadge status={f.status} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  );
}
