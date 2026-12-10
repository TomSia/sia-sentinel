import Link from "next/link";
import { ShieldLogo } from "@/components/ui";
import { getSession } from "@/lib/org";

const NAV = [
  { href: "/dashboard", label: "Overview" },
  { href: "/dashboard/findings", label: "Action Centre" },
  { href: "/dashboard/settings", label: "Settings" },
];

export default async function DashboardLayout({ children }: { children: React.ReactNode }) {
  const { user, org } = await getSession();
  return (
    <div className="min-h-screen">
      <header className="no-print border-b border-slate-200 bg-white">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-6 py-3">
          <div className="flex items-center gap-6">
            <Link href="/dashboard" className="flex items-center gap-2 font-semibold text-slate-900">
              <ShieldLogo /> SIA Sentinel
            </Link>
            {org && (
              <nav className="flex gap-1 text-sm">
                {NAV.map((n) => (
                  <Link key={n.href} href={n.href} className="rounded-md px-3 py-1.5 text-slate-600 hover:bg-slate-100 hover:text-slate-900">
                    {n.label}
                  </Link>
                ))}
              </nav>
            )}
          </div>
          <div className="flex items-center gap-3 text-sm text-slate-500">
            <span className="hidden sm:inline">{org?.name ? `${org.name} · ` : ""}{user?.email}</span>
            <form action="/auth/signout" method="post">
              <button className="rounded-md px-2 py-1 text-slate-600 hover:bg-slate-100">Sign out</button>
            </form>
          </div>
        </div>
      </header>
      <main className="mx-auto max-w-6xl px-6 py-8">{children}</main>
    </div>
  );
}
