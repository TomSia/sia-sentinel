import Link from "next/link";
import { ButtonLink, ShieldLogo } from "@/components/ui";

const FEATURES = [
  { title: "Email Shield", body: "Checks SPF, DKIM and DMARC so scammers can't easily send fake invoices from your domain." },
  { title: "Website certificate watch", body: "Warns you weeks before your HTTPS certificate expires, and flags insecure settings." },
  { title: "Plain-English fixes", body: "Every issue explains what it means and how to fix it, with Microsoft 365 and Google Workspace steps." },
  { title: "Action Centre", body: "Track each issue from open to resolved. Hand it to your IT provider and see when it's fixed." },
  { title: "Daily monitoring", body: "We re-check every day and email you when something changes." },
  { title: "Monthly reports", body: "A one-page summary you can save as PDF for your board, insurer or IT provider." },
];

export default function Home() {
  return (
    <div className="min-h-screen bg-gradient-to-b from-teal-50 to-slate-50">
      <header className="mx-auto flex max-w-6xl items-center justify-between px-6 py-5">
        <div className="flex items-center gap-2 font-semibold text-slate-900">
          <ShieldLogo /> SIA Sentinel
        </div>
        <Link href="/login" className="text-sm font-medium text-teal-800 hover:underline">
          Sign in
        </Link>
      </header>

      <main className="mx-auto max-w-6xl px-6 pb-24 pt-12">
        <p className="text-sm font-semibold uppercase tracking-wider text-teal-700">For New Zealand small businesses</p>
        <h1 className="mt-3 max-w-3xl text-4xl font-bold tracking-tight text-slate-900 sm:text-5xl">
          Know your risks. Secure your business.
        </h1>
        <p className="mt-5 max-w-2xl text-lg text-slate-600">
          SIA Sentinel monitors your domain, email and website for the security mistakes attackers look for, and tells you how to fix
          them in plain English. No security team required.
        </p>
        <div className="mt-8 flex gap-3">
          <ButtonLink href="/login">Start monitoring</ButtonLink>
          <ButtonLink href="#features" variant="secondary">
            What we check
          </ButtonLink>
        </div>

        <section id="features" className="mt-20 grid gap-5 sm:grid-cols-2 lg:grid-cols-3">
          {FEATURES.map((f) => (
            <div key={f.title} className="rounded-xl border border-slate-200 bg-white p-5">
              <h2 className="font-semibold text-slate-900">{f.title}</h2>
              <p className="mt-2 text-sm text-slate-600">{f.body}</p>
            </div>
          ))}
        </section>

        <p className="mt-16 text-xs text-slate-500">
          SIA Sentinel only scans domains you&apos;ve proven you own, and only looks at public information: DNS records and your website&apos;s
          HTTPS connection. Results help you find common weaknesses; they are not a guarantee of security.
        </p>
      </main>
    </div>
  );
}
