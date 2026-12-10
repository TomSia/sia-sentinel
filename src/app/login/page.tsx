import Link from "next/link";
import { SubmitButton } from "@/components/submit-button";
import { Card, Flash, ShieldLogo } from "@/components/ui";
import { env } from "@/lib/env";
import { sendMagicLink } from "./actions";

export const metadata = { title: "Sign in" };

export default async function LoginPage({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const { sent, error, next } = await searchParams;
  return (
    <main className="flex min-h-screen items-center justify-center px-4">
      <div className="w-full max-w-sm">
        <Link href="/" className="mb-6 flex items-center justify-center gap-2 font-semibold text-slate-900">
          <ShieldLogo /> SIA Sentinel
        </Link>
        <Card>
          {!env.isConfigured() ? (
            <Flash kind="error">
              Supabase isn&apos;t configured yet. Copy <code>.env.example</code> to <code>.env.local</code>, add your project keys and restart.
            </Flash>
          ) : sent ? (
            <div className="text-center">
              <h1 className="text-lg font-semibold">Check your inbox</h1>
              <p className="mt-2 text-sm text-slate-600">
                We sent a sign-in link to <strong>{sent}</strong>. It expires in one hour.
              </p>
            </div>
          ) : (
            <form action={sendMagicLink} className="space-y-4">
              <div>
                <h1 className="text-lg font-semibold">Sign in or create an account</h1>
                <p className="mt-1 text-sm text-slate-600">We&apos;ll email you a secure sign-in link. No password needed.</p>
              </div>
              {error && <Flash kind="error">{error}</Flash>}
              <input type="hidden" name="next" value={next ?? "/dashboard"} />
              <label className="block text-sm font-medium text-slate-700">
                Work email
                <input
                  name="email"
                  type="email"
                  required
                  autoComplete="email"
                  placeholder="you@yourbusiness.co.nz"
                  className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm outline-none focus:border-teal-600 focus:ring-2 focus:ring-teal-100"
                />
              </label>
              <SubmitButton className="w-full" pendingText="Sending…">
                Email me a sign-in link
              </SubmitButton>
            </form>
          )}
        </Card>
      </div>
    </main>
  );
}
