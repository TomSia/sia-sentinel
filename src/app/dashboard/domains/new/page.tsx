import { SubmitButton } from "@/components/submit-button";
import { Card, Flash, PageHeader } from "@/components/ui";
import { addDomain } from "../../actions";

export const metadata = { title: "Add domain" };

export default async function NewDomain({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const { error } = await searchParams;
  return (
    <div className="mx-auto max-w-lg">
      <PageHeader title="Add a domain" description="Enter the domain your business uses for email or its website." />
      <Card>
        <form action={addDomain} className="space-y-4">
          {error && <Flash kind="error">{error}</Flash>}
          <label className="block text-sm font-medium text-slate-700">
            Domain name
            <input
              name="domain"
              required
              autoFocus
              placeholder="yourbusiness.co.nz"
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 font-mono text-sm outline-none focus:border-teal-600 focus:ring-2 focus:ring-teal-100"
            />
          </label>
          <p className="text-xs text-slate-500">
            Next, you&apos;ll prove you own the domain by adding a DNS record. We never scan a domain until it&apos;s verified.
          </p>
          <SubmitButton>Continue</SubmitButton>
        </form>
      </Card>
    </div>
  );
}
