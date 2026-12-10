import { SubmitButton } from "@/components/submit-button";
import { Card, Flash, PageHeader } from "@/components/ui";
import { getSession } from "@/lib/org";
import { updateAlertEmail } from "../actions";

export const metadata = { title: "Settings" };

export default async function Settings({ searchParams }: { searchParams: Promise<Record<string, string | undefined>> }) {
  const { error, success } = await searchParams;
  const { org } = await getSession();
  if (!org) return null;
  return (
    <div className="mx-auto max-w-lg">
      <PageHeader title="Settings" />
      <Card>
        <form action={updateAlertEmail} className="space-y-3">
          {(error || success) && <Flash kind={error ? "error" : "success"}>{error ?? success}</Flash>}
          <label className="block text-sm font-medium text-slate-700">
            Send security alerts to
            <input
              name="alert_email"
              type="email"
              required
              defaultValue={org.alert_email ?? ""}
              className="mt-1 w-full rounded-lg border border-slate-300 px-3 py-2 text-sm"
            />
          </label>
          <p className="text-xs text-slate-500">
            We email this address when the daily scan finds a new issue or confirms one is fixed. A shared inbox, or your IT
            provider, works well.
          </p>
          <SubmitButton>Save</SubmitButton>
        </form>
      </Card>
    </div>
  );
}
