"use server";

import { revalidatePath } from "next/cache";
import { redirect } from "next/navigation";
import { z } from "zod";
import { getSession } from "@/lib/org";
import { hasVerificationRecord, normaliseDomain } from "@/lib/scanner/domain";
import { nodeScanDeps } from "@/lib/scanner/net";
import { scanDomain } from "@/lib/scans";
import { createAdminClient } from "@/lib/supabase/admin";
import type { Domain } from "@/lib/types";

const MANUAL_SCAN_COOLDOWN_MS = 2 * 60 * 1000;
const q = (s: string) => encodeURIComponent(s);

async function requireUser() {
  const session = await getSession();
  if (!session.user) redirect("/login");
  return session;
}

/** Loads a domain through RLS: returns null unless the signed-in user belongs to its organisation. */
async function loadOwnDomain(domainId: string): Promise<Domain | null> {
  const { supabase } = await requireUser();
  const { data } = await supabase.from("domains").select("*").eq("id", domainId).maybeSingle<Domain>();
  return data;
}

export async function createOrganisation(formData: FormData) {
  const { supabase } = await requireUser();
  const name = z.string().trim().min(1).max(120).safeParse(formData.get("name"));
  if (!name.success) redirect("/dashboard?error=Please+enter+your+business+name");
  const { error } = await supabase.rpc("create_organisation", { p_name: name.data });
  if (error) redirect(`/dashboard?error=${q(error.message)}`);
  redirect("/dashboard/domains/new");
}

export async function addDomain(formData: FormData) {
  const { supabase, org } = await requireUser();
  if (!org) redirect("/dashboard");
  const name = normaliseDomain(String(formData.get("domain") ?? ""));
  if (!name) redirect(`/dashboard/domains/new?error=${q("That doesn't look like a public domain name, e.g. yourbusiness.co.nz")}`);

  const { data, error } = await supabase.from("domains").insert({ org_id: org.id, name }).select("id").single<{ id: string }>();
  if (error || !data) {
    const msg = error?.code === "23505" ? `${name} is already in your account.` : error?.message ?? "Could not add domain";
    redirect(`/dashboard/domains/new?error=${q(msg)}`);
  }
  redirect(`/dashboard/domains/${data.id}`);
}

export async function verifyDomain(formData: FormData) {
  const id = String(formData.get("domainId"));
  const domain = await loadOwnDomain(id);
  if (!domain) redirect("/dashboard");
  if (domain.verified_at) redirect(`/dashboard/domains/${id}`);

  let records: string[] = [];
  try {
    records = await nodeScanDeps.resolveTxt(domain.name);
  } catch {
    // no TXT records at all
  }
  if (!hasVerificationRecord(records, domain.verification_token)) {
    redirect(
      `/dashboard/domains/${id}?error=${q(
        "We couldn't find the verification record yet. DNS changes can take a few minutes (sometimes up to an hour) to appear. Please try again shortly.",
      )}`,
    );
  }

  // Trusted write: only the server can set verified_at (column privileges block users).
  await createAdminClient().from("domains").update({ verified_at: new Date().toISOString() }).eq("id", id);
  const outcome = await scanDomain(id, "manual");
  revalidatePath("/dashboard", "layout");
  redirect(
    outcome.ok
      ? `/dashboard/domains/${id}?success=${q("Domain verified and first scan complete.")}`
      : `/dashboard/domains/${id}?error=${q(`Domain verified, but the first scan failed: ${outcome.error}`)}`,
  );
}

export async function scanNow(formData: FormData) {
  const id = String(formData.get("domainId"));
  const domain = await loadOwnDomain(id);
  if (!domain?.verified_at) redirect("/dashboard");
  if (domain.last_scan_at && Date.now() - new Date(domain.last_scan_at).getTime() < MANUAL_SCAN_COOLDOWN_MS) {
    redirect(`/dashboard/domains/${id}?error=${q("This domain was scanned less than 2 minutes ago. Please wait a moment.")}`);
  }
  const outcome = await scanDomain(id, "manual");
  revalidatePath("/dashboard", "layout");
  if (!outcome.ok) redirect(`/dashboard/domains/${id}?error=${q(outcome.error ?? "Scan failed")}`);
  const parts = [`Scan complete. Score ${outcome.score}/100.`];
  if (outcome.newIssues.length) parts.push(`${outcome.newIssues.length} new issue(s).`);
  if (outcome.resolved.length) parts.push(`${outcome.resolved.length} issue(s) fixed.`);
  redirect(`/dashboard/domains/${id}?success=${q(parts.join(" "))}`);
}

export async function deleteDomain(formData: FormData) {
  const { supabase } = await requireUser();
  const id = String(formData.get("domainId"));
  await supabase.from("domains").delete().eq("id", id);
  revalidatePath("/dashboard", "layout");
  redirect("/dashboard");
}

const findingUpdate = z.object({
  findingId: z.string().uuid(),
  status: z.enum(["open", "in_progress", "resolved", "accepted"]),
  note: z.string().max(2000).optional(),
});

export async function updateFinding(formData: FormData) {
  const { supabase } = await requireUser();
  const parsed = findingUpdate.safeParse({
    findingId: formData.get("findingId"),
    status: formData.get("status"),
    note: (formData.get("note") as string | null) ?? undefined,
  });
  if (!parsed.success) redirect("/dashboard/findings?error=Invalid+update");
  const { findingId, status, note } = parsed.data;

  // RLS ensures the row belongs to the user's org; column grants ensure only these fields change.
  const { error } = await supabase
    .from("findings")
    .update({ status, note: note?.trim() || null, resolved_at: status === "resolved" ? new Date().toISOString() : null })
    .eq("id", findingId);
  revalidatePath("/dashboard", "layout");
  redirect(`/dashboard/findings/${findingId}?${error ? `error=${q(error.message)}` : `success=${q("Saved.")}`}`);
}

export async function updateAlertEmail(formData: FormData) {
  const { supabase, org } = await requireUser();
  if (!org) redirect("/dashboard");
  const email = z.string().trim().email().safeParse(formData.get("alert_email"));
  if (!email.success) redirect("/dashboard/settings?error=Please+enter+a+valid+email");
  const { error } = await supabase.from("organisations").update({ alert_email: email.data }).eq("id", org.id);
  redirect(`/dashboard/settings?${error ? `error=${q(error.message)}` : "success=Saved."}`);
}
