import { type NextRequest, NextResponse } from "next/server";
import { env } from "@/lib/env";
import { scanDomain } from "@/lib/scans";
import { createAdminClient } from "@/lib/supabase/admin";

export const dynamic = "force-dynamic";
export const maxDuration = 60; // Vercel Hobby limit; raise to 300 on Pro

const RESCAN_AFTER_HOURS = 20;
const TIME_BUDGET_MS = 45_000;
const CONCURRENCY = 4;

/**
 * Called by Vercel Cron (see vercel.json). Scans verified domains that are due,
 * oldest first, until the time budget runs out. Anything left over is picked up next run.
 */
export async function GET(request: NextRequest) {
  const secret = env.cronSecret();
  if (!secret || request.headers.get("authorization") !== `Bearer ${secret}`) {
    return NextResponse.json({ error: "unauthorised" }, { status: 401 });
  }

  const started = Date.now();
  const cutoff = new Date(Date.now() - RESCAN_AFTER_HOURS * 3600_000).toISOString();
  const { data: due, error } = await createAdminClient()
    .from("domains")
    .select("id")
    .not("verified_at", "is", null)
    .or(`last_scan_at.is.null,last_scan_at.lt.${cutoff}`)
    .order("last_scan_at", { ascending: true, nullsFirst: true })
    .limit(200);
  if (error) return NextResponse.json({ error: error.message }, { status: 500 });

  const queue = [...(due ?? [])];
  const results: { id: string; ok: boolean; error?: string }[] = [];

  async function worker() {
    while (queue.length && Date.now() - started < TIME_BUDGET_MS) {
      const { id } = queue.shift()!;
      const r = await scanDomain(id, "scheduled");
      results.push({ id, ok: r.ok, error: r.error });
    }
  }
  await Promise.all(Array.from({ length: CONCURRENCY }, worker));

  return NextResponse.json({ scanned: results.length, remaining: queue.length, results });
}
