import "server-only";
import { createClient } from "@supabase/supabase-js";
import { env } from "@/lib/env";

/**
 * Service-role client: BYPASSES row level security.
 * Only use it after you've proven the user may act on the row (e.g. by reading it with the user client first),
 * or in trusted contexts like the cron job.
 */
export function createAdminClient() {
  return createClient(env.supabaseUrl(), env.supabaseServiceKey(), {
    auth: { persistSession: false, autoRefreshToken: false },
  });
}
