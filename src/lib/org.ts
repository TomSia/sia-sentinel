import { createClient } from "@/lib/supabase/server";
import type { Organisation } from "@/lib/types";

/** The signed-in user and their organisation (MVP: one organisation per user). */
export async function getSession() {
  const supabase = await createClient();
  const {
    data: { user },
  } = await supabase.auth.getUser();
  if (!user) return { supabase, user: null, org: null };

  const { data } = await supabase
    .from("members")
    .select("organisations(*)")
    .eq("user_id", user.id)
    .order("created_at")
    .limit(1)
    .maybeSingle();

  const org = (data?.organisations ?? null) as unknown as Organisation | null;
  return { supabase, user, org };
}
