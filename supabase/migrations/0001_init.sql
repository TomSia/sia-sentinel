-- SIA Sentinel: initial schema
-- Multi-tenant: every row belongs to an organisation; users see only their organisations' data (RLS).
-- Sensitive state changes (domain verification, scan results) are written only by the server
-- using the service-role key, after it has checked the user's membership.

create extension if not exists pgcrypto;

-- ---------------------------------------------------------------- tables

create table public.organisations (
  id          uuid primary key default gen_random_uuid(),
  name        text not null check (char_length(name) between 1 and 120),
  alert_email text,
  created_at  timestamptz not null default now()
);

create table public.members (
  org_id     uuid not null references public.organisations(id) on delete cascade,
  user_id    uuid not null references auth.users(id) on delete cascade,
  role       text not null default 'owner' check (role in ('owner', 'member')),
  created_at timestamptz not null default now(),
  primary key (org_id, user_id)
);
create index members_user_idx on public.members(user_id);

create table public.domains (
  id                 uuid primary key default gen_random_uuid(),
  org_id             uuid not null references public.organisations(id) on delete cascade,
  name               text not null check (name ~ '^[a-z0-9]([a-z0-9.-]*[a-z0-9])?\.[a-z]{2,}$'),
  verification_token text not null default encode(gen_random_bytes(16), 'hex'),
  verified_at        timestamptz,
  last_scan_at       timestamptz,
  score              int check (score between 0 and 100),
  grade              text,
  created_at         timestamptz not null default now(),
  unique (org_id, name)
);

create table public.scans (
  id          uuid primary key default gen_random_uuid(),
  org_id      uuid not null references public.organisations(id) on delete cascade,
  domain_id   uuid not null references public.domains(id) on delete cascade,
  trigger     text not null default 'manual' check (trigger in ('manual', 'scheduled')),
  status      text not null default 'running' check (status in ('running', 'completed', 'failed')),
  score       int,
  grade       text,
  report      jsonb,
  error       text,
  started_at  timestamptz not null default now(),
  finished_at timestamptz
);
create index scans_domain_idx on public.scans(domain_id, started_at desc);

-- One row per (domain, issue type). Re-detections update it; absences auto-resolve it.
create table public.findings (
  id          uuid primary key default gen_random_uuid(),
  org_id      uuid not null references public.organisations(id) on delete cascade,
  domain_id   uuid not null references public.domains(id) on delete cascade,
  code        text not null,
  severity    text not null check (severity in ('critical', 'high', 'medium', 'low', 'info')),
  status      text not null default 'open' check (status in ('open', 'in_progress', 'resolved', 'accepted')),
  evidence    jsonb not null default '{}'::jsonb,
  note        text check (char_length(note) <= 2000),
  first_seen  timestamptz not null default now(),
  last_seen   timestamptz not null default now(),
  resolved_at timestamptz,
  unique (domain_id, code)
);
create index findings_org_status_idx on public.findings(org_id, status);

-- ---------------------------------------------------------------- helpers

-- security definer so RLS policies can call it without recursing into members' own policy
create or replace function public.is_member(p_org uuid)
returns boolean
language sql stable security definer set search_path = public
as $$
  select exists (select 1 from public.members where org_id = p_org and user_id = auth.uid());
$$;

-- Creates an organisation and makes the caller its owner, atomically.
create or replace function public.create_organisation(p_name text)
returns uuid
language plpgsql security definer set search_path = public
as $$
declare
  new_id uuid;
begin
  if auth.uid() is null then
    raise exception 'not authenticated';
  end if;
  insert into public.organisations(name, alert_email)
    values (trim(p_name), (select email from auth.users where id = auth.uid()))
    returning id into new_id;
  insert into public.members(org_id, user_id, role) values (new_id, auth.uid(), 'owner');
  return new_id;
end;
$$;
revoke all on function public.create_organisation(text) from public, anon;
grant execute on function public.create_organisation(text) to authenticated;

-- ---------------------------------------------------------------- row level security

alter table public.organisations enable row level security;
alter table public.members       enable row level security;
alter table public.domains       enable row level security;
alter table public.scans         enable row level security;
alter table public.findings      enable row level security;

create policy "members read their orgs" on public.organisations
  for select using (public.is_member(id));
create policy "owners update their orgs" on public.organisations
  for update using (exists (select 1 from public.members m where m.org_id = id and m.user_id = auth.uid() and m.role = 'owner'));

create policy "users read own memberships" on public.members
  for select using (user_id = auth.uid() or public.is_member(org_id));

create policy "members read domains" on public.domains
  for select using (public.is_member(org_id));
create policy "members add domains" on public.domains
  for insert with check (public.is_member(org_id));
create policy "members delete domains" on public.domains
  for delete using (public.is_member(org_id));

create policy "members read scans" on public.scans
  for select using (public.is_member(org_id));

create policy "members read findings" on public.findings
  for select using (public.is_member(org_id));
create policy "members triage findings" on public.findings
  for update using (public.is_member(org_id)) with check (public.is_member(org_id));

-- Column-level privileges: RLS decides WHICH rows, grants decide WHICH columns.
-- Users can only ever set a domain's name/org (never verified_at or the token),
-- and can only change a finding's status/note (never its severity or evidence).
revoke insert, update on public.domains from authenticated, anon;
grant insert (org_id, name) on public.domains to authenticated;

revoke insert, update on public.findings from authenticated, anon;
grant update (status, note, resolved_at) on public.findings to authenticated;

revoke insert, update, delete on public.scans from authenticated, anon;
revoke insert, update, delete on public.members from authenticated, anon;
revoke insert, delete on public.organisations from authenticated, anon;
revoke update on public.organisations from authenticated, anon;
grant update (name, alert_email) on public.organisations to authenticated;
