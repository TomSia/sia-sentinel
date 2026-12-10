-- Run after the migration. Every \echo line says what should happen; any unexpected result raises an error.
\set ON_ERROR_STOP 1
insert into auth.users values ('00000000-0000-0000-0000-00000000000a', 'alice@a.nz'), ('00000000-0000-0000-0000-00000000000b', 'bob@b.nz');

set role authenticated;
select set_config('request.jwt.claim.sub', '00000000-0000-0000-0000-00000000000a', false);
select public.create_organisation('Alice Builders') as alice_org \gset
insert into public.domains(org_id, name) values (:'alice_org', 'alice.nz');

select set_config('request.jwt.claim.sub', '00000000-0000-0000-0000-00000000000b', false);
select public.create_organisation('Bob Plumbing') as bob_org \gset

\echo 'Bob cannot see Alice''s org or domains'
do $$ begin
  if (select count(*) from public.organisations) <> 1 then raise exception 'org leak'; end if;
  if (select count(*) from public.domains) <> 0 then raise exception 'domain leak'; end if;
end $$;

\echo 'Bob cannot add a domain to Alice''s org'
select set_config('test.alice_org', :'alice_org', false);
do $$ begin
  begin
    insert into public.domains(org_id, name) values (current_setting('test.alice_org')::uuid, 'evil.nz');
    raise exception 'cross-org insert allowed';
  exception when insufficient_privilege then null; -- 42501: RLS policy violation
  end;
end $$;

select set_config('request.jwt.claim.sub', '00000000-0000-0000-0000-00000000000a', false);
\echo 'Alice cannot mark her own domain verified (column privilege)'
do $$ begin
  begin
    update public.domains set verified_at = now();
    raise exception 'verified_at update allowed';
  exception when insufficient_privilege then null; end;
end $$;

\echo 'Alice cannot insert findings or change severity'
reset role;
insert into public.findings(org_id, domain_id, code, severity) select org_id, id, 'DMARC_MISSING', 'high' from public.domains;
set role authenticated;
do $$ begin
  begin
    update public.findings set severity = 'info';
    raise exception 'severity update allowed';
  exception when insufficient_privilege then null; end;
end $$;
\echo 'Alice CAN triage her finding'
update public.findings set status = 'accepted', note = 'Using custom DKIM selector';
do $$ begin if (select status from public.findings) <> 'accepted' then raise exception 'triage failed'; end if; end $$;

select set_config('request.jwt.claim.sub', '00000000-0000-0000-0000-00000000000b', false);
\echo 'Bob cannot see or update Alice''s findings'
update public.findings set status = 'open';
do $$ begin if (select count(*) from public.findings) <> 0 then raise exception 'finding leak'; end if; end $$;
reset role;
do $$ begin if (select status from public.findings) <> 'accepted' then raise exception 'Bob changed Alice''s finding'; end if; end $$;

\echo 'ALL RLS TESTS PASSED'
