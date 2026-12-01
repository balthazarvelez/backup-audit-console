-- pgTAP: multi-tenant isolation across orgs, members, jobs, restore tests, audit events.
begin;

select plan(24);

-- Setup (superuser bypasses RLS during migration test run)
insert into auth.users (id, email)
values
  ('11111111-1111-1111-1111-111111111111', 'admin-a@example.test'),
  ('22222222-2222-2222-2222-222222222222', 'admin-b@example.test'),
  ('33333333-3333-3333-3333-333333333333', 'viewer-a@example.test');

insert into public.orgs (id, slug, display_name)
values
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'tenant-alpha', 'Tenant Alpha'),
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'tenant-beta', 'Tenant Beta');

insert into public.org_members (org_id, user_id, role)
values
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '11111111-1111-1111-1111-111111111111', 'admin'),
  ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '33333333-3333-3333-3333-333333333333', 'viewer'),
  ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', '22222222-2222-2222-2222-222222222222', 'admin');

insert into public.backup_jobs (id, org_id, source_name, status, completed_at)
values
  ('cccccccc-cccc-cccc-cccc-cccccccccccc', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'alpha-db-01', 'succeeded', now()),
  ('dddddddd-dddd-dddd-dddd-dddddddddddd', 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'beta-db-01', 'failed', now());

insert into public.restore_tests (id, org_id, backup_job_id, status, tested_at)
values
  ('eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'cccccccc-cccc-cccc-cccc-cccccccccccc', 'passed', now());

insert into public.audit_events (id, org_id, actor_user_id, event_type, payload)
values
  ('ffffffff-ffff-ffff-ffff-ffffffffffff', 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', '11111111-1111-1111-1111-111111111111', 'backup_job_ingested', '{"source":"test"}'::jsonb);

-- anon: no grants
set local role anon;
select throws_ok(
  $$select * from public.backup_jobs$$,
  '42501',
  null,
  'anon cannot read backup_jobs'
);

-- User A (org alpha admin)
set local role authenticated;
set local request.jwt.claim.sub = '11111111-1111-1111-1111-111111111111';

select results_eq(
  $$select count(*)::int from public.backup_jobs$$,
  ARRAY[1],
  'tenant A admin sees exactly one backup job'
);

select results_eq(
  $$select id::text from public.backup_jobs order by id$$,
  ARRAY['cccccccc-cccc-cccc-cccc-cccccccccccc'],
  'tenant A admin sees org A job id only'
);

select is_empty(
  $$select * from public.backup_jobs where org_id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'$$,
  'tenant A admin cannot read org B backup jobs'
);

select is_empty(
  $$insert into public.backup_jobs (org_id, source_name, status)
    values ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'evil', 'failed')
    returning id$$,
  'tenant A admin cannot insert into org B'
);

select is_empty(
  $$update public.backup_jobs
    set source_name = 'stolen'
    where id = 'dddddddd-dddd-dddd-dddd-dddddddddddd'
    returning id$$,
  'tenant A admin cannot update org B backup job'
);

select is_empty(
  $$delete from public.backup_jobs
    where id = 'dddddddd-dddd-dddd-dddd-dddddddddddd'
    returning id$$,
  'tenant A admin cannot delete org B backup job'
);

select results_eq(
  $$select count(*)::int from public.org_members where org_id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'$$,
  ARRAY[2],
  'tenant A admin sees members in org A'
);

select is_empty(
  $$select * from public.org_members where org_id = 'bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb'$$,
  'tenant A admin cannot read org B members'
);

select results_eq(
  $$select count(*)::int from public.restore_tests$$,
  ARRAY[1],
  'tenant A admin sees restore tests in own org only'
);

select is_empty(
  $$insert into public.restore_tests (org_id, status)
    values ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'pending')
    returning id$$,
  'tenant A admin cannot insert restore test for org B'
);

select results_eq(
  $$select count(*)::int from public.audit_events$$,
  ARRAY[1],
  'tenant A admin sees audit events for own org'
);

select is_empty(
  $$insert into public.audit_events (org_id, event_type)
    values ('bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb', 'backup_job_ingested')
    returning id$$,
  'tenant A admin cannot insert audit event for org B'
);

-- User B
set local request.jwt.claim.sub = '22222222-2222-2222-2222-222222222222';

select is_empty(
  $$select * from public.backup_jobs where org_id = 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa'$$,
  'tenant B admin cannot read org A backup jobs'
);

select results_eq(
  $$select id::text from public.backup_jobs$$,
  ARRAY['dddddddd-dddd-dddd-dddd-dddddddddddd'],
  'tenant B admin reads only org B job'
);

-- Viewer in org A
set local request.jwt.claim.sub = '33333333-3333-3333-3333-333333333333';

select results_eq(
  $$select count(*)::int from public.backup_jobs$$,
  ARRAY[1],
  'viewer can read org A backup jobs'
);

select is_empty(
  $$insert into public.backup_jobs (org_id, source_name, status)
    values ('aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa', 'viewer-write', 'pending')
    returning id$$,
  'viewer cannot insert backup jobs'
);

select is_empty(
  $$update public.backup_jobs
    set source_name = 'viewer-edit'
    where id = 'cccccccc-cccc-cccc-cccc-cccccccccccc'
    returning id$$,
  'viewer cannot update backup jobs'
);

select is_empty(
  $$delete from public.backup_jobs
    where id = 'cccccccc-cccc-cccc-cccc-cccccccccccc'
    returning id$$,
  'viewer cannot delete backup jobs'
);

select ok(
  (select relrowsecurity from pg_class where relname = 'orgs' and relnamespace = 'public'::regnamespace),
  'RLS enabled on orgs'
);
select ok(
  (select relrowsecurity from pg_class where relname = 'org_members' and relnamespace = 'public'::regnamespace),
  'RLS enabled on org_members'
);
select ok(
  (select relrowsecurity from pg_class where relname = 'backup_jobs' and relnamespace = 'public'::regnamespace),
  'RLS enabled on backup_jobs'
);
select ok(
  (select relrowsecurity from pg_class where relname = 'restore_tests' and relnamespace = 'public'::regnamespace),
  'RLS enabled on restore_tests'
);
select ok(
  (select relrowsecurity from pg_class where relname = 'audit_events' and relnamespace = 'public'::regnamespace),
  'RLS enabled on audit_events'
);

select * from finish();
rollback;