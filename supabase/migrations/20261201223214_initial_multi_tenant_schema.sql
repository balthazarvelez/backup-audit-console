-- Backup Audit Console — multi-tenant core schema + RLS
-- Follows Supabase RLS guidance: revoke default grants, explicit grants, (select auth.uid()) wrapping,
-- and private security definer helpers to avoid recursive policies on org_members.

-- ---------------------------------------------------------------------------
-- Types
-- ---------------------------------------------------------------------------

create type public.org_role as enum ('owner', 'admin', 'viewer');

create type public.job_status as enum (
  'pending',
  'running',
  'succeeded',
  'failed'
);

create type public.restore_test_status as enum (
  'pending',
  'running',
  'passed',
  'failed'
);

-- ---------------------------------------------------------------------------
-- Tables
-- ---------------------------------------------------------------------------

create table public.orgs (
  id uuid primary key default gen_random_uuid(),
  slug text not null,
  display_name text not null,
  created_at timestamptz not null default now(),
  constraint orgs_slug_format check (slug ~ '^[a-z0-9][a-z0-9-]{1,62}[a-z0-9]$'),
  constraint orgs_slug_unique unique (slug)
);

create table public.org_members (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs (id) on delete cascade,
  user_id uuid not null references auth.users (id) on delete cascade,
  role public.org_role not null,
  created_at timestamptz not null default now(),
  constraint org_members_org_user_unique unique (org_id, user_id)
);

create table public.backup_jobs (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs (id) on delete cascade,
  source_name text not null,
  status public.job_status not null default 'pending',
  bytes_backed_up bigint,
  duration_ms integer,
  error_message text,
  started_at timestamptz,
  completed_at timestamptz,
  created_at timestamptz not null default now()
);

create table public.restore_tests (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs (id) on delete cascade,
  backup_job_id uuid references public.backup_jobs (id) on delete set null,
  status public.restore_test_status not null default 'pending',
  tested_at timestamptz,
  notes text,
  created_at timestamptz not null default now()
);

create table public.audit_events (
  id uuid primary key default gen_random_uuid(),
  org_id uuid not null references public.orgs (id) on delete cascade,
  actor_user_id uuid references auth.users (id) on delete set null,
  event_type text not null,
  payload jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

-- ---------------------------------------------------------------------------
-- Indexes (org_id leading — supports tenant-scoped dashboard queries later)
-- ---------------------------------------------------------------------------

create index org_members_user_id_idx on public.org_members using btree (user_id);
create index org_members_org_id_idx on public.org_members using btree (org_id);

create index backup_jobs_org_id_idx on public.backup_jobs using btree (org_id);
create index backup_jobs_org_id_status_idx on public.backup_jobs using btree (org_id, status);
create index backup_jobs_org_id_completed_at_idx on public.backup_jobs using btree (org_id, completed_at desc nulls last);

create index restore_tests_org_id_idx on public.restore_tests using btree (org_id);
create index restore_tests_org_id_tested_at_idx on public.restore_tests using btree (org_id, tested_at desc nulls last);

create index audit_events_org_id_created_at_idx on public.audit_events using btree (org_id, created_at desc);

-- ---------------------------------------------------------------------------
-- Private helpers (security definer — not exposed via API schema)
-- ---------------------------------------------------------------------------

create schema if not exists private;

create or replace function private.user_org_ids()
returns setof uuid
language sql
security definer
set search_path = ''
stable
as $$
  select m.org_id
  from public.org_members as m
  where m.user_id = (select auth.uid());
$$;

create or replace function private.user_has_org_role(
  p_org_id uuid,
  p_roles public.org_role[]
)
returns boolean
language sql
security definer
set search_path = ''
stable
as $$
  select exists (
    select 1
    from public.org_members as m
    where m.org_id = p_org_id
      and m.user_id = (select auth.uid())
      and m.role = any (p_roles)
  );
$$;

create or replace function private.user_can_manage_org(p_org_id uuid)
returns boolean
language sql
security definer
set search_path = ''
stable
as $$
  select private.user_has_org_role(
    p_org_id,
    array['owner', 'admin']::public.org_role[]
  );
$$;

revoke all on schema private from public, anon, authenticated;
grant usage on schema private to authenticated;

revoke all on function private.user_org_ids() from public, anon;
revoke all on function private.user_has_org_role(uuid, public.org_role[]) from public, anon;
revoke all on function private.user_can_manage_org(uuid) from public, anon;

grant execute on function private.user_org_ids() to authenticated;
grant execute on function private.user_has_org_role(uuid, public.org_role[]) to authenticated;
grant execute on function private.user_can_manage_org(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- Row level security + grants
-- ---------------------------------------------------------------------------

alter table public.orgs enable row level security;
alter table public.org_members enable row level security;
alter table public.backup_jobs enable row level security;
alter table public.restore_tests enable row level security;
alter table public.audit_events enable row level security;

revoke all on table public.orgs from anon, authenticated;
revoke all on table public.org_members from anon, authenticated;
revoke all on table public.backup_jobs from anon, authenticated;
revoke all on table public.restore_tests from anon, authenticated;
revoke all on table public.audit_events from anon, authenticated;

grant select, insert, update, delete on table public.orgs to authenticated;
grant select, insert, update, delete on table public.org_members to authenticated;
grant select, insert, update, delete on table public.backup_jobs to authenticated;
grant select, insert, update, delete on table public.restore_tests to authenticated;
grant select, insert on table public.audit_events to authenticated;

-- orgs
create policy orgs_select_member
  on public.orgs
  for select
  to authenticated
  using (id in (select private.user_org_ids()));

create policy orgs_insert_authenticated
  on public.orgs
  for insert
  to authenticated
  with check (true);

create policy orgs_update_managers
  on public.orgs
  for update
  to authenticated
  using (private.user_can_manage_org(id))
  with check (private.user_can_manage_org(id));

create policy orgs_delete_owner
  on public.orgs
  for delete
  to authenticated
  using (private.user_has_org_role(id, array['owner']::public.org_role[]));

-- org_members
create policy org_members_select_member
  on public.org_members
  for select
  to authenticated
  using (org_id in (select private.user_org_ids()));

create policy org_members_insert_manager
  on public.org_members
  for insert
  to authenticated
  with check (private.user_can_manage_org(org_id));

create policy org_members_update_manager
  on public.org_members
  for update
  to authenticated
  using (private.user_can_manage_org(org_id))
  with check (private.user_can_manage_org(org_id));

create policy org_members_delete_manager
  on public.org_members
  for delete
  to authenticated
  using (private.user_can_manage_org(org_id));

-- backup_jobs
create policy backup_jobs_select_member
  on public.backup_jobs
  for select
  to authenticated
  using (org_id in (select private.user_org_ids()));

create policy backup_jobs_insert_manager
  on public.backup_jobs
  for insert
  to authenticated
  with check (private.user_can_manage_org(org_id));

create policy backup_jobs_update_manager
  on public.backup_jobs
  for update
  to authenticated
  using (private.user_can_manage_org(org_id))
  with check (private.user_can_manage_org(org_id));

create policy backup_jobs_delete_manager
  on public.backup_jobs
  for delete
  to authenticated
  using (private.user_can_manage_org(org_id));

-- restore_tests
create policy restore_tests_select_member
  on public.restore_tests
  for select
  to authenticated
  using (org_id in (select private.user_org_ids()));

create policy restore_tests_insert_manager
  on public.restore_tests
  for insert
  to authenticated
  with check (private.user_can_manage_org(org_id));

create policy restore_tests_update_manager
  on public.restore_tests
  for update
  to authenticated
  using (private.user_can_manage_org(org_id))
  with check (private.user_can_manage_org(org_id));

create policy restore_tests_delete_manager
  on public.restore_tests
  for delete
  to authenticated
  using (private.user_can_manage_org(org_id));

-- audit_events (immutable log: no update/delete for authenticated)
create policy audit_events_select_member
  on public.audit_events
  for select
  to authenticated
  using (org_id in (select private.user_org_ids()));

create policy audit_events_insert_manager
  on public.audit_events
  for insert
  to authenticated
  with check (private.user_can_manage_org(org_id));