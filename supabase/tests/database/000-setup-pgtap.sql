-- Runs first (alphabetical). Ensures pgTAP is available for isolation tests.
create extension if not exists pgtap with schema extensions;

begin;
select plan(1);
select ok(
  exists (
    select 1
    from pg_extension
    where extname = 'pgtap'
  ),
  'pgtap extension is installed'
);
select * from finish();
rollback;