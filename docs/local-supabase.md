# Local Supabase (step 1)

The schema and pgTAP isolation tests live under `supabase/`. Running them requires the Supabase local stack (Docker).

## Prerequisites

1. Install a container runtime: **OrbStack** or **Docker Desktop** (Supabase CLI docs recommend OrbStack on macOS).
2. Ensure `docker` is on your `PATH` and the daemon is running.
3. Supabase CLI is already available at `/opt/homebrew/bin/supabase` (2.75.0+).

This workspace had **no `docker` binary on PATH** when step 1 was delivered, so migrations were not executed here. After Docker is available:

```bash
cd "/Users/bjvelez/Gitea/Prospecting/Profiles/B/Solutions Architect/Repositories/backup-audit-console"
supabase start
supabase db reset
supabase test db
```

`supabase db reset` reapplies migrations and runs `supabase/seed.sql` (empty in step 1).

## config.toml

No custom changes were made beyond `supabase init` defaults. Notable defaults:

- `project_id = "backup-audit-console"` — isolates this project's local containers.
- `[db] major_version = 17` — matches current Supabase local Postgres.
- `[db.seed] sql_paths = ["./seed.sql"]` — seed runs after migrations on reset.

Do not run `supabase link` for this portfolio demo unless you intentionally deploy to a hosted project.