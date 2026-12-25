# pg-rls-guard (MIT Starter)

Fail-closed Go helpers and plain PostgreSQL 16 Row-Level Security (RLS) migration for multi-tenant SaaS apps. Zero external Go dependencies; plugs directly into `*sql.DB` using `pgx/v5/stdlib`, `lib/pq`, or any Postgres driver.

## Why this exists

Most Go multi-tenant leaks happen in one of four ways:

1. A developer forgets `WHERE tenant_id = $1` on a single query.
2. Code interpolates a tenant ID into `SET app.current_tenant_id = '...'` instead of binding a parameter.
3. Session-level `SET` leaks tenant A's context onto the next request over a pooled connection.
4. The app connects as a `SUPERUSER` or `BYPASSRLS` role, silently disabling every policy.

`pg-rls-guard` enforces transaction-local scoping at the database boundary:

```
HTTP request
  -> RequireTenantMiddleware (401 missing, 400 malformed/duplicate, never echoes input)
  -> Guard.WithTenantTx(ctx, tenantID, fn)
       1. Validate canonical non-nil UUID before calling BeginTx
       2. BEGIN
       3. SELECT set_config($1, $2, true)   -- parameterized, is_local = true
       4. fn(scopedCtx, tx)
       5. COMMIT (or ROLLBACK on error or panic)
  -> PostgreSQL 16 RLS (app_user with NOBYPASSRLS + FORCE ROW LEVEL SECURITY)
```

## Quickstart

### 1. Start local PostgreSQL 16

```bash
cp .env.example .env
docker compose up -d
```

The migration in `migrations/001_multi_tenant_rls.sql` creates a non-superuser `app_user` role (`NOBYPASSRLS`) and a `projects` table with both `ENABLE ROW LEVEL SECURITY` and `FORCE ROW LEVEL SECURITY`. Set the login password for `app_user` outside version control using your secret manager:

```sql
ALTER ROLE app_user WITH PASSWORD '<from-secret-manager>';
```

### 2. Install the package

```bash
go get github.com/muhadyan/pg-rls-guard
```

### 3. Wire middleware and transaction guard

```go
guard, err := rls.NewGuard(db) // *sql.DB from pgx/v5/stdlib or lib/pq
if err != nil {
    log.Fatal(err)
}

mux := http.NewServeMux()
mux.HandleFunc("GET /projects", func(w http.ResponseWriter, r *http.Request) {
    err := guard.WithTenantTxFromContext(r.Context(), func(ctx context.Context, tx rls.Tx) error {
        rows, qErr := tx.QueryContext(ctx, "SELECT id, name FROM projects ORDER BY created_at DESC")
        if qErr != nil {
            return qErr
        }
        defer rows.Close()
        // encode rows
        return rows.Err()
    })
    if err != nil {
        http.Error(w, "query failed", http.StatusInternalServerError)
        return
    }
})

handler := rls.RequireTenantMiddleware()(mux)
```

In production, pass `rls.WithExtractor(...)` to read the verified `tenant_id` claim set by your auth middleware instead of trusting a raw client header.

### 4. Run tests with race detector

```bash
go vet ./...
go test -race -cover ./...
```

## Security properties

- **Parameterized `set_config`:** Executes `SELECT set_config($1, $2, true)` with `is_local = true`. No string formatting into SQL.
- **Fail-closed UUID check:** Rejects empty strings, whitespace, surrounding spaces, SQL fragments, and the all-zero nil UUID before opening a database transaction.
- **Duplicate header rejection:** `RequireTenantMiddleware` rejects repeated tenant headers with HTTP 400 to prevent header smuggling.
- **Immutable options:** `WithTxOptions` copies caller structs on construction and per transaction.
- **Safe rollback:** Rolls back on `set_config` errors, callback errors, and panics (then re-panics).

## Free self-audit tool

Check your current PostgreSQL RLS and AWS cost hygiene before changing code:

https://adyan.admos.id/en/audit/

## Need the full production CI suite or a 48-hour fix?

This MIT starter covers request middleware, transaction-local `set_config`, and a single hardened table migration.

- **pg-rls-guard Pro Kit ($59 launch / $79 standard, Polar.sh digital download)** adds:
  - `pkg/tenanttx`: PgBouncer transaction-mode helper, startup `VerifyAppRole` check (`!rolsuper && !rolbypassrls`), and audited admin bypass transactions (`WithAuditedAdminTx`).
  - `pkg/auditor` + `cmd/rls-audit`: static SQL migration scanner and live Postgres catalog auditor CLI outputting text, Markdown, or JSON for GitHub Actions CI.
  - `pkg/worker`: HMAC-SHA256 signed async job envelope for safe `tenant_id` propagation plus append-only `audit_events` RLS migration.
  - `pkg/rlstest`: cross-tenant isolation test harness verifying fail-closed reads, forged `INSERT`/`UPDATE` rejection, pool resets, and `pg_policies` state.
  - Production runbook, commercial license, and GitHub Actions workflow template.
  - **Get pg-rls-guard Pro Kit ($59 launch on Polar.sh):** https://buy.polar.sh/polar_cl_20Iugd3gfirqWTXrMOzCfRO5VmJYSAclRAVQu2FQZqj
- **Fixed-scope 48-hour Postgres RLS Rescue Sprint ($500-$750)** if you already have a live SaaS or AI-built app leaking tenant rows or running slow queries and want a senior backend engineer to ship the PR directly: https://adyan.admos.id/en/rescue/

## License

MIT License. Copyright (c) 2026 M Adyan Rohutomo.
