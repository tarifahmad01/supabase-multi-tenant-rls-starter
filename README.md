# Akademeia Boardroom — Supabase Production Hardening Starter Kit

Drop-in multi-tenant security, immutable governance audit logging, MFA (`aal2`) enforcement, and automated pgTAP CI verification for **Akademeia Boardroom** (React/TypeScript + Supabase) ahead of the **January 2027** launch.

---

## Architecture Overview

```
React / TypeScript Client (Supabase JS + TOTP/WebAuthn MFA -> JWT aal2)
        │
        ▼
Supabase PostgREST / Auth (auth.uid() + auth.jwt()->>'aal')
        │
        ▼
PostgreSQL 15+ Row-Level Security (RLS)
  ├── public.organizations       (tenant root, per-org mfa_required flag)
  ├── public.board_memberships   (RBAC: admin | director | observer)
  ├── public.board_documents     (tenant-scoped CRUD + AFTER trigger -> audit_logs)
  └── public.audit_logs          (append-only; trigger + RLS + REVOKE block UPDATE/DELETE)
```

### Core Security Guarantees
1. **Zero-Leak Tenant Isolation (`auth.uid()`)**: Every table enforces RLS via recursion-safe `SECURITY DEFINER` helpers (`get_org_role`, `is_org_member`, `has_org_role`) with pinned `search_path` and partial indexes aligned to `(user_id, org_id)` and `(org_id, created_at DESC)`.
2. **Database-Enforced MFA (`aal2`)**: When `organizations.mfa_required = true` (default), `has_mfa_clearance(org_id)` verifies `(auth.jwt() ->> 'aal') = 'aal2'` directly inside Postgres RLS—so even a compromised `aal1` session token cannot read or mutate board records via direct PostgREST calls.
3. **Role-Based Governance Controls**:
   - `admin`: manage org settings, board memberships, documents, and view audit logs.
   - `director`: read/create/update board documents and view audit logs (cannot delete documents or alter memberships).
   - `observer`: strictly read-only access to board documents (no writes, no audit log access).
4. **Tamper-Evident Audit Trail**: `board_documents` writes fire an `AFTER INSERT/UPDATE/DELETE` `SECURITY DEFINER` trigger recording `actor_id`, `actor_aal`, `old_data`, and `new_data` into `public.audit_logs`. Direct client `INSERT`/`UPDATE`/`DELETE` privileges are revoked, RLS denies mutations, and a `BEFORE UPDATE OR DELETE` trigger blocks tampering even from privileged roles.

---

## Package Contents

| File | Purpose |
| --- | --- |
| `supabase/migrations/001_multi_tenant_rls_audit.sql` | Production SQL migration: multi-tenant tables, indexes, MFA/RBAC helper functions, RLS policies, and append-only audit triggers. |
| `tests/rls_isolation.test.sql` | 16-assertion pgTAP suite proving cross-tenant isolation, observer read-only limits, `aal2` MFA enforcement, automatic audit capture, and audit immutability. |
| `.github/workflows/supabase-ci.yml` | GitHub Actions workflow running `supabase db reset` + `supabase test db` on every PR touching schema or tests. |

---

## Drop-In Integration (5 Minutes)

1. **Copy files** into the Akademeia Boardroom repository root (preserving `supabase/migrations/`, `tests/`, and `.github/workflows/`).
2. **Run locally with Supabase CLI**:
   ```bash
   supabase start
   supabase db reset --no-seed
   supabase test db tests/rls_isolation.test.sql
   ```
3. **Wire React/TypeScript MFA step-up**: On sign-in, check `supabase.auth.mfa.getAuthenticatorAssuranceLevel()`. If `currentLevel !== 'aal2'`, route the board member to the TOTP/WebAuthn verification screen before querying `board_documents`.
4. **Enable Branch Protection**: Require the `Verify Migrations & Tenant Isolation (pgTAP)` GitHub Actions check on `main` so no schema change can ship without passing tenant-isolation and audit-immutability proofs.

---

## Next-Step Production Extensions (Jan 2027 Sprint)
- Mirror `board_documents` RLS onto Supabase Storage (`storage.objects`) bucket policies using `org_id` path prefixes.
- Attach `log_board_document_audit()` (or a generalized audit trigger) to `board_votes`, `resolutions`, and `board_memberships`.
- Add scheduled `pg_cron` or external WORM export (S3 Object Lock) for long-term nonprofit compliance archival.
