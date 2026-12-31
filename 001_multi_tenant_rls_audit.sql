-- =============================================================================
-- Migration: 001_multi_tenant_rls_audit.sql
-- Purpose:   Production hardening for multi-tenant nonprofit board governance
--            (Akademeia Boardroom — Supabase / PostgreSQL 15+)
-- Features:
--   1. Multi-tenant schema: organizations, board_memberships, board_documents
--   2. Append-only audit_logs enforced by trigger + RLS + privilege revocation
--   3. Strict tenant-isolation RLS using auth.uid() & JWT MFA (aal2) checks
--   4. Recursion-safe SECURITY DEFINER membership/role helper functions
--   5. Performance indexes aligned with RLS predicates
-- =============================================================================

BEGIN;

-- -----------------------------------------------------------------------------
-- 1. Custom Types
-- -----------------------------------------------------------------------------
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_type WHERE typname = 'board_role' AND typnamespace = 'public'::regnamespace) THEN
    CREATE TYPE public.board_role AS ENUM ('admin', 'director', 'observer');
  END IF;
END
$$;

-- -----------------------------------------------------------------------------
-- 2. Core Tables
-- -----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS public.organizations (
  id           uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  name         text        NOT NULL CHECK (char_length(btrim(name)) > 0),
  slug         text        NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9]+(?:-[a-z0-9]+)*$'),
  ein          text        CHECK (ein IS NULL OR ein ~ '^[0-9]{2}-[0-9]{7}$'),
  mfa_required boolean     NOT NULL DEFAULT true,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.board_memberships (
  id         uuid              PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id     uuid              NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  user_id    uuid              NOT NULL REFERENCES auth.users(id) ON DELETE CASCADE,
  role       public.board_role NOT NULL DEFAULT 'observer',
  is_active  boolean           NOT NULL DEFAULT true,
  created_at timestamptz       NOT NULL DEFAULT now(),
  updated_at timestamptz       NOT NULL DEFAULT now(),
  CONSTRAINT board_memberships_org_user_unique UNIQUE (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS public.board_documents (
  id              uuid        PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id          uuid        NOT NULL REFERENCES public.organizations(id) ON DELETE CASCADE,
  title           text        NOT NULL CHECK (char_length(btrim(title)) > 0),
  storage_path    text        NOT NULL CHECK (char_length(btrim(storage_path)) > 0),
  checksum_sha256 text        CHECK (checksum_sha256 IS NULL OR checksum_sha256 ~ '^[a-f0-9]{64}$'),
  classification  text        NOT NULL DEFAULT 'confidential'
                              CHECK (classification IN ('general', 'confidential', 'executive_session')),
  version         integer     NOT NULL DEFAULT 1 CHECK (version >= 1),
  created_by      uuid        NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  updated_by      uuid        NOT NULL REFERENCES auth.users(id) ON DELETE RESTRICT,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.audit_logs (
  id         bigint      GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  org_id     uuid        NOT NULL REFERENCES public.organizations(id) ON DELETE RESTRICT,
  actor_id   uuid,
  actor_aal  text,
  table_name text        NOT NULL,
  record_id  uuid        NOT NULL,
  action     text        NOT NULL CHECK (action IN ('INSERT', 'UPDATE', 'DELETE')),
  old_data   jsonb,
  new_data   jsonb,
  created_at timestamptz NOT NULL DEFAULT now()
);

COMMENT ON TABLE public.audit_logs IS
  'Immutable append-only governance audit trail. Direct client writes, updates, and deletes are prohibited.';

-- -----------------------------------------------------------------------------
-- 3. Indexes (aligned with RLS lookups and governance timelines)
-- -----------------------------------------------------------------------------
CREATE INDEX IF NOT EXISTS idx_board_memberships_user_org_active
  ON public.board_memberships (user_id, org_id)
  WHERE is_active = true;

CREATE INDEX IF NOT EXISTS idx_board_memberships_org_role_active
  ON public.board_memberships (org_id, role)
  WHERE is_active = true;

CREATE INDEX IF NOT EXISTS idx_board_documents_org_created
  ON public.board_documents (org_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_board_documents_org_classification
  ON public.board_documents (org_id, classification);

CREATE INDEX IF NOT EXISTS idx_audit_logs_org_created
  ON public.audit_logs (org_id, created_at DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_record_lookup
  ON public.audit_logs (table_name, record_id, created_at DESC);

-- -----------------------------------------------------------------------------
-- 4. Security & MFA Helper Functions
--    SECURITY DEFINER functions prevent RLS infinite recursion when policies
--    query board_memberships or organizations, while pinning search_path.
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.is_mfa_verified()
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
  SELECT COALESCE((auth.jwt() ->> 'aal') = 'aal2', false);
$$;

CREATE OR REPLACE FUNCTION public.org_requires_mfa(target_org_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT COALESCE(
    (SELECT o.mfa_required FROM public.organizations o WHERE o.id = target_org_id),
    true
  );
$$;

CREATE OR REPLACE FUNCTION public.has_mfa_clearance(target_org_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
  SELECT (NOT public.org_requires_mfa(target_org_id)) OR public.is_mfa_verified();
$$;

CREATE OR REPLACE FUNCTION public.get_org_role(target_org_id uuid)
RETURNS public.board_role
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
  SELECT bm.role
  FROM public.board_memberships bm
  WHERE bm.org_id = target_org_id
    AND bm.user_id = auth.uid()
    AND bm.is_active = true
  LIMIT 1;
$$;

CREATE OR REPLACE FUNCTION public.is_org_member(target_org_id uuid)
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
  SELECT public.get_org_role(target_org_id) IS NOT NULL;
$$;

CREATE OR REPLACE FUNCTION public.has_org_role(
  target_org_id uuid,
  allowed_roles public.board_role[]
)
RETURNS boolean
LANGUAGE sql
STABLE
AS $$
  SELECT public.get_org_role(target_org_id) = ANY(allowed_roles);
$$;

REVOKE ALL ON FUNCTION public.is_mfa_verified() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.org_requires_mfa(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.has_mfa_clearance(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.get_org_role(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.is_org_member(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.has_org_role(uuid, public.board_role[]) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.is_mfa_verified() TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.org_requires_mfa(uuid) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.has_mfa_clearance(uuid) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.get_org_role(uuid) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.is_org_member(uuid) TO authenticated, service_role;
GRANT EXECUTE ON FUNCTION public.has_org_role(uuid, public.board_role[]) TO authenticated, service_role;

-- -----------------------------------------------------------------------------
-- 5. Triggers: updated_at, Audit Immutability, Automatic Document Audit Logging
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  NEW.updated_at := now();
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS trg_organizations_updated_at ON public.organizations;
CREATE TRIGGER trg_organizations_updated_at
  BEFORE UPDATE ON public.organizations
  FOR EACH ROW
  EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_board_memberships_updated_at ON public.board_memberships;
CREATE TRIGGER trg_board_memberships_updated_at
  BEFORE UPDATE ON public.board_memberships
  FOR EACH ROW
  EXECUTE FUNCTION public.set_updated_at();

DROP TRIGGER IF EXISTS trg_board_documents_updated_at ON public.board_documents;
CREATE TRIGGER trg_board_documents_updated_at
  BEFORE UPDATE ON public.board_documents
  FOR EACH ROW
  EXECUTE FUNCTION public.set_updated_at();

-- Hard block on UPDATE / DELETE for audit_logs (even for privileged roles)
CREATE OR REPLACE FUNCTION public.prevent_audit_log_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is append-only; % operations are prohibited', TG_OP
    USING ERRCODE = '42501';
END;
$$;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable ON public.audit_logs;
CREATE TRIGGER trg_audit_logs_immutable
  BEFORE UPDATE OR DELETE ON public.audit_logs
  FOR EACH ROW
  EXECUTE FUNCTION public.prevent_audit_log_mutation();

-- Automatic immutable audit logging for board_documents mutations
CREATE OR REPLACE FUNCTION public.log_board_document_audit()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, auth, pg_temp
AS $$
DECLARE
  v_org_id    uuid;
  v_record_id uuid;
  v_old_data  jsonb;
  v_new_data  jsonb;
BEGIN
  IF TG_OP = 'INSERT' THEN
    v_org_id    := NEW.org_id;
    v_record_id := NEW.id;
    v_old_data  := NULL;
    v_new_data  := to_jsonb(NEW);
  ELSIF TG_OP = 'UPDATE' THEN
    v_org_id    := NEW.org_id;
    v_record_id := NEW.id;
    v_old_data  := to_jsonb(OLD);
    v_new_data  := to_jsonb(NEW);
  ELSIF TG_OP = 'DELETE' THEN
    v_org_id    := OLD.org_id;
    v_record_id := OLD.id;
    v_old_data  := to_jsonb(OLD);
    v_new_data  := NULL;
  END IF;

  INSERT INTO public.audit_logs (
    org_id,
    actor_id,
    actor_aal,
    table_name,
    record_id,
    action,
    old_data,
    new_data
  ) VALUES (
    v_org_id,
    auth.uid(),
    auth.jwt() ->> 'aal',
    TG_TABLE_NAME,
    v_record_id,
    TG_OP,
    v_old_data,
    v_new_data
  );

  RETURN COALESCE(NEW, OLD);
END;
$$;

DROP TRIGGER IF EXISTS trg_board_documents_audit ON public.board_documents;
CREATE TRIGGER trg_board_documents_audit
  AFTER INSERT OR UPDATE OR DELETE ON public.board_documents
  FOR EACH ROW
  EXECUTE FUNCTION public.log_board_document_audit();

-- -----------------------------------------------------------------------------
-- 6. Row-Level Security (RLS) & Least-Privilege Grants
-- -----------------------------------------------------------------------------
ALTER TABLE public.organizations     ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.board_memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.board_documents   ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.audit_logs        ENABLE ROW LEVEL SECURITY;

-- Revoke anonymous access across all tenant governance tables
REVOKE ALL ON public.organizations     FROM anon;
REVOKE ALL ON public.board_memberships FROM anon;
REVOKE ALL ON public.board_documents   FROM anon;
REVOKE ALL ON public.audit_logs        FROM anon;

-- Defense-in-depth: authenticated users may never directly mutate audit_logs
REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON public.audit_logs FROM authenticated;
GRANT SELECT ON public.audit_logs TO authenticated;

GRANT SELECT, UPDATE ON public.organizations TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.board_memberships TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.board_documents TO authenticated;

-- ---- organizations policies ----
DROP POLICY IF EXISTS organizations_select_member ON public.organizations;
CREATE POLICY organizations_select_member
  ON public.organizations
  FOR SELECT
  TO authenticated
  USING (
    public.is_org_member(id)
    AND public.has_mfa_clearance(id)
  );

DROP POLICY IF EXISTS organizations_update_admin ON public.organizations;
CREATE POLICY organizations_update_admin
  ON public.organizations
  FOR UPDATE
  TO authenticated
  USING (
    public.has_org_role(id, ARRAY['admin']::public.board_role[])
    AND public.has_mfa_clearance(id)
  )
  WITH CHECK (
    public.has_org_role(id, ARRAY['admin']::public.board_role[])
    AND public.has_mfa_clearance(id)
  );

-- ---- board_memberships policies ----
DROP POLICY IF EXISTS board_memberships_select_org ON public.board_memberships;
CREATE POLICY board_memberships_select_org
  ON public.board_memberships
  FOR SELECT
  TO authenticated
  USING (
    (user_id = auth.uid() OR public.is_org_member(org_id))
    AND public.has_mfa_clearance(org_id)
  );

DROP POLICY IF EXISTS board_memberships_insert_admin ON public.board_memberships;
CREATE POLICY board_memberships_insert_admin
  ON public.board_memberships
  FOR INSERT
  TO authenticated
  WITH CHECK (
    public.has_org_role(org_id, ARRAY['admin']::public.board_role[])
    AND public.has_mfa_clearance(org_id)
  );

DROP POLICY IF EXISTS board_memberships_update_admin ON public.board_memberships;
CREATE POLICY board_memberships_update_admin
  ON public.board_memberships
  FOR UPDATE
  TO authenticated
  USING (
    public.has_org_role(org_id, ARRAY['admin']::public.board_role[])
    AND public.has_mfa_clearance(org_id)
  )
  WITH CHECK (
    public.has_org_role(org_id, ARRAY['admin']::public.board_role[])
    AND public.has_mfa_clearance(org_id)
  );

DROP POLICY IF EXISTS board_memberships_delete_admin ON public.board_memberships;
CREATE POLICY board_memberships_delete_admin
  ON public.board_memberships
  FOR DELETE
  TO authenticated
  USING (
    public.has_org_role(org_id, ARRAY['admin']::public.board_role[])
    AND public.has_mfa_clearance(org_id)
  );

-- ---- board_documents policies ----
DROP POLICY IF EXISTS board_documents_select_member ON public.board_documents;
CREATE POLICY board_documents_select_member
  ON public.board_documents
  FOR SELECT
  TO authenticated
  USING (
    public.is_org_member(org_id)
    AND public.has_mfa_clearance(org_id)
  );

DROP POLICY IF EXISTS board_documents_insert_writer ON public.board_documents;
CREATE POLICY board_documents_insert_writer
  ON public.board_documents
  FOR INSERT
  TO authenticated
  WITH CHECK (
    public.has_org_role(org_id, ARRAY['admin', 'director']::public.board_role[])
    AND public.has_mfa_clearance(org_id)
    AND created_by = auth.uid()
    AND updated_by = auth.uid()
  );

DROP POLICY IF EXISTS board_documents_update_writer ON public.board_documents;
CREATE POLICY board_documents_update_writer
  ON public.board_documents
  FOR UPDATE
  TO authenticated
  USING (
    public.has_org_role(org_id, ARRAY['admin', 'director']::public.board_role[])
    AND public.has_mfa_clearance(org_id)
  )
  WITH CHECK (
    public.has_org_role(org_id, ARRAY['admin', 'director']::public.board_role[])
    AND public.has_mfa_clearance(org_id)
    AND updated_by = auth.uid()
  );

DROP POLICY IF EXISTS board_documents_delete_admin ON public.board_documents;
CREATE POLICY board_documents_delete_admin
  ON public.board_documents
  FOR DELETE
  TO authenticated
  USING (
    public.has_org_role(org_id, ARRAY['admin']::public.board_role[])
    AND public.has_mfa_clearance(org_id)
  );

-- ---- audit_logs policies ----
DROP POLICY IF EXISTS audit_logs_select_governance ON public.audit_logs;
CREATE POLICY audit_logs_select_governance
  ON public.audit_logs
  FOR SELECT
  TO authenticated
  USING (
    public.has_org_role(org_id, ARRAY['admin', 'director']::public.board_role[])
    AND public.has_mfa_clearance(org_id)
  );

DROP POLICY IF EXISTS audit_logs_deny_insert ON public.audit_logs;
CREATE POLICY audit_logs_deny_insert
  ON public.audit_logs
  FOR INSERT
  TO authenticated
  WITH CHECK (false);

DROP POLICY IF EXISTS audit_logs_deny_update ON public.audit_logs;
CREATE POLICY audit_logs_deny_update
  ON public.audit_logs
  FOR UPDATE
  TO authenticated
  USING (false);

DROP POLICY IF EXISTS audit_logs_deny_delete ON public.audit_logs;
CREATE POLICY audit_logs_deny_delete
  ON public.audit_logs
  FOR DELETE
  TO authenticated
  USING (false);

COMMIT;
