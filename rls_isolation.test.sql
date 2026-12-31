-- =============================================================================
-- Test Suite: tests/rls_isolation.test.sql
-- Framework:  pgTAP (executed via `supabase test db`)
-- Verifies:
--   (a) Cross-tenant isolation: Org A director cannot read/write Org B documents
--   (b) Role enforcement: observer is strictly read-only on board_documents
--   (c) MFA enforcement: aal1 sessions are blocked when org.mfa_required = true
--   (d) Audit immutability: audit_logs cannot be updated/deleted even by admins
--       or privileged roles
--   (e) Automatic audit trail: every document INSERT/UPDATE emits an audit_logs row
-- =============================================================================

BEGIN;

SELECT plan(16);

-- -----------------------------------------------------------------------------
-- Helper: simulate an authenticated Supabase JWT session (uid + aal)
-- -----------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION pg_temp.act_as(p_user_id uuid, p_aal text DEFAULT 'aal2')
RETURNS void
LANGUAGE plpgsql
AS $$
BEGIN
  PERFORM set_config(
    'request.jwt.claims',
    json_build_object(
      'sub',  p_user_id::text,
      'role', 'authenticated',
      'aal',  p_aal
    )::text,
    true
  );
  EXECUTE 'SET LOCAL ROLE authenticated';
END;
$$;

-- -----------------------------------------------------------------------------
-- Seed Fixtures (runs as privileged test owner before switching roles)
-- -----------------------------------------------------------------------------
DO $$
DECLARE
  v_org_a          constant uuid := '11111111-1111-1111-1111-111111111111';
  v_org_b          constant uuid := '22222222-2222-2222-2222-222222222222';
  v_org_a_admin    constant uuid := 'aaaa0001-0000-0000-0000-000000000001';
  v_org_a_director constant uuid := 'aaaa0002-0000-0000-0000-000000000002';
  v_org_a_observer constant uuid := 'aaaa0003-0000-0000-0000-000000000003';
  v_org_b_director constant uuid := 'bbbb0001-0000-0000-0000-000000000001';
  v_org_b_doc      constant uuid := 'dddd0002-0000-0000-0000-000000000002';
BEGIN
  INSERT INTO auth.users (id, aud, role, email, encrypted_password, email_confirmed_at, created_at, updated_at)
  VALUES
    (v_org_a_admin,    'authenticated', 'authenticated', 'admin@org-a.org',    'hashed', now(), now(), now()),
    (v_org_a_director, 'authenticated', 'authenticated', 'director@org-a.org', 'hashed', now(), now(), now()),
    (v_org_a_observer, 'authenticated', 'authenticated', 'observer@org-a.org', 'hashed', now(), now(), now()),
    (v_org_b_director, 'authenticated', 'authenticated', 'director@org-b.org', 'hashed', now(), now(), now())
  ON CONFLICT (id) DO NOTHING;

  INSERT INTO public.organizations (id, name, slug, ein, mfa_required)
  VALUES
    (v_org_a, 'Akademeia Foundation', 'akademeia-foundation', '12-3456789', true),
    (v_org_b, 'Civic Arts Trust',     'civic-arts-trust',     '98-7654321', true);

  INSERT INTO public.board_memberships (org_id, user_id, role, is_active)
  VALUES
    (v_org_a, v_org_a_admin,    'admin',    true),
    (v_org_a, v_org_a_director, 'director', true),
    (v_org_a, v_org_a_observer, 'observer', true),
    (v_org_b, v_org_b_director, 'director', true);

  INSERT INTO public.board_documents (id, org_id, title, storage_path, classification, created_by, updated_by)
  VALUES (
    v_org_b_doc,
    v_org_b,
    'Org B Confidential Budget 2027',
    'org-b/budget-2027.pdf',
    'executive_session',
    v_org_b_director,
    v_org_b_director
  );
END;
$$;

-- =============================================================================
-- (a) Cross-Tenant Isolation: Org A Director vs. Org B Documents
-- =============================================================================
SELECT pg_temp.act_as('aaaa0002-0000-0000-0000-000000000002', 'aal2');

-- Test 1: Org A director (aal2) can insert a document in Org A
SELECT lives_ok(
  $$
    INSERT INTO public.board_documents (id, org_id, title, storage_path, classification, created_by, updated_by)
    VALUES (
      'dddd0001-0000-0000-0000-000000000001',
      '11111111-1111-1111-1111-111111111111',
      'Org A Q1 Board Packet',
      'org-a/q1-board-packet.pdf',
      'confidential',
      'aaaa0002-0000-0000-0000-000000000002',
      'aaaa0002-0000-0000-0000-000000000002'
    );
  $$,
  '1. Org A director (aal2) can insert a document in Org A'
);

-- Test 2: Org A director sees only Org A documents
SELECT is(
  (SELECT count(*)::int FROM public.board_documents),
  1,
  '2. Org A director sees exactly 1 document across the table (Org A only)'
);

-- Test 3: Org A director cannot read Org B documents
SELECT is(
  (SELECT count(*)::int FROM public.board_documents WHERE org_id = '22222222-2222-2222-2222-222222222222'),
  0,
  '3. Org A director cannot read Org B documents'
);

-- Test 4: Org A director cannot insert a document into Org B
SELECT throws_ok(
  $$
    INSERT INTO public.board_documents (org_id, title, storage_path, created_by, updated_by)
    VALUES (
      '22222222-2222-2222-2222-222222222222',
      'Cross-Tenant Tamper Attempt',
      'org-b/tamper.pdf',
      'aaaa0002-0000-0000-0000-000000000002',
      'aaaa0002-0000-0000-0000-000000000002'
    );
  $$,
  '42501',
  NULL,
  '4. Org A director cannot insert a document into Org B (RLS violation)'
);

-- Test 5: Org A director UPDATE against Org B document affects 0 rows
UPDATE public.board_documents
SET title = 'Hacked Org B Budget',
    updated_by = 'aaaa0002-0000-0000-0000-000000000002'
WHERE id = 'dddd0002-0000-0000-0000-000000000002';

RESET ROLE;
SELECT is(
  (SELECT title FROM public.board_documents WHERE id = 'dddd0002-0000-0000-0000-000000000002'),
  'Org B Confidential Budget 2027',
  '5. Org A director cannot modify Org B documents'
);

-- =============================================================================
-- (b) Role Enforcement: Observer is Strictly Read-Only
-- =============================================================================
SELECT pg_temp.act_as('aaaa0003-0000-0000-0000-000000000003', 'aal2');

-- Test 6: Org A observer (aal2) can read Org A documents
SELECT is(
  (SELECT count(*)::int FROM public.board_documents WHERE org_id = '11111111-1111-1111-1111-111111111111'),
  1,
  '6. Org A observer (aal2) can read Org A documents'
);

-- Test 7: Org A observer cannot insert a document
SELECT throws_ok(
  $$
    INSERT INTO public.board_documents (org_id, title, storage_path, created_by, updated_by)
    VALUES (
      '11111111-1111-1111-1111-111111111111',
      'Observer Unauthorized Draft',
      'org-a/observer-draft.pdf',
      'aaaa0003-0000-0000-0000-000000000003',
      'aaaa0003-0000-0000-0000-000000000003'
    );
  $$,
  '42501',
  NULL,
  '7. Org A observer cannot insert documents in Org A'
);

-- Test 8: Org A observer cannot update an existing document
UPDATE public.board_documents
SET title = 'Observer Modified Title',
    updated_by = 'aaaa0003-0000-0000-0000-000000000003'
WHERE id = 'dddd0001-0000-0000-0000-000000000001';

RESET ROLE;
SELECT is(
  (SELECT title FROM public.board_documents WHERE id = 'dddd0001-0000-0000-0000-000000000001'),
  'Org A Q1 Board Packet',
  '8. Org A observer cannot update Org A documents'
);

-- =============================================================================
-- (c) MFA Enforcement: aal1 Blocked When org.mfa_required = true
-- =============================================================================
SELECT pg_temp.act_as('aaaa0002-0000-0000-0000-000000000002', 'aal1');

-- Test 9: Org A director with only aal1 cannot read Org A documents
SELECT is(
  (SELECT count(*)::int FROM public.board_documents),
  0,
  '9. Org A director without MFA (aal1) cannot read Org A documents'
);

-- Test 10: Org A director with only aal1 cannot insert Org A documents
SELECT throws_ok(
  $$
    INSERT INTO public.board_documents (org_id, title, storage_path, created_by, updated_by)
    VALUES (
      '11111111-1111-1111-1111-111111111111',
      'No-MFA Upload Attempt',
      'org-a/no-mfa.pdf',
      'aaaa0002-0000-0000-0000-000000000002',
      'aaaa0002-0000-0000-0000-000000000002'
    );
  $$,
  '42501',
  NULL,
  '10. Org A director without MFA (aal1) cannot insert Org A documents'
);

-- =============================================================================
-- (d) Automatic Audit Logging on INSERT & UPDATE
-- =============================================================================
SELECT pg_temp.act_as('aaaa0002-0000-0000-0000-000000000002', 'aal2');

-- Test 11: Org A director (aal2) can update their Org A document
SELECT lives_ok(
  $$
    UPDATE public.board_documents
    SET title = 'Org A Q1 Board Packet (Final)',
        version = 2,
        updated_by = 'aaaa0002-0000-0000-0000-000000000002'
    WHERE id = 'dddd0001-0000-0000-0000-000000000001';
  $$,
  '11. Org A director (aal2) can update Org A document'
);

-- Test 12: Document INSERT automatically emitted an immutable audit log entry
SELECT is(
  (
    SELECT count(*)::int
    FROM public.audit_logs
    WHERE org_id = '11111111-1111-1111-1111-111111111111'
      AND table_name = 'board_documents'
      AND record_id = 'dddd0001-0000-0000-0000-000000000001'
      AND action = 'INSERT'
      AND actor_id = 'aaaa0002-0000-0000-0000-000000000002'
      AND actor_aal = 'aal2'
      AND new_data ->> 'title' = 'Org A Q1 Board Packet'
  ),
  1,
  '12. Document INSERT automatically emits an audit_logs entry with actor_id and aal2'
);

-- Test 13: Document UPDATE automatically emitted an audit log entry with old & new data
SELECT is(
  (
    SELECT count(*)::int
    FROM public.audit_logs
    WHERE org_id = '11111111-1111-1111-1111-111111111111'
      AND table_name = 'board_documents'
      AND record_id = 'dddd0001-0000-0000-0000-000000000001'
      AND action = 'UPDATE'
      AND actor_id = 'aaaa0002-0000-0000-0000-000000000002'
      AND old_data ->> 'title' = 'Org A Q1 Board Packet'
      AND new_data ->> 'title' = 'Org A Q1 Board Packet (Final)'
  ),
  1,
  '13. Document UPDATE automatically emits an audit_logs entry capturing old_data and new_data'
);

-- =============================================================================
-- (e) Audit Log Immutability: Blocked for Org Admins & Privileged Roles
-- =============================================================================
SELECT pg_temp.act_as('aaaa0001-0000-0000-0000-000000000001', 'aal2');

-- Test 14: Org A admin cannot UPDATE audit_logs
SELECT throws_ok(
  $$
    UPDATE public.audit_logs
    SET action = 'DELETE'
    WHERE record_id = 'dddd0001-0000-0000-0000-000000000001';
  $$,
  '42501',
  NULL,
  '14. Org A admin cannot UPDATE audit_logs'
);

-- Test 15: Org A admin cannot DELETE from audit_logs
SELECT throws_ok(
  $$
    DELETE FROM public.audit_logs
    WHERE record_id = 'dddd0001-0000-0000-0000-000000000001';
  $$,
  '42501',
  NULL,
  '15. Org A admin cannot DELETE from audit_logs'
);

-- Test 16: Even privileged table owner is blocked by trigger from deleting audit_logs
RESET ROLE;
SELECT throws_ok(
  $$
    DELETE FROM public.audit_logs
    WHERE record_id = 'dddd0001-0000-0000-0000-000000000001';
  $$,
  '42501',
  'audit_logs is append-only; DELETE operations are prohibited',
  '16. Immutability trigger blocks DELETE on audit_logs even for privileged roles'
);

SELECT * FROM finish();

ROLLBACK;
