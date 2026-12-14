-- SENTINEL 0007: tenant isolation for operational data.
-- Apply as the owner of the private sentinel schema during a reviewed migration.
-- Do not run from application startup using the restricted sentinel_app role.
-- This script is repository source only in this phase; it is not executed here.

BEGIN;

DO $rls$
DECLARE
    app_table text;
    policy_record record;
    app_tables text[] := ARRAY[
        'assets',
        'assessments',
        'assessment_jobs',
        'remediation_tasks',
        'audit_events',
        'tenant_memberships',
        'company_profiles',
        'company_domain_challenges'
    ];
BEGIN
    FOREACH app_table IN ARRAY app_tables LOOP
        IF to_regclass(format('%I.%I', 'sentinel', app_table)) IS NULL THEN
            RAISE EXCEPTION 'Required SENTINEL table sentinel.% is missing', app_table;
        END IF;

        -- Remove every old policy. PostgreSQL combines permissive policies with
        -- OR, so leaving one USING(true) policy would defeat the new boundary.
        FOR policy_record IN
            SELECT policyname
              FROM pg_policies
             WHERE schemaname = 'sentinel'
               AND tablename = app_table
        LOOP
            EXECUTE format(
                'DROP POLICY %I ON %I.%I',
                policy_record.policyname,
                'sentinel',
                app_table
            );
        END LOOP;

        EXECUTE format(
            'ALTER TABLE %I.%I ENABLE ROW LEVEL SECURITY',
            'sentinel',
            app_table
        );
        EXECUTE format(
            'ALTER TABLE %I.%I FORCE ROW LEVEL SECURITY',
            'sentinel',
            app_table
        );
        EXECUTE format(
            'CREATE POLICY sentinel_tenant_access ON %I.%I AS PERMISSIVE FOR ALL TO PUBLIC
             USING (tenant_id = NULLIF(current_setting(''app.current_tenant'', true), ''''))
             WITH CHECK (tenant_id = NULLIF(current_setting(''app.current_tenant'', true), ''''))',
            'sentinel',
            app_table
        );
        EXECUTE format(
            'CREATE POLICY sentinel_tenant_guard ON %I.%I AS RESTRICTIVE FOR ALL TO PUBLIC
             USING (tenant_id = NULLIF(current_setting(''app.current_tenant'', true), ''''))
             WITH CHECK (tenant_id = NULLIF(current_setting(''app.current_tenant'', true), ''''))',
            'sentinel',
            app_table
        );
    END LOOP;

    -- API-key hash lookup must work before the tenant can be resolved. Keep this
    -- table private through schema/table grants, but do not put RLS in that path.
    IF to_regclass('sentinel.api_credentials') IS NOT NULL THEN
        FOR policy_record IN
            SELECT policyname
              FROM pg_policies
             WHERE schemaname = 'sentinel'
               AND tablename = 'api_credentials'
        LOOP
            EXECUTE format(
                'DROP POLICY %I ON %I.%I',
                policy_record.policyname,
                'sentinel',
                'api_credentials'
            );
        END LOOP;
        ALTER TABLE sentinel.api_credentials NO FORCE ROW LEVEL SECURITY;
        ALTER TABLE sentinel.api_credentials DISABLE ROW LEVEL SECURITY;
    END IF;
END
$rls$;

COMMIT;
