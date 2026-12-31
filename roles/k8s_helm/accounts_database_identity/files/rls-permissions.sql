\set ON_ERROR_STOP on
-- Idempotent RLS permissions fragment for the 12 existing Accounts RLS tables.
-- Requires a separately provisioned, dedicated login without schema CREATE.
-- Full runtime grant reconciliation (including non-RLS tables, sequences, and
-- routines) is performed by runtime-grants.sql.
BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';
SELECT set_config('accounts_identity.runtime_role', :'runtime_role', true);

DO $permissions$
DECLARE
    runtime_role text := current_setting('accounts_identity.runtime_role');
    entry record;
    operation text;
    predicate text;
    policy_name text;
    pol_rec record;
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles r
        WHERE r.rolname = runtime_role AND r.rolcanlogin AND NOT r.rolsuper
          AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolreplication
          AND NOT r.rolbypassrls AND NOT r.rolinherit AND r.rolname <> current_user
          AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid)
          AND NOT has_schema_privilege(r.oid, 'public', 'CREATE')
    ) THEN
        RAISE EXCEPTION 'expected independent NOINHERIT Accounts login without schema CREATE';
    END IF;

    FOR entry IN SELECT * FROM (VALUES
        ('account_lifecycle_events', ARRAY['SELECT', 'INSERT']),
        ('finance_invoices', ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('finance_operation_events', ARRAY['SELECT', 'INSERT']),
        ('finance_operations', ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('finance_payments', ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('finance_refunds', ARRAY['SELECT', 'INSERT']),
        ('mfa_recovery_codes', ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('network_team_members', ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('network_teams', ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('password_recovery_challenges', ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('subscription_lifecycle_states', ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('team_agent_enrollments', ARRAY['SELECT', 'INSERT', 'UPDATE'])
    ) AS required(table_name, operations)
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public' AND c.relname = entry.table_name AND c.relrowsecurity
        ) THEN
            RAISE EXCEPTION 'expected RLS table missing: %', entry.table_name;
        END IF;

        FOREACH operation IN ARRAY entry.operations LOOP
            predicate := CASE operation
                WHEN 'SELECT' THEN 'USING (true)'
                WHEN 'INSERT' THEN 'WITH CHECK (true)'
                WHEN 'UPDATE' THEN 'USING (true) WITH CHECK (true)'
            END;
            policy_name := 'accounts_runtime_' || lower(operation);
            EXECUTE format('GRANT %s ON public.%I TO %I', operation, entry.table_name, runtime_role);

            SELECT permissive, cmd, roles
              INTO pol_rec
              FROM pg_policies
             WHERE schemaname = 'public'
               AND tablename = entry.table_name
               AND policyname = policy_name;

            IF NOT FOUND THEN
                EXECUTE format('CREATE POLICY %I ON public.%I FOR %s TO %I %s',
                               policy_name, entry.table_name,
                               operation, runtime_role, predicate);
            ELSIF pol_rec.permissive <> 'PERMISSIVE'
               OR pol_rec.cmd <> operation
               OR pol_rec.roles <> ARRAY[runtime_role]::name[] THEN
                RAISE EXCEPTION 'existing RLS policy % on public.% drifted', policy_name, entry.table_name;
            END IF;
        END LOOP;
    END LOOP;
END
$permissions$;
COMMIT;
