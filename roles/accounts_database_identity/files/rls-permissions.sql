\set ON_ERROR_STOP on
-- Staging fragment. Requires a separately provisioned, dedicated login.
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
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles r
        WHERE r.rolname = runtime_role AND r.rolcanlogin AND NOT r.rolsuper
          AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolreplication
          AND NOT r.rolbypassrls AND r.rolname <> current_user
          AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid)
          AND NOT has_schema_privilege(r.oid, 'public', 'CREATE')
    ) THEN
        RAISE EXCEPTION 'expected independent Accounts login without schema CREATE';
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
            EXECUTE format('GRANT %s ON public.%I TO %I', operation, entry.table_name, runtime_role);
            EXECUTE format('CREATE POLICY %I ON public.%I FOR %s TO %I %s',
                           'accounts_runtime_' || lower(operation), entry.table_name,
                           operation, runtime_role, predicate);
        END LOOP;
    END LOOP;
END
$permissions$;
COMMIT;
