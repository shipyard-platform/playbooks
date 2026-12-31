\set ON_ERROR_STOP on
-- Idempotent, fail-closed complete minimal-privilege grant matrix for the
-- dedicated Accounts runtime login (derived directly from Accounts runtime
-- source: cmd/accountsvc, api, internal/{store,service,tasksession,model,auth,
-- agentserver,xrayconfig}, excluding migrate and tests).
--
-- Required psql variables (-v):
--   system_identifier          verified pg_control_system().system_identifier
--   database_oid               verified pg_database.oid for current_database()
--   expected_migration_version verified single clean version in public.schema_migrations
--   runtime_role               dedicated non-owner Accounts login (e.g. accounts_runtime)

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';

SELECT set_config('accounts_identity.system_identifier', :'system_identifier', true);
SELECT set_config('accounts_identity.database_oid', :'database_oid', true);
SELECT set_config('accounts_identity.expected_migration_version', :'expected_migration_version', true);
SELECT set_config('accounts_identity.runtime_role', :'runtime_role', true);

DO $grants$
DECLARE
    expected_sysid text := COALESCE(NULLIF(current_setting('accounts_identity.system_identifier', true), ''), '');
    expected_dboid text := COALESCE(NULLIF(current_setting('accounts_identity.database_oid', true), ''), '');
    expected_ver   text := COALESCE(NULLIF(current_setting('accounts_identity.expected_migration_version', true), ''), '');
    runtime_role   text := COALESCE(NULLIF(current_setting('accounts_identity.runtime_role', true), ''), '');
    actual_sysid   text;
    actual_dboid   text;
    db_name        text := current_database();
    rel_rec        record;
    entry          record;
    operation      text;
    predicate      text;
    policy_name    text;
    pol_rec        record;
    seq_name       text;
    fn_sig         text;
    required_sequences text[] := ARRAY[
        'finance_operation_events_id_seq',
        'referral_campaign_revisions_revision_seq',
        'sandbox_bindings_id_seq'
    ];
    required_routines text[] := ARRAY[
        'public.expire_account_monthly_usage_reset(uuid, boolean)',
        'public.bump_version()',
        'public.keep_operator_proxy_pause()',
        'public.reject_account_lifecycle_event_mutation()',
        'public.reject_finance_fact_mutation()',
        'public.reject_referral_campaign_mutation()',
        'public.set_updated_at()',
        'public.snapshot_referral_campaign()',
        'public.validate_finance_invoice_subscription()'
    ];
    optional_trigger_routines text[] := ARRAY[
        'public.guard_pending_account_credentials()',
        'public.guard_pending_account_deletion()',
        'public.reject_user_hard_delete()'
    ];
BEGIN
    -- 1. Bind exact PostgreSQL cluster and database identity.
    SELECT system_identifier::text INTO actual_sysid FROM pg_control_system();
    SELECT oid::text INTO actual_dboid FROM pg_database WHERE datname = db_name;
    IF expected_sysid = '' OR expected_dboid = ''
       OR expected_sysid IS DISTINCT FROM actual_sysid
       OR expected_dboid IS DISTINCT FROM actual_dboid THEN
        RAISE EXCEPTION 'database identity mismatch: expected (%, %), actual (%, %)',
            expected_sysid, expected_dboid, actual_sysid, actual_dboid;
    END IF;

    -- 2. Verify clean, single-row schema_migrations checkpoint.
    IF expected_ver = ''
       OR to_regclass('public.schema_migrations') IS NULL
       OR (SELECT count(*) FROM public.schema_migrations) <> 1
       OR EXISTS (
           SELECT 1 FROM public.schema_migrations
           WHERE dirty OR version::text <> expected_ver
       ) THEN
        RAISE EXCEPTION 'schema_migrations checkpoint is missing, dirty, or differs from expected version %', expected_ver;
    END IF;

    -- 3. Verify runtime_role is an independent, non-elevated, NOINHERIT login without schema CREATE.
    IF NOT EXISTS (
        SELECT 1 FROM pg_roles r
        WHERE r.rolname = runtime_role
          AND r.rolcanlogin
          AND NOT r.rolsuper
          AND NOT r.rolcreatedb
          AND NOT r.rolcreaterole
          AND NOT r.rolreplication
          AND NOT r.rolbypassrls
          AND NOT r.rolinherit
          AND r.rolname <> current_user
          AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid)
          AND NOT has_schema_privilege(r.oid, 'public', 'CREATE')
    ) THEN
        RAISE EXCEPTION 'expected independent NOINHERIT Accounts login % without elevated flags, memberships, or schema CREATE', runtime_role;
    END IF;

    -- 4. Explicit base DB/schema grants.
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', db_name, runtime_role);
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', runtime_role);

    -- 5. Converge grants cleanly: revoke all public table/sequence privileges from runtime_role
    --    first (preserving public.mfa_reset_requests if already created by Stage 4 repair).
    FOR rel_rec IN
        SELECT c.relname
        FROM pg_class c
        JOIN pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'public'
          AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
          AND c.relname <> 'mfa_reset_requests'
        ORDER BY c.relname
    LOOP
        EXECUTE format('REVOKE ALL ON TABLE public.%I FROM %I', rel_rec.relname, runtime_role);
    END LOOP;
    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %I', runtime_role);

    -- 6. Apply exact minimal DML grants for all 55 verified non-RLS runtime tables.
    --    Explicitly excludes schema_migrations, accounts_controlled_migration_history,
    --    unused overlay_*, unused rbac_*, billing_source_sync_state, and unused core_v1_* tables.
    FOR entry IN SELECT * FROM (VALUES
        ('account_billing_profiles',           ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('account_policy_snapshots',           ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('account_quota_states',               ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('admin_settings',                     ARRAY['SELECT', 'INSERT', 'DELETE']),
        ('agents',                             ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']),
        ('audit_logs',                         ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('billing_ledger',                     ARRAY['SELECT', 'INSERT']),
        ('billing_plans',                      ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']),
        ('bridge_credentials',                 ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('core_entitlement_decisions',         ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('core_idempotency_keys',              ARRAY['SELECT', 'INSERT']),
        ('core_usage_events',                  ARRAY['INSERT']),
        ('email_blacklist',                    ARRAY['SELECT', 'INSERT', 'DELETE']),
        ('email_campaigns',                    ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('email_deliveries',                   ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('email_management_settings',          ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('email_onboarding_steps',             ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('email_preference_events',            ARRAY['INSERT']),
        ('email_preference_tokens',            ARRAY['SELECT', 'INSERT']),
        ('email_preferences',                  ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('email_recipient_leases',             ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']),
        ('email_suppressions',                 ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('homepage_video_settings',            ARRAY['SELECT', 'INSERT', 'DELETE']),
        ('identities',                         ARRAY['SELECT', 'INSERT']),
        ('node_health_snapshots',              ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('oauth_exchange_codes',               ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']),
        ('referral_campaign_revisions',        ARRAY['SELECT', 'INSERT']),
        ('referral_codes',                     ARRAY['SELECT', 'INSERT']),
        ('referral_payment_risks',             ARRAY['SELECT', 'INSERT']),
        ('referral_reward_campaign_snapshots', ARRAY['SELECT', 'INSERT']),
        ('referral_reward_events',             ARRAY['SELECT', 'INSERT']),
        ('referral_rewards',                   ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('referral_settlement_items',          ARRAY['SELECT', 'INSERT']),
        ('referral_settlements',               ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('referral_verified_invoices',         ARRAY['SELECT', 'INSERT']),
        ('referrals',                          ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('sandbox_bindings',                   ARRAY['SELECT', 'INSERT', 'DELETE']),
        ('sandbox_trials',                     ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('scheduler_decisions',                ARRAY['SELECT', 'INSERT']),
        ('sessions',                           ARRAY['SELECT', 'INSERT', 'UPDATE', 'DELETE']),
        ('stripe_webhook_events',              ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('subscription_extension_ledger',      ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('subscription_records',               ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('subscriptions',                      ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('task_namespaces',                    ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('task_runs',                          ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('task_session_events',                ARRAY['SELECT', 'INSERT']),
        ('task_sessions',                      ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('tenant_domains',                     ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('tenant_memberships',                 ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('tenants',                            ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('traffic_minute_buckets',             ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('traffic_stat_checkpoints',           ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('users',                              ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('xworkmate_profiles',                 ARRAY['SELECT', 'INSERT', 'UPDATE'])
    ) AS non_rls(table_name, operations)
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
              AND c.relname = entry.table_name
              AND c.relkind IN ('r', 'p')
              AND NOT c.relrowsecurity
        ) THEN
            RAISE EXCEPTION 'expected non-RLS runtime table missing or has unexpected RLS: public.%', entry.table_name;
        END IF;

        FOREACH operation IN ARRAY entry.operations LOOP
            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', operation, entry.table_name, runtime_role);
        END LOOP;
    END LOOP;

    -- 7. Apply statement-specific grants and idempotent permissive RLS policies on all 12 existing RLS tables.
    FOR entry IN SELECT * FROM (VALUES
        ('account_lifecycle_events',     ARRAY['SELECT', 'INSERT']),
        ('finance_invoices',             ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('finance_operation_events',     ARRAY['SELECT', 'INSERT']),
        ('finance_operations',           ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('finance_payments',             ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('finance_refunds',              ARRAY['SELECT', 'INSERT']),
        ('mfa_recovery_codes',           ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('network_team_members',         ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('network_teams',                ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('password_recovery_challenges', ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('subscription_lifecycle_states',ARRAY['SELECT', 'INSERT', 'UPDATE']),
        ('team_agent_enrollments',       ARRAY['SELECT', 'INSERT', 'UPDATE'])
    ) AS rls_required(table_name, operations)
    LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
              AND c.relname = entry.table_name
              AND c.relkind IN ('r', 'p')
              AND c.relrowsecurity
        ) THEN
            RAISE EXCEPTION 'expected RLS table missing or RLS disabled: public.%', entry.table_name;
        END IF;

        FOREACH operation IN ARRAY entry.operations LOOP
            predicate := CASE operation
                WHEN 'SELECT' THEN 'USING (true)'
                WHEN 'INSERT' THEN 'WITH CHECK (true)'
                WHEN 'UPDATE' THEN 'USING (true) WITH CHECK (true)'
            END;
            policy_name := 'accounts_runtime_' || lower(operation);

            EXECUTE format('GRANT %s ON TABLE public.%I TO %I', operation, entry.table_name, runtime_role);

            SELECT permissive, cmd, roles
              INTO pol_rec
              FROM pg_policies
             WHERE schemaname = 'public'
               AND tablename = entry.table_name
               AND policyname = policy_name;

            IF NOT FOUND THEN
                EXECUTE format(
                    'CREATE POLICY %I ON public.%I FOR %s TO %I %s',
                    policy_name, entry.table_name, operation, runtime_role, predicate
                );
            ELSE
                IF pol_rec.permissive <> 'PERMISSIVE'
                   OR pol_rec.cmd <> operation
                   OR pol_rec.roles <> ARRAY[runtime_role]::name[] THEN
                    RAISE EXCEPTION 'existing RLS policy % on public.% drifted from expected (% / % / %)',
                        policy_name, entry.table_name, 'PERMISSIVE', operation, runtime_role;
                END IF;
            END IF;
        END LOOP;
    END LOOP;

    -- 8. Grant USAGE, SELECT on all 3 required sequences.
    FOREACH seq_name IN ARRAY required_sequences LOOP
        IF NOT EXISTS (
            SELECT 1 FROM pg_class c
            JOIN pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'public'
              AND c.relname = seq_name
              AND c.relkind = 'S'
        ) THEN
            RAISE EXCEPTION 'expected runtime sequence missing: public.%', seq_name;
        END IF;
        EXECUTE format('GRANT USAGE, SELECT ON SEQUENCE public.%I TO %I', seq_name, runtime_role);
    END LOOP;

    -- 9. Grant EXECUTE on required runtime & DML trigger functions; revoke PUBLIC EXECUTE on writable function.
    FOREACH fn_sig IN ARRAY required_routines LOOP
        IF to_regprocedure(fn_sig) IS NULL THEN
            RAISE EXCEPTION 'expected runtime function missing: %', fn_sig;
        END IF;
        EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', fn_sig, runtime_role);
    END LOOP;
    FOREACH fn_sig IN ARRAY optional_trigger_routines LOOP
        IF to_regprocedure(fn_sig) IS NOT NULL THEN
            EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO %I', fn_sig, runtime_role);
        END IF;
    END LOOP;
    REVOKE EXECUTE ON FUNCTION public.expire_account_monthly_usage_reset(uuid, boolean) FROM PUBLIC;

    -- 10. Atomic post-condition checks: ensure excluded migration tables are never granted.
    IF has_table_privilege(runtime_role, 'public.schema_migrations', 'SELECT')
       OR has_table_privilege(runtime_role, 'public.schema_migrations', 'INSERT')
       OR has_table_privilege(runtime_role, 'public.schema_migrations', 'UPDATE')
       OR has_table_privilege(runtime_role, 'public.schema_migrations', 'DELETE') THEN
        RAISE EXCEPTION 'runtime role % must not hold any privilege on public.schema_migrations', runtime_role;
    END IF;
    IF to_regclass('public.accounts_controlled_migration_history') IS NOT NULL AND (
        has_table_privilege(runtime_role, 'public.accounts_controlled_migration_history', 'SELECT')
        OR has_table_privilege(runtime_role, 'public.accounts_controlled_migration_history', 'INSERT')
        OR has_table_privilege(runtime_role, 'public.accounts_controlled_migration_history', 'UPDATE')
        OR has_table_privilege(runtime_role, 'public.accounts_controlled_migration_history', 'DELETE')
    ) THEN
        RAISE EXCEPTION 'runtime role % must not hold any privilege on public.accounts_controlled_migration_history', runtime_role;
    END IF;
END
$grants$;

COMMIT;
