\set ON_ERROR_STOP on
-- Idempotent, fail-closed Accounts runtime + auditor identity reconciliation
-- and PUBLIC schema/database hardening.
--
-- Required psql variables (-v):
--   system_identifier          verified pg_control_system().system_identifier
--   database_oid               verified pg_database.oid for current_database()
--   expected_migration_version verified single clean version in public.schema_migrations
--   runtime_role               dedicated non-owner Accounts login (e.g. accounts_runtime)
--   auditor_role               dedicated read-only audit login (e.g. auditor)
--
-- Optional psql variables:
--   revoke_public_temp         'true' (default) | 'false'
--   create_auditor_if_missing  'false' (default) | 'true' (isolated fixtures only)
--
-- Credentials MUST NOT be passed via CLI -v arguments. Supply them via:
--   env ACCOUNTS_DB_RUNTIME_PASSWORD (and optionally ACCOUNTS_DB_AUDITOR_PASSWORD)
--   or stdin-only base64 psql variables runtime_password_b64 / auditor_password_b64.

\if :{?revoke_public_temp}
\else
\set revoke_public_temp 'true'
\endif

\if :{?create_auditor_if_missing}
\else
\set create_auditor_if_missing 'false'
\endif

\if :{?runtime_password_b64}
\else
\set runtime_password_b64 ''
\endif

\if :{?auditor_password_b64}
\else
\set auditor_password_b64 ''
\endif

\if :{?runtime_password}
\else
\set runtime_password ''
\getenv runtime_password ACCOUNTS_DB_RUNTIME_PASSWORD
\endif

\if :{?auditor_password}
\else
\set auditor_password ''
\getenv auditor_password ACCOUNTS_DB_AUDITOR_PASSWORD
\endif

BEGIN;
SET LOCAL lock_timeout = '5s';
SET LOCAL statement_timeout = '30s';

-- Silence server statement logging before binding secret settings when executed as superuser.
DO $quiet$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = current_user AND rolsuper) THEN
        EXECUTE 'SET LOCAL log_statement = ''none''';
        EXECUTE 'SET LOCAL log_min_duration_statement = -1';
    END IF;
END
$quiet$;

SELECT set_config('accounts_identity.system_identifier', :'system_identifier', true);
SELECT set_config('accounts_identity.database_oid', :'database_oid', true);
SELECT set_config('accounts_identity.expected_migration_version', :'expected_migration_version', true);
SELECT set_config('accounts_identity.runtime_role', :'runtime_role', true);
SELECT set_config('accounts_identity.auditor_role', :'auditor_role', true);
SELECT set_config('accounts_identity.revoke_public_temp', :'revoke_public_temp', true);
SELECT set_config('accounts_identity.create_auditor_if_missing', :'create_auditor_if_missing', true);
SELECT set_config('accounts_identity.runtime_password', :'runtime_password', true) IS NOT NULL AS runtime_password_bound;
SELECT set_config('accounts_identity.runtime_password_b64', :'runtime_password_b64', true) IS NOT NULL AS runtime_password_b64_bound;
SELECT set_config('accounts_identity.auditor_password', :'auditor_password', true) IS NOT NULL AS auditor_password_bound;
SELECT set_config('accounts_identity.auditor_password_b64', :'auditor_password_b64', true) IS NOT NULL AS auditor_password_b64_bound;

DO $reconcile$
DECLARE
    expected_sysid text := COALESCE(NULLIF(current_setting('accounts_identity.system_identifier', true), ''), '');
    expected_dboid text := COALESCE(NULLIF(current_setting('accounts_identity.database_oid', true), ''), '');
    expected_ver   text := COALESCE(NULLIF(current_setting('accounts_identity.expected_migration_version', true), ''), '');
    runtime_role   text := COALESCE(NULLIF(current_setting('accounts_identity.runtime_role', true), ''), '');
    auditor_role   text := COALESCE(NULLIF(current_setting('accounts_identity.auditor_role', true), ''), '');
    revoke_temp    boolean := lower(COALESCE(current_setting('accounts_identity.revoke_public_temp', true), 'true')) = 'true';
    create_auditor boolean := lower(COALESCE(current_setting('accounts_identity.create_auditor_if_missing', true), 'false')) = 'true';
    runtime_pw     text := COALESCE(current_setting('accounts_identity.runtime_password', true), '');
    runtime_pw_b64 text := COALESCE(current_setting('accounts_identity.runtime_password_b64', true), '');
    auditor_pw     text := COALESCE(current_setting('accounts_identity.auditor_password', true), '');
    auditor_pw_b64 text := COALESCE(current_setting('accounts_identity.auditor_password_b64', true), '');
    actual_sysid   text;
    actual_dboid   text;
    db_name        text := current_database();
    r_rec          record;
    a_rec          record;
    forbidden_mem  text;
    secdef_fn      text;
    write_rel      text;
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

    -- 3. Validate role identifiers and separation from executing admin identity.
    IF runtime_role !~ '^[a-z][a-z0-9_]{0,62}$'
       OR auditor_role !~ '^[a-z][a-z0-9_]{0,62}$'
       OR runtime_role = auditor_role
       OR runtime_role = current_user
       OR auditor_role = current_user
       OR runtime_role IN ('postgres', 'root', 'public')
       OR auditor_role IN ('postgres', 'root', 'public') THEN
        RAISE EXCEPTION 'invalid or colliding runtime/auditor role identifiers';
    END IF;

    -- Decode optional stdin-only base64 passwords (never logged).
    IF runtime_pw = '' AND runtime_pw_b64 <> '' THEN
        runtime_pw := convert_from(decode(runtime_pw_b64, 'base64'), 'UTF8');
    END IF;
    IF auditor_pw = '' AND auditor_pw_b64 <> '' THEN
        auditor_pw := convert_from(decode(auditor_pw_b64, 'base64'), 'UTF8');
    END IF;

    -- 4. Create or reconcile dedicated Accounts runtime role (fail-closed on elevated flags or memberships).
    SELECT oid, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolinherit
      INTO r_rec
      FROM pg_roles
     WHERE rolname = runtime_role;

    IF NOT FOUND THEN
        IF length(runtime_pw) < 16 OR position(chr(10) in runtime_pw) > 0 OR position(chr(13) in runtime_pw) > 0 THEN
            RAISE EXCEPTION 'creating runtime role % requires a non-empty password of at least 16 characters', runtime_role;
        END IF;
        EXECUTE format(
            'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD %L',
            runtime_role, runtime_pw
        );
    ELSE
        IF NOT r_rec.rolcanlogin
           OR r_rec.rolsuper OR r_rec.rolcreatedb OR r_rec.rolcreaterole
           OR r_rec.rolreplication OR r_rec.rolbypassrls THEN
            RAISE EXCEPTION 'refusing to adopt existing elevated or non-login runtime role %', runtime_role;
        END IF;
        IF EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r_rec.oid) THEN
            RAISE EXCEPTION 'refusing to adopt runtime role % with existing role memberships', runtime_role;
        END IF;
        IF runtime_pw <> '' THEN
            IF length(runtime_pw) < 16 OR position(chr(10) in runtime_pw) > 0 OR position(chr(13) in runtime_pw) > 0 THEN
                RAISE EXCEPTION 'runtime role % password must be at least 16 characters', runtime_role;
            END IF;
            EXECUTE format(
                'ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD %L',
                runtime_role, runtime_pw
            );
        ELSE
            EXECUTE format(
                'ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT',
                runtime_role
            );
        END IF;
    END IF;

    -- 5. Verify and harden dedicated auditor role.
    SELECT oid, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolinherit
      INTO a_rec
      FROM pg_roles
     WHERE rolname = auditor_role;

    IF NOT FOUND THEN
        IF NOT create_auditor THEN
            RAISE EXCEPTION 'expected existing auditor role % not found (set create_auditor_if_missing=true only for isolated fixtures)', auditor_role;
        END IF;
        IF length(auditor_pw) < 16 OR position(chr(10) in auditor_pw) > 0 OR position(chr(13) in auditor_pw) > 0 THEN
            RAISE EXCEPTION 'creating auditor role % requires a non-empty password of at least 16 characters', auditor_role;
        END IF;
        EXECUTE format(
            'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD %L',
            auditor_role, auditor_pw
        );
        SELECT oid, rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolinherit
          INTO a_rec
          FROM pg_roles
         WHERE rolname = auditor_role;
    ELSE
        IF NOT a_rec.rolcanlogin
           OR a_rec.rolsuper OR a_rec.rolcreatedb OR a_rec.rolcreaterole
           OR a_rec.rolreplication OR a_rec.rolbypassrls THEN
            RAISE EXCEPTION 'refusing to harden elevated or non-login auditor role %', auditor_role;
        END IF;
        -- Fail-closed if auditor holds any unexpected membership outside pg_monitor/pg_stat_scan_tables/pg_read_all_stats/pg_read_all_settings.
        SELECT g.rolname INTO forbidden_mem
          FROM pg_auth_members m
          JOIN pg_roles g ON g.oid = m.roleid
         WHERE m.member = a_rec.oid
           AND g.rolname NOT IN ('pg_monitor', 'pg_read_all_stats', 'pg_read_all_settings', 'pg_stat_scan_tables')
         LIMIT 1;
        IF forbidden_mem IS NOT NULL THEN
            RAISE EXCEPTION 'auditor role % holds forbidden role membership: %', auditor_role, forbidden_mem;
        END IF;
        IF auditor_pw <> '' THEN
            IF length(auditor_pw) < 16 OR position(chr(10) in auditor_pw) > 0 OR position(chr(13) in auditor_pw) > 0 THEN
                RAISE EXCEPTION 'auditor role % password must be at least 16 characters', auditor_role;
            END IF;
            EXECUTE format(
                'ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT PASSWORD %L',
                auditor_role, auditor_pw
            );
        ELSE
            EXECUTE format(
                'ALTER ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT',
                auditor_role
            );
        END IF;
    END IF;

    -- Defense-in-depth session defaults for auditor (supplementary to real privilege boundaries).
    EXECUTE format('ALTER ROLE %I SET default_transaction_read_only = on', auditor_role);
    EXECUTE format('ALTER ROLE %I SET statement_timeout = %L', auditor_role, '5s');
    EXECUTE format('ALTER ROLE %I SET lock_timeout = %L', auditor_role, '1s');

    -- Authorized monitoring views without allowing SET ROLE (strip any pre-existing direct
    -- memberships or SET TRUE grants before re-granting pg_monitor with INHERIT TRUE, SET FALSE).
    EXECUTE format('REVOKE pg_read_all_stats, pg_read_all_settings, pg_stat_scan_tables FROM %I', auditor_role);
    EXECUTE format('REVOKE pg_monitor FROM %I', auditor_role);
    EXECUTE format('GRANT pg_monitor TO %I WITH INHERIT TRUE, SET FALSE', auditor_role);

    -- 6. PUBLIC hardening (preserving USAGE on public and CONNECT on database for existing roles).
    REVOKE CREATE ON SCHEMA public FROM PUBLIC;
    EXECUTE format('REVOKE CREATE ON SCHEMA public FROM %I', runtime_role);
    EXECUTE format('REVOKE CREATE ON SCHEMA public FROM %I', auditor_role);

    IF revoke_temp THEN
        -- Preserve TEMP for existing accounts_migration role if present (used by chunked migrations).
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'accounts_migration') THEN
            EXECUTE format('GRANT TEMPORARY ON DATABASE %I TO %I', db_name, 'accounts_migration');
        END IF;
        EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', db_name);
        EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM %I', db_name, runtime_role);
        EXECUTE format('REVOKE TEMPORARY ON DATABASE %I FROM %I', db_name, auditor_role);
    END IF;

    -- Revoke PUBLIC/auditor EXECUTE on known writing routine in public schema.
    IF to_regprocedure('public.expire_account_monthly_usage_reset(uuid, boolean)') IS NOT NULL THEN
        REVOKE EXECUTE ON FUNCTION public.expire_account_monthly_usage_reset(uuid, boolean) FROM PUBLIC;
        EXECUTE format(
            'REVOKE EXECUTE ON FUNCTION public.expire_account_monthly_usage_reset(uuid, boolean) FROM %I',
            auditor_role
        );
    END IF;

    -- 7. Enforce explicit read-only baseline for auditor (authorized monitoring + schema_migrations status only).
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', db_name, auditor_role);
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', auditor_role);
    EXECUTE format('REVOKE ALL ON ALL TABLES IN SCHEMA public FROM %I', auditor_role);
    EXECUTE format('REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM %I', auditor_role);
    EXECUTE format('GRANT SELECT ON public.schema_migrations TO %I', auditor_role);

    -- 8. Explicit base grants for runtime_role (table/sequence/routine grants live in runtime-grants.sql).
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO %I', db_name, runtime_role);
    EXECUTE format('GRANT USAGE ON SCHEMA public TO %I', runtime_role);

    -- 9. Atomic post-condition verification (rolls back entire transaction on any violation).
    IF has_schema_privilege('public', 'public', 'CREATE')
       OR has_schema_privilege(runtime_role, 'public', 'CREATE')
       OR has_schema_privilege(auditor_role, 'public', 'CREATE') THEN
        RAISE EXCEPTION 'PUBLIC CREATE hardening failed on schema public';
    END IF;

    IF revoke_temp AND (
        has_database_privilege('public', db_name, 'TEMP')
        OR has_database_privilege(runtime_role, db_name, 'TEMP')
        OR has_database_privilege(auditor_role, db_name, 'TEMP')
    ) THEN
        RAISE EXCEPTION 'PUBLIC/role TEMP revocation failed on database %', db_name;
    END IF;

    IF EXISTS (
        SELECT 1 FROM pg_namespace n
        WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
          AND (has_schema_privilege(auditor_role, n.oid, 'CREATE')
               OR has_schema_privilege(runtime_role, n.oid, 'CREATE'))
    ) THEN
        RAISE EXCEPTION 'runtime or auditor still holds CREATE privilege on a non-system schema';
    END IF;

    SELECT n.nspname || '.' || c.relname INTO write_rel
      FROM pg_class c
      JOIN pg_namespace n ON n.oid = c.relnamespace
     WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
       AND c.relkind IN ('r', 'p', 'v', 'm', 'f')
       AND (has_table_privilege(auditor_role, c.oid, 'INSERT')
            OR has_table_privilege(auditor_role, c.oid, 'UPDATE')
            OR has_table_privilege(auditor_role, c.oid, 'DELETE')
            OR has_table_privilege(auditor_role, c.oid, 'TRUNCATE'))
     LIMIT 1;
    IF write_rel IS NOT NULL THEN
        RAISE EXCEPTION 'auditor role % still holds write privilege on %', auditor_role, write_rel;
    END IF;

    SELECT n.nspname || '.' || p.proname INTO secdef_fn
      FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
     WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema'
       AND p.prosecdef
       AND has_function_privilege(auditor_role, p.oid, 'EXECUTE')
     LIMIT 1;
    IF secdef_fn IS NOT NULL THEN
        RAISE EXCEPTION 'auditor role % can execute SECURITY DEFINER routine %', auditor_role, secdef_fn;
    END IF;

    IF EXISTS (
        SELECT 1
        FROM pg_auth_members m
        JOIN pg_roles a ON a.oid = m.member
        WHERE a.rolname = auditor_role
          AND m.set_option
    ) THEN
        RAISE EXCEPTION 'auditor role % must not hold SET ROLE option on any membership', auditor_role;
    END IF;

    IF to_regprocedure('public.expire_account_monthly_usage_reset(uuid, boolean)') IS NOT NULL
       AND has_function_privilege(auditor_role, 'public.expire_account_monthly_usage_reset(uuid, boolean)', 'EXECUTE') THEN
        RAISE EXCEPTION 'auditor role % must not hold EXECUTE on public.expire_account_monthly_usage_reset(uuid, boolean)', auditor_role;
    END IF;

    IF EXISTS (
        SELECT 1
        FROM unnest(ARRAY[
            'users',
            'mfa_recovery_codes',
            'password_recovery_challenges',
            'bridge_credentials',
            'sessions',
            'finance_operations',
            'mfa_reset_requests'
        ]) AS sensitive(tbl)
        WHERE to_regclass(format('public.%I', sensitive.tbl)) IS NOT NULL
          AND has_table_privilege(auditor_role, format('public.%I', sensitive.tbl), 'SELECT')
    ) THEN
        RAISE EXCEPTION 'auditor role % must not hold SELECT privilege on sensitive business tables (including via PUBLIC)', auditor_role;
    END IF;
END
$reconcile$;

COMMIT;
