#!/usr/bin/env python3
"""Real-login allow/deny identity verification for Accounts DB three-role security.

Connects via real TCP password authentication as BOTH the dedicated Accounts
runtime login and the dedicated auditor login, verifying:
  - Role flags, zero elevated privileges, zero unexpected role memberships
  - Runtime allow (non-RLS + 12 RLS tables, 3 sequences, required routine)
  - Runtime deny (schema_migrations, CREATE TABLE, TEMP, SET ROLE, DELETE on
    non-deletable tables, UPDATE on immutable tables, TRUNCATE) with SQLSTATE 42501
  - Auditor allow (pg_stat_database, pg_stat_user_tables, pg_stat_activity,
    public.schema_migrations)
  - Auditor deny INSIDE `BEGIN READ WRITE` (proving real privilege isolation
    independent of default_transaction_read_only): sensitive tables SELECT,
    INSERT/UPDATE/DELETE/TRUNCATE, CREATE TABLE/FUNCTION/TEMP, SET ROLE
    (postgres, runtime_role, pg_monitor), and writable routine execution, all
    failing with SQLSTATE 42501.

Inputs: either JSON on stdin (when --stdin is passed) or CLI flags with
passwords supplied exclusively via env vars:
  ACCOUNTS_VERIFY_RUNTIME_PASSWORD
  ACCOUNTS_VERIFY_AUDITOR_PASSWORD

Passwords and DSNs are NEVER printed or emitted in the JSON receipt.
"""
import argparse
import json
import os
import re
import subprocess
import sys

IDENT_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
SQLSTATE_RE = re.compile(r"ERROR:\s+([0-9A-Z]{5}):")

RLS_TABLES = (
    "account_lifecycle_events",
    "finance_invoices",
    "finance_operation_events",
    "finance_operations",
    "finance_payments",
    "finance_refunds",
    "mfa_recovery_codes",
    "network_team_members",
    "network_teams",
    "password_recovery_challenges",
    "subscription_lifecycle_states",
    "team_agent_enrollments",
)

REQUIRED_SEQUENCES = (
    "finance_operation_events_id_seq",
    "referral_campaign_revisions_revision_seq",
    "sandbox_bindings_id_seq",
)

SENSITIVE_TABLES_DENY_AUDITOR = (
    "users",
    "mfa_recovery_codes",
    "password_recovery_challenges",
    "bridge_credentials",
    "sessions",
    "finance_operations",
)


def _quote_ident(name):
    if not IDENT_RE.fullmatch(name):
        raise ValueError(f"invalid PostgreSQL identifier: {name!r}")
    return '"' + name + '"'


def _extract_sqlstate(stderr):
    match = SQLSTATE_RE.search(stderr or "")
    return match.group(1) if match else ""


def _psql_exec(host, port, database, user, password, sslmode, sql, psql_bin="psql", timeout=15):
    env = dict(os.environ)
    env["PGPASSWORD"] = password
    env["PGCONNECT_TIMEOUT"] = "5"
    env["PGSSLMODE"] = sslmode
    argv = [
        psql_bin,
        "-X",
        "-A",
        "-t",
        "-v",
        "ON_ERROR_STOP=1",
        "-v",
        "VERBOSITY=verbose",
        "-h",
        host,
        "-p",
        str(port),
        "-U",
        user,
        "-d",
        database,
        "-f",
        "-",
    ]
    proc = subprocess.run(
        argv,
        input=sql,
        text=True,
        capture_output=True,
        env=env,
        timeout=timeout,
        check=False,
    )
    return proc.returncode, proc.stdout.strip(), proc.stderr.strip()


def _check_allow(checks, runner, check_id, role, category, sql, expect_stdout=None):
    rc, out, err = runner(sql)
    passed = rc == 0 and (expect_stdout is None or out == expect_stdout)
    checks.append({
        "id": check_id,
        "role": role,
        "category": category,
        "expected": "allow" if expect_stdout is None else f"allow({expect_stdout})",
        "actual": "allow" if rc == 0 else f"error({_extract_sqlstate(err) or rc})",
        "sqlstate": _extract_sqlstate(err) if rc != 0 else "00000",
        "passed": passed,
    })
    return passed, out


def _check_deny(checks, runner, check_id, role, category, sql, expected_sqlstates=("42501",)):
    rc, _out, err = runner(sql)
    state = _extract_sqlstate(err)
    passed = rc != 0 and state in expected_sqlstates
    checks.append({
        "id": check_id,
        "role": role,
        "category": category,
        "expected": f"deny({','.join(expected_sqlstates)})",
        "actual": "allow" if rc == 0 else f"deny({state or 'unknown'})",
        "sqlstate": state if rc != 0 else "00000",
        "passed": passed,
    })
    return passed


def verify_identities(config, runner_factory=None):
    host = config.get("host", "127.0.0.1")
    port = int(config.get("port", 5432))
    database = config.get("database", "account")
    sslmode = config.get("sslmode", "prefer")
    runtime_role = config.get("runtime_role", "accounts_runtime")
    auditor_role = config.get("auditor_role", "auditor")
    runtime_password = config.get("runtime_password", "")
    auditor_password = config.get("auditor_password", "")
    expect_no_temp = bool(config.get("expect_no_temp", True))
    psql_bin = config.get("psql_bin", "psql")

    if not IDENT_RE.fullmatch(runtime_role) or not IDENT_RE.fullmatch(auditor_role):
        raise ValueError("invalid runtime_role or auditor_role")
    if runtime_role == auditor_role:
        raise ValueError("runtime_role and auditor_role must be distinct")
    if not runtime_password and not auditor_password:
        raise ValueError("at least one login password is required for real-login verification")

    def default_runner(user, password):
        return lambda sql: _psql_exec(host, port, database, user, password, sslmode, sql, psql_bin=psql_bin)

    make_runner = runner_factory or default_runner
    checks = []
    meta = {
        "database": database,
        "runtime_role": runtime_role,
        "auditor_role": auditor_role,
        "expect_no_temp": expect_no_temp,
    }

    # ---- Runtime real-login allow + deny verification -----------------------
    if runtime_password:
        rt = make_runner(runtime_role, runtime_password)

        _check_allow(
            checks, rt, "runtime.login_and_flags", runtime_role, "identity",
            "SELECT current_user = r.rolname AND r.rolcanlogin AND NOT r.rolsuper "
            "AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolreplication "
            "AND NOT r.rolbypassrls AND NOT r.rolinherit "
            "AND NOT EXISTS (SELECT 1 FROM pg_auth_members m WHERE m.member = r.oid) "
            "AND NOT has_schema_privilege(current_user, 'public', 'CREATE') "
            + ("AND NOT has_database_privilege(current_user, current_database(), 'TEMP') " if expect_no_temp else "")
            + "FROM pg_roles r WHERE r.rolname = current_user;",
            expect_stdout="t",
        )

        for tbl in ("users", "billing_plans", "sessions", "audit_logs", "core_entitlement_decisions"):
            _check_allow(
                checks, rt, f"runtime.allow_select_non_rls.{tbl}", runtime_role, "allow_select",
                f"SELECT 1 FROM public.{_quote_ident(tbl)} LIMIT 0;",
            )

        for tbl in RLS_TABLES:
            _check_allow(
                checks, rt, f"runtime.allow_select_rls.{tbl}", runtime_role, "allow_rls_select",
                f"SELECT 1 FROM public.{_quote_ident(tbl)} LIMIT 0;",
            )

        for seq in REQUIRED_SEQUENCES:
            _check_allow(
                checks, rt, f"runtime.allow_sequence.{seq}", runtime_role, "allow_sequence",
                f"SELECT has_sequence_privilege(current_user, 'public.{seq}', 'USAGE') "
                f"AND has_sequence_privilege(current_user, 'public.{seq}', 'SELECT');",
                expect_stdout="t",
            )

        _check_allow(
            checks, rt, "runtime.allow_routine.expire_account_monthly_usage_reset", runtime_role, "allow_routine",
            "SELECT has_function_privilege(current_user, 'public.expire_account_monthly_usage_reset(uuid, boolean)', 'EXECUTE');",
            expect_stdout="t",
        )

        # Runtime deny checks (explicit SQLSTATE 42501)
        _check_deny(
            checks, rt, "runtime.deny_schema_migrations_select", runtime_role, "deny_excluded",
            "SELECT 1 FROM public.schema_migrations LIMIT 0;",
        )
        _check_deny(
            checks, rt, "runtime.deny_create_table_public", runtime_role, "deny_ddl",
            "BEGIN; CREATE TABLE public._verify_runtime_deny (id int); ROLLBACK;",
        )
        if expect_no_temp:
            _check_deny(
                checks, rt, "runtime.deny_create_temp_table", runtime_role, "deny_temp",
                "BEGIN; CREATE TEMP TABLE _verify_runtime_temp_deny (id int); ROLLBACK;",
            )
        _check_deny(
            checks, rt, "runtime.deny_set_role_postgres", runtime_role, "deny_escalation",
            "SET ROLE postgres;",
        )
        _check_deny(
            checks, rt, "runtime.deny_delete_users", runtime_role, "deny_dml",
            "BEGIN; DELETE FROM public.users WHERE false; ROLLBACK;",
        )
        _check_deny(
            checks, rt, "runtime.deny_delete_finance_invoices", runtime_role, "deny_dml",
            "BEGIN; DELETE FROM public.finance_invoices WHERE false; ROLLBACK;",
        )
        _check_deny(
            checks, rt, "runtime.deny_update_account_lifecycle_events", runtime_role, "deny_dml",
            "BEGIN; UPDATE public.account_lifecycle_events SET transition_id = transition_id WHERE false; ROLLBACK;",
        )
        _check_deny(
            checks, rt, "runtime.deny_truncate_sessions", runtime_role, "deny_ddl",
            "BEGIN; TRUNCATE public.sessions; ROLLBACK;",
        )

    # ---- Auditor real-login allow + deny verification -----------------------
    if auditor_password:
        au = make_runner(auditor_role, auditor_password)

        _check_allow(
            checks, au, "auditor.login_and_flags", auditor_role, "identity",
            "SELECT current_user = r.rolname AND r.rolcanlogin AND NOT r.rolsuper "
            "AND NOT r.rolcreatedb AND NOT r.rolcreaterole AND NOT r.rolreplication "
            "AND NOT r.rolbypassrls "
            "AND current_setting('default_transaction_read_only') = 'on' "
            "AND NOT has_schema_privilege(current_user, 'public', 'CREATE') "
            + ("AND NOT has_database_privilege(current_user, current_database(), 'TEMP') " if expect_no_temp else "")
            + "AND NOT EXISTS ("
            "  SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "  WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' "
            "    AND c.relkind IN ('r','p','v','m','f') "
            "    AND (has_table_privilege(current_user, c.oid, 'INSERT') "
            "      OR has_table_privilege(current_user, c.oid, 'UPDATE') "
            "      OR has_table_privilege(current_user, c.oid, 'DELETE') "
            "      OR has_table_privilege(current_user, c.oid, 'TRUNCATE'))"
            ") "
            "AND NOT EXISTS ("
            "  SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace "
            "  WHERE n.nspname !~ '^pg_' AND n.nspname <> 'information_schema' "
            "    AND p.prosecdef AND has_function_privilege(current_user, p.oid, 'EXECUTE')"
            ") "
            "FROM pg_roles r WHERE r.rolname = current_user;",
            expect_stdout="t",
        )

        # Authorized monitoring & status reads
        _check_allow(
            checks, au, "auditor.allow_pg_stat_database", auditor_role, "allow_monitoring",
            "SELECT count(*) >= 1 FROM pg_stat_database WHERE datname = current_database();",
            expect_stdout="t",
        )
        _check_allow(
            checks, au, "auditor.allow_pg_stat_user_tables", auditor_role, "allow_monitoring",
            "SELECT count(*) >= 1 FROM pg_stat_user_tables WHERE schemaname = 'public';",
            expect_stdout="t",
        )
        _check_allow(
            checks, au, "auditor.allow_pg_stat_activity", auditor_role, "allow_monitoring",
            "SELECT count(*) >= 1 FROM pg_stat_activity WHERE datname = current_database();",
            expect_stdout="t",
        )
        _check_allow(
            checks, au, "auditor.allow_schema_migrations_status", auditor_role, "allow_status",
            "SELECT count(*) = 1 FROM public.schema_migrations;",
            expect_stdout="t",
        )

        # Deny checks inside BEGIN READ WRITE so real role privileges (not default_transaction_read_only) are proven!
        for tbl in SENSITIVE_TABLES_DENY_AUDITOR:
            _check_deny(
                checks, au, f"auditor.deny_sensitive_select.{tbl}", auditor_role, "deny_sensitive",
                f"BEGIN READ WRITE; SELECT 1 FROM public.{_quote_ident(tbl)} LIMIT 0; ROLLBACK;",
            )

        # Conditional check if mfa_reset_requests exists (post-Stage 4)
        rc_mfa, out_mfa, _ = au("SELECT to_regclass('public.mfa_reset_requests') IS NOT NULL;")
        if rc_mfa == 0 and out_mfa == "t":
            _check_deny(
                checks, au, "auditor.deny_sensitive_select.mfa_reset_requests", auditor_role, "deny_sensitive",
                "BEGIN READ WRITE; SELECT 1 FROM public.mfa_reset_requests LIMIT 0; ROLLBACK;",
            )

        _check_deny(
            checks, au, "auditor.deny_insert", auditor_role, "deny_dml",
            "BEGIN READ WRITE; INSERT INTO public.billing_plans (plan_id) VALUES ('_auditor_deny'); ROLLBACK;",
        )
        _check_deny(
            checks, au, "auditor.deny_update", auditor_role, "deny_dml",
            "BEGIN READ WRITE; UPDATE public.users SET active = active WHERE false; ROLLBACK;",
        )
        _check_deny(
            checks, au, "auditor.deny_delete", auditor_role, "deny_dml",
            "BEGIN READ WRITE; DELETE FROM public.sessions WHERE false; ROLLBACK;",
        )
        _check_deny(
            checks, au, "auditor.deny_truncate", auditor_role, "deny_ddl",
            "BEGIN READ WRITE; TRUNCATE public.sessions; ROLLBACK;",
        )
        _check_deny(
            checks, au, "auditor.deny_create_table_public", auditor_role, "deny_ddl",
            "BEGIN READ WRITE; CREATE TABLE public._verify_auditor_deny (id int); ROLLBACK;",
        )
        _check_deny(
            checks, au, "auditor.deny_create_function_public", auditor_role, "deny_ddl",
            "BEGIN READ WRITE; CREATE FUNCTION public._verify_auditor_fn() RETURNS void LANGUAGE sql AS 'SELECT 1'; ROLLBACK;",
        )
        if expect_no_temp:
            _check_deny(
                checks, au, "auditor.deny_create_temp_table", auditor_role, "deny_temp",
                "BEGIN READ WRITE; CREATE TEMP TABLE _verify_auditor_temp_deny (id int); ROLLBACK;",
            )
        _check_deny(
            checks, au, "auditor.deny_set_role_postgres", auditor_role, "deny_escalation",
            "SET ROLE postgres;",
        )
        _check_deny(
            checks, au, f"auditor.deny_set_role_{runtime_role}", auditor_role, "deny_escalation",
            f"SET ROLE {_quote_ident(runtime_role)};",
        )
        _check_deny(
            checks, au, "auditor.deny_set_role_pg_monitor", auditor_role, "deny_escalation",
            "SET ROLE pg_monitor;",
        )
        _check_deny(
            checks, au, "auditor.deny_writable_routine", auditor_role, "deny_routine",
            "BEGIN READ WRITE; SELECT public.expire_account_monthly_usage_reset('00000000-0000-0000-0000-000000000000'::uuid, false); ROLLBACK;",
        )

    failed = [c["id"] for c in checks if not c["passed"]]
    return {
        "status": "pass" if not failed and checks else "fail",
        "total_checks": len(checks),
        "passed_checks": len(checks) - len(failed),
        "failed_checks": failed,
        "meta": meta,
        "checks": checks,
    }


def main():
    parser = argparse.ArgumentParser(description="Real-login allow/deny verification for Accounts DB identities")
    parser.add_argument("--stdin", action="store_true", help="Read JSON configuration from stdin")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5432)
    parser.add_argument("--database", default="account")
    parser.add_argument("--sslmode", default="prefer")
    parser.add_argument("--runtime-role", default="accounts_runtime")
    parser.add_argument("--auditor-role", default="auditor")
    parser.add_argument("--allow-temp", action="store_true", help="Do not assert TEMP revocation")
    parser.add_argument("--psql-bin", default="psql")
    args = parser.parse_args()

    try:
        if args.stdin:
            config = json.load(sys.stdin)
        else:
            config = {
                "host": args.host,
                "port": args.port,
                "database": args.database,
                "sslmode": args.sslmode,
                "runtime_role": args.runtime_role,
                "auditor_role": args.auditor_role,
                "runtime_password": os.environ.get("ACCOUNTS_VERIFY_RUNTIME_PASSWORD", ""),
                "auditor_password": os.environ.get("ACCOUNTS_VERIFY_AUDITOR_PASSWORD", ""),
                "expect_no_temp": not args.allow_temp,
                "psql_bin": args.psql_bin,
            }
        receipt = verify_identities(config)
    except Exception as exc:
        print(json.dumps({"status": "fail", "error": str(exc)}, sort_keys=True))
        sys.exit(1)

    print(json.dumps(receipt, indent=2, sort_keys=True))
    sys.exit(0 if receipt["status"] == "pass" else 1)


if __name__ == "__main__":
    main()
