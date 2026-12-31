import importlib.util
import json
from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[1]
ROLE_DIR = ROOT / "roles" / "k8s_helm" / "accounts_database_identity"
FILES_DIR = ROLE_DIR / "files"


def _load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


run_sql = _load_module("accounts_db_run_sql", FILES_DIR / "run-sql.py")
verify_identities = _load_module("accounts_db_verify_identities", FILES_DIR / "verify-identities.py")
deliver_vault = _load_module("accounts_db_deliver_vault", FILES_DIR / "deliver-vault-credentials.py")


class FakeVault:
    def __init__(self, initial=None):
        self.store = {}
        self.calls = []
        for path, (version, data) in (initial or {}).items():
            self.store[path] = {"version": version, "data": dict(data)}

    def read(self, path):
        self.calls.append(("GET", path))
        entry = self.store.get(path)
        if entry is None:
            return None
        return {"data": dict(entry["data"]), "metadata": {"version": entry["version"]}}

    def call(self, method, path, payload=None, missing_ok=False):
        self.calls.append((method, path))
        if method != "POST":
            raise RuntimeError(f"unexpected method {method}")
        expected_cas = payload["options"]["cas"]
        current = self.store.get(path)
        actual_version = current["version"] if current else 0
        if expected_cas != actual_version:
            raise RuntimeError("Vault POST kv failed with HTTP 400")
        next_version = actual_version + 1
        self.store[path] = {"version": next_version, "data": dict(payload["data"])}
        return {"data": {"version": next_version}}


class AccountsDatabaseIdentityLayoutAndDefaultsTest(unittest.TestCase):
    def test_role_lives_in_k8s_helm_namespace_with_required_files(self):
        self.assertFalse((ROOT / "roles" / "accounts_database_identity").exists())
        required = [
            ROLE_DIR / "README.md",
            ROLE_DIR / "defaults" / "main.yml",
            ROLE_DIR / "tasks" / "main.yml",
            FILES_DIR / "preflight.sql",
            FILES_DIR / "reconcile-identities.sql",
            FILES_DIR / "runtime-grants.sql",
            FILES_DIR / "rls-permissions.sql",
            FILES_DIR / "run-sql.py",
            FILES_DIR / "verify-identities.py",
            FILES_DIR / "deliver-vault-credentials.py",
            ROOT / "accounts_database_identity.yml",
        ]
        for path in required:
            self.assertTrue(path.is_file(), f"missing required file: {path}")

    def test_defaults_are_fail_closed_and_free_of_hardcoded_prod_values(self):
        text = (ROLE_DIR / "defaults" / "main.yml").read_text(encoding="utf-8")
        expected_lines = [
            "accounts_db_identity_run_preflight: true",
            "accounts_db_identity_apply_reconcile: false",
            "accounts_db_identity_apply_grants: false",
            "accounts_db_identity_run_verify: false",
            "accounts_db_identity_deliver_vault: false",
            "accounts_db_identity_create_auditor_if_missing: false",
            "accounts_db_identity_rotate_auditor_password: false",
            "accounts_db_identity_vault_apply: false",
            "accounts_db_identity_vault_overwrite: false",
            'accounts_db_identity_system_identifier: ""',
            'accounts_db_identity_database_oid: ""',
            'accounts_db_identity_vault_path: ""',
        ]
        for line in expected_lines:
            self.assertIn(line, text)
        for forbidden in ("prod-k3s-v6", "7722824870417096744", "18175", "prod/accounts/runtime", "svc.plus"):
            self.assertNotIn(forbidden, text)

    def test_generic_entrypoint_playbook_invokes_k8s_helm_role(self):
        text = (ROOT / "accounts_database_identity.yml").read_text(encoding="utf-8")
        self.assertIn("role: k8s_helm/accounts_database_identity", text)
        self.assertIn("hosts: localhost", text)
        self.assertIn("connection: local", text)

    def test_tasks_protect_secrets_with_no_log(self):
        text = (ROLE_DIR / "tasks" / "main.yml").read_text(encoding="utf-8")
        task_blocks = re.split(r"\n(?=- name: )", text)
        command_blocks = [b for b in task_blocks if "ansible.builtin.command:" in b]
        self.assertEqual(5, len(command_blocks))
        for block in command_blocks:
            self.assertIn("no_log: true", block, f"command task must set no_log: true:\n{block[:200]}")
        self.assertIn(
            "accounts_db_identity_create_auditor_if_missing or accounts_db_identity_rotate_auditor_password",
            text,
        )


class AccountsDatabaseGrantMatrixContractTest(unittest.TestCase):
    @staticmethod
    def _parse_values_block(sql_text, alias_name):
        marker = f") AS {alias_name}(table_name, operations)"
        end = sql_text.find(marker)
        if end < 0:
            raise AssertionError(f"missing VALUES block for {alias_name}")
        start = sql_text.rfind("FOR entry IN SELECT * FROM (VALUES", 0, end)
        if start < 0:
            raise AssertionError(f"missing VALUES start for {alias_name}")
        block = sql_text[start:end]
        entries = {}
        for row in re.finditer(r"\(\s*'([a-z0-9_]+)'\s*,\s*ARRAY\[([^\]]+)\]\s*\)", block):
            tbl = row.group(1)
            ops = [x.strip().strip("'") for x in row.group(2).split(",")]
            if tbl in entries:
                raise AssertionError(f"duplicate table in {alias_name}: {tbl}")
            entries[tbl] = tuple(ops)
        return entries

    def test_runtime_grants_exact_non_rls_and_rls_matrix(self):
        sql = (FILES_DIR / "runtime-grants.sql").read_text(encoding="utf-8")
        non_rls = self._parse_values_block(sql, "non_rls")
        rls = self._parse_values_block(sql, "rls_required")

        self.assertEqual(55, len(non_rls))
        self.assertEqual(12, len(rls))
        self.assertEqual(set(), set(non_rls) & set(rls))

        # Verify excluded migration / unused tables are never granted
        excluded = {
            "schema_migrations",
            "accounts_controlled_migration_history",
            "rbac_roles",
            "rbac_permissions",
            "rbac_role_permissions",
            "billing_source_sync_state",
            "mfa_reset_requests",
            "overlay_nodes",
            "overlay_config_acks",
            "overlay_devices",
        }
        self.assertEqual(set(), excluded & (set(non_rls) | set(rls)))
        self.assertFalse(any(t.startswith("core_v1_") for t in non_rls))

        # Verify critical minimal verb restrictions
        self.assertEqual(("SELECT", "INSERT", "UPDATE"), non_rls["users"])
        self.assertEqual(("SELECT", "INSERT", "UPDATE"), non_rls["audit_logs"])
        self.assertEqual(("SELECT", "INSERT"), non_rls["billing_ledger"])
        self.assertEqual(("SELECT", "INSERT"), non_rls["referral_reward_campaign_snapshots"])
        self.assertEqual(("INSERT",), non_rls["core_usage_events"])
        self.assertEqual(("INSERT",), non_rls["email_preference_events"])
        self.assertEqual(("SELECT", "INSERT", "DELETE"), non_rls["admin_settings"])
        self.assertEqual(("SELECT", "INSERT", "DELETE"), non_rls["sandbox_bindings"])
        self.assertEqual(("SELECT", "INSERT", "UPDATE", "DELETE"), non_rls["sessions"])

        # Verify all 12 RLS tables never get DELETE or TRUNCATE
        expected_rls = {
            "account_lifecycle_events": ("SELECT", "INSERT"),
            "finance_invoices": ("SELECT", "INSERT", "UPDATE"),
            "finance_operation_events": ("SELECT", "INSERT"),
            "finance_operations": ("SELECT", "INSERT", "UPDATE"),
            "finance_payments": ("SELECT", "INSERT", "UPDATE"),
            "finance_refunds": ("SELECT", "INSERT"),
            "mfa_recovery_codes": ("SELECT", "INSERT", "UPDATE"),
            "network_team_members": ("SELECT", "INSERT", "UPDATE"),
            "network_teams": ("SELECT", "INSERT", "UPDATE"),
            "password_recovery_challenges": ("SELECT", "INSERT", "UPDATE"),
            "subscription_lifecycle_states": ("SELECT", "INSERT", "UPDATE"),
            "team_agent_enrollments": ("SELECT", "INSERT", "UPDATE"),
        }
        self.assertEqual(expected_rls, rls)

        # Verify all 3 required sequences and key routines
        for seq in (
            "finance_operation_events_id_seq",
            "referral_campaign_revisions_revision_seq",
            "sandbox_bindings_id_seq",
        ):
            self.assertIn(f"'{seq}'", sql)
        self.assertIn("public.expire_account_monthly_usage_reset(uuid, boolean)", sql)
        self.assertIn("public.bump_version()", sql)
        self.assertIn("public.set_updated_at()", sql)
        self.assertIn("optional_trigger_routines", sql)
        self.assertIn("REVOKE EXECUTE ON FUNCTION public.expire_account_monthly_usage_reset(uuid, boolean) FROM PUBLIC", sql)
        self.assertIn("c.relname <> 'mfa_reset_requests'", sql)
        self.assertIn("FROM pg_policies", sql)

    def test_reconcile_and_preflight_security_guards(self):
        preflight = (FILES_DIR / "preflight.sql").read_text(encoding="utf-8")
        self.assertIn("BEGIN READ ONLY;", preflight)
        self.assertIn("pg_default_acl", preflight)
        self.assertIn("m.inherit_option", preflight)
        self.assertIn("m.set_option", preflight)

        reconcile = (FILES_DIR / "reconcile-identities.sql").read_text(encoding="utf-8")
        for required_snippet in (
            "pg_control_system()",
            "public.schema_migrations",
            "SET LOCAL log_statement = ''none''",
            "NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
            "REVOKE pg_read_all_stats, pg_read_all_settings, pg_stat_scan_tables FROM %I",
            "REVOKE pg_monitor FROM %I",
            "GRANT pg_monitor TO %I WITH INHERIT TRUE, SET FALSE",
            "AND m.set_option",
            "has_function_privilege(auditor_role, 'public.expire_account_monthly_usage_reset(uuid, boolean)', 'EXECUTE')",
            "REVOKE CREATE ON SCHEMA public FROM PUBLIC",
            "REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC",
            "default_transaction_read_only = on",
        ):
            self.assertIn(required_snippet, reconcile)
        # Ensure PG 18+ safety: no chr(0) and no raw secret echo from top-level set_config
        self.assertNotIn("chr(0)", reconcile)
        for secret_key in (
            "accounts_identity.runtime_password",
            "accounts_identity.runtime_password_b64",
            "accounts_identity.auditor_password",
            "accounts_identity.auditor_password_b64",
        ):
            self.assertNotRegex(
                reconcile,
                rf"SELECT\s+set_config\('{re.escape(secret_key)}',\s*:'[^']+',\s*true\)\s*;",
            )
            self.assertRegex(
                reconcile,
                rf"SELECT\s+set_config\('{re.escape(secret_key)}',\s*:'[^']+',\s*true\)\s+IS\s+NOT\s+NULL\s+AS\s+",
            )


class RunSqlHelperTest(unittest.TestCase):
    def test_rejects_unlisted_script_and_secret_cli_vars(self):
        with self.assertRaises(ValueError):
            run_sql.build_command_and_stdin({"script": "../evil.sql", "database": "account"})
        with self.assertRaises(ValueError):
            run_sql.build_command_and_stdin({
                "script": "reconcile-identities.sql",
                "database": "account",
                "variables": {"runtime_password": "secret-value-123456"},
            })

    def test_streams_secrets_via_stdin_only_not_argv(self):
        secret = "SuperSecretRuntimePass!2026"
        argv, stdin_payload, env = run_sql.build_command_and_stdin({
            "script": "reconcile-identities.sql",
            "transport": "kubectl_exec",
            "namespace": "postgresql-prod",
            "pod": "postgresql-pg18-0",
            "database": "account",
            "variables": {"runtime_role": "accounts_runtime"},
            "secret_variables": {"runtime_password": secret},
        })
        self.assertNotIn(secret, " ".join(argv))
        self.assertNotIn("PGPASSWORD", env)
        self.assertIn("\\set runtime_password_b64 '", stdin_payload)
        self.assertNotIn(secret, stdin_payload)

    def test_strips_ambient_password_env_vars_from_child_env(self):
        import os
        old_rt = os.environ.get("ACCOUNTS_DB_RUNTIME_PASSWORD")
        old_au = os.environ.get("ACCOUNTS_DB_AUDITOR_PASSWORD")
        os.environ["ACCOUNTS_DB_RUNTIME_PASSWORD"] = "ambient-rt-secret-123456"
        os.environ["ACCOUNTS_DB_AUDITOR_PASSWORD"] = "ambient-au-secret-123456"
        try:
            _argv, _stdin, env = run_sql.build_command_and_stdin({
                "script": "reconcile-identities.sql",
                "database": "account",
                "variables": {"runtime_role": "accounts_runtime"},
            })
            self.assertNotIn("ACCOUNTS_DB_RUNTIME_PASSWORD", env)
            self.assertNotIn("ACCOUNTS_DB_AUDITOR_PASSWORD", env)
        finally:
            if old_rt is None:
                os.environ.pop("ACCOUNTS_DB_RUNTIME_PASSWORD", None)
            else:
                os.environ["ACCOUNTS_DB_RUNTIME_PASSWORD"] = old_rt
            if old_au is None:
                os.environ.pop("ACCOUNTS_DB_AUDITOR_PASSWORD", None)
            else:
                os.environ["ACCOUNTS_DB_AUDITOR_PASSWORD"] = old_au

    def test_redact_masks_raw_and_b64_secrets(self):
        secret = "VerySensitiveSecret!9999"
        import base64
        b64 = base64.b64encode(secret.encode()).decode()
        redacted = run_sql._redact(f"raw={secret} b64={b64}", [secret])
        self.assertNotIn(secret, redacted)
        self.assertNotIn(b64, redacted)
        self.assertEqual("raw=[REDACTED] b64=[REDACTED]", redacted)


class VerifyIdentitiesTest(unittest.TestCase):
    def test_passes_when_allow_succeeds_and_deny_returns_42501(self):
        def fake_runner_factory(user, password):
            def run_query(sql):
                if (
                    sql.startswith("BEGIN READ WRITE;")
                    or sql.startswith("SET ROLE ")
                    or sql.startswith("BEGIN; CREATE TABLE ")
                    or sql.startswith("BEGIN; CREATE TEMP ")
                    or sql.startswith("BEGIN; DELETE FROM ")
                    or sql.startswith("BEGIN; UPDATE public.")
                    or sql.startswith("BEGIN; TRUNCATE ")
                    or (sql == "SELECT 1 FROM public.schema_migrations LIMIT 0;" and user == "accounts_runtime")
                ):
                    return 1, "", "ERROR:  42501: permission denied"
                if "to_regclass('public.mfa_reset_requests')" in sql:
                    return 0, "t", ""
                if "LIMIT 0;" in sql:
                    return 0, "", ""
                return 0, "t", ""
            return run_query

        secret_rt = "RuntimeSecretPassword#2026"
        secret_au = "AuditorSecretPassword#2026"
        receipt = verify_identities.verify_identities(
            {
                "database": "account",
                "runtime_role": "accounts_runtime",
                "auditor_role": "auditor",
                "runtime_password": secret_rt,
                "auditor_password": secret_au,
                "expect_no_temp": True,
            },
            runner_factory=fake_runner_factory,
        )
        self.assertEqual("pass", receipt["status"], receipt["failed_checks"])
        self.assertGreaterEqual(receipt["total_checks"], 45)
        dumped = json.dumps(receipt)
        self.assertNotIn(secret_rt, dumped)
        self.assertNotIn(secret_au, dumped)
        self.assertIn("auditor.deny_sensitive_select.mfa_reset_requests", [c["id"] for c in receipt["checks"]])

    def test_fails_when_auditor_deny_returns_25006_instead_of_42501(self):
        # Proves default_transaction_read_only (25006) alone does NOT pass privilege isolation!
        def fake_runner_factory(user, password):
            def run_query(sql):
                if "INSERT INTO public.billing_plans" in sql:
                    return 1, "", "ERROR:  25006: cannot execute INSERT in a read-only transaction"
                if "BEGIN READ WRITE" in sql or "SET ROLE" in sql:
                    return 1, "", "ERROR:  42501: permission denied"
                if "to_regclass" in sql:
                    return 0, "f", ""
                return 0, "t", ""
            return run_query

        receipt = verify_identities.verify_identities(
            {
                "database": "account",
                "runtime_role": "accounts_runtime",
                "auditor_role": "auditor",
                "auditor_password": "AuditorSecretPassword#2026",
            },
            runner_factory=fake_runner_factory,
        )
        self.assertEqual("fail", receipt["status"])
        self.assertIn("auditor.deny_insert", receipt["failed_checks"])


class DeliverVaultCredentialsTest(unittest.TestCase):
    def _req(self, **overrides):
        req = {
            "environment": "prod",
            "address": "https://vault.svc.plus",
            "token": "hvs.short-lived-oidc-token",
            "mount": "kv",
            "path": "prod/services/web-saas-prod/prod-k3s-v6/accounts-db",
            "runtime_role": "accounts_runtime",
            "runtime_password": "StrongRandom!Password#2026",
            "database": "account",
            "dsn_host": "postgresql-postgresql.postgresql-prod.svc.cluster.local",
            "dsn_port": 5432,
            "dsn_sslmode": "require",
            "apply": False,
            "confirm": "",
            "overwrite": False,
        }
        req.update(overrides)
        return req

    def test_preview_apply_idempotent_and_cas_overwrite(self):
        vault = FakeVault()
        # 1. Preview makes zero writes
        preview = deliver_vault.run(self._req(), vault=vault)
        self.assertFalse(preview["applied"])
        self.assertEqual(0, preview["changed"])
        self.assertEqual(["DATABASE_URL", "POSTGRES_PASSWORD", "POSTGRES_USER"], preview["pending_fields"])
        self.assertEqual([("GET", "kv/data/prod/services/web-saas-prod/prod-k3s-v6/accounts-db")], vault.calls)

        # 2. Apply without exact confirmation fails
        with self.assertRaises(ValueError):
            deliver_vault.run(self._req(apply=True, confirm="WRONG"), vault=vault)

        # 3. Apply with exact confirmation creates version 1 via CAS=0 and redacts secrets
        applied = deliver_vault.run(self._req(apply=True, confirm="APPLY-ACCOUNTS-DB-VAULT-PROD"), vault=vault)
        self.assertTrue(applied["applied"])
        self.assertEqual(3, applied["changed"])
        self.assertEqual(0, applied["version_before"])
        self.assertEqual(1, applied["version_after"])
        dumped = json.dumps(applied)
        self.assertNotIn("StrongRandom!Password#2026", dumped)
        self.assertNotIn("hvs.short-lived-oidc-token", dumped)
        self.assertNotIn("postgres://", dumped)

        stored = vault.store["kv/data/prod/services/web-saas-prod/prod-k3s-v6/accounts-db"]["data"]
        self.assertEqual("accounts_runtime", stored["POSTGRES_USER"])
        self.assertEqual("StrongRandom!Password#2026", stored["POSTGRES_PASSWORD"])
        self.assertIn("postgres://accounts_runtime:StrongRandom%21Password%232026@postgresql-postgresql.postgresql-prod.svc.cluster.local:5432/account?sslmode=require", stored["DATABASE_URL"])

        # 4. Re-running with identical values is idempotent no-op
        calls_before = len(vault.calls)
        noop = deliver_vault.run(self._req(apply=True, confirm="APPLY-ACCOUNTS-DB-VAULT-PROD"), vault=vault)
        self.assertEqual(0, noop["changed"])
        self.assertEqual([], noop["pending_fields"])
        self.assertEqual(calls_before + 1, len(vault.calls))  # GET only

        # 5. Differing password with overwrite=False fails closed (no partial write)
        with self.assertRaisesRegex(ValueError, "existing_secret_conflict_requires_overwrite"):
            deliver_vault.run(
                self._req(runtime_password="RotatedNew!Password#2027", apply=True, confirm="APPLY-ACCOUNTS-DB-VAULT-PROD"),
                vault=vault,
            )

        # 6. Differing password with overwrite=True rotates atomically with CAS=1
        rotated = deliver_vault.run(
            self._req(
                runtime_password="RotatedNew!Password#2027",
                apply=True,
                overwrite=True,
                confirm="APPLY-ACCOUNTS-DB-VAULT-PROD",
            ),
            vault=vault,
        )
        self.assertEqual(2, rotated["version_after"])
        self.assertEqual(["DATABASE_URL", "POSTGRES_PASSWORD"], rotated["pending_fields"])

    def test_refuses_legacy_shared_paths_cross_env_and_privileged_users(self):
        vault = FakeVault()
        for bad_path in (
            "prod/accounts/runtime",
            "uat/accounts/runtime",
            "shared/services/web-saas-prod/prod-k3s-v6/accounts-db",
            "uat/services/web-saas-prod/prod-k3s-v6/accounts-db",
            "prod/services/web-saas-prod/../accounts/runtime",
        ):
            with self.assertRaises(ValueError, msg=f"path should be rejected: {bad_path}"):
                deliver_vault.run(self._req(path=bad_path), vault=vault)

        for bad_user in ("postgres", "root", "admin", "auditor", "accounts_migration", "operator"):
            with self.assertRaises(ValueError, msg=f"user should be rejected: {bad_user}"):
                deliver_vault.run(self._req(runtime_role=bad_user), vault=vault)

        for bad_bool in ("true", "false", 1, 0):
            with self.assertRaises(ValueError):
                deliver_vault.run(self._req(apply=bad_bool), vault=vault)
            with self.assertRaises(ValueError):
                deliver_vault.run(self._req(overwrite=bad_bool), vault=vault)


if __name__ == "__main__":
    unittest.main()
