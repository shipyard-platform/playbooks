# Accounts Database Identity (`roles/k8s_helm/accounts_database_identity`)

## Single Responsibility

Owns PostgreSQL three-role identity isolation, minimal-privilege runtime grant
reconciliation, `PUBLIC` and `auditor` hardening, real-login allow/deny
verification, and controlled Vault KV v2 CAS credential delivery for the
Kubernetes/Helm-delivered Accounts PostgreSQL database.

This role does **not** provision cloud infrastructure, modify Kubernetes
manifests/GitOps declarations, touch legacy shared Vault paths
(`*/accounts/runtime`), run schema DDL/migrations, or repair missing tables
(missing table repair is owned by the guarded Accounts SQL repair Job).

## Target & Entrypoint

- **Generic entrypoint playbook**: `accounts_database_identity.yml` (`hosts: localhost`, `connection: local`).
- **Admin SQL transports**:
  - `psql`: direct TCP connection (isolated PG 18.7 containers, port-forwarded endpoints).
  - `kubectl_exec`: `kubectl exec -i` into a Kubernetes PostgreSQL pod using the authorized admin login.
- **Stage tags**: `preflight`, `reconcile`, `grants`, `verify`, `vault`.

## Preconditions

1. Target PostgreSQL cluster `system_identifier`, `database_oid`, and single
   clean `public.schema_migrations` version have been independently verified
   via read-only `files/preflight.sql`.
2. For mutating SQL stages (`accounts_db_identity_apply_reconcile` or
   `accounts_db_identity_apply_grants`), the caller supplies:
   - `accounts_db_identity_environment` (`sit` | `uat` | `prod`)
   - `accounts_db_identity_system_identifier`
   - `accounts_db_identity_database_oid`
   - `accounts_db_identity_expected_migration_version`
   - `accounts_db_identity_confirm: "APPLY-ACCOUNTS-DB-IDENTITY-<ENV>"`
3. For Vault KV v2 delivery (`accounts_db_identity_deliver_vault`), the caller
   supplies a short-lived OIDC-exchanged Vault token (`accounts_db_identity_vault_token`),
   an HTTPS Vault address (`accounts_db_identity_vault_address`), and a dedicated
   service path matching `<env>/services/<service>/<cluster>/<secret>` (for example
   `prod/services/web-saas-prod/prod-k3s-v6/accounts-db`). Legacy shared paths
   (`*/accounts/runtime`) are unconditionally rejected. Applying requires
   `accounts_db_identity_vault_apply: true` and
   `accounts_db_identity_vault_confirm: "APPLY-ACCOUNTS-DB-VAULT-<ENV>"`.
4. All passwords and tokens are supplied via runtime environment variables or
   stdin JSON (never defaulted, never passed in CLI `-v` arguments, never
   written to temporary files, and never emitted in receipts or logs).

## Complete Minimal-Privilege Grant Matrix

Derived directly from Accounts runtime source (`cmd/accountsvc`, `api`,
`internal/{store,service,tasksession,model,auth,agentserver,xrayconfig}`,
excluding `internal/migrate` and `*_test.go`):

- **Role flags (`accounts_runtime`)**: `LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT`, zero `pg_auth_members` memberships.
- **Database & schema**: `CONNECT` on `account`, `USAGE` on `public`, **no** `CREATE` on `public`, **no** `TEMP` on `account`.
- **55 non-RLS `public` tables**:
  - `SELECT, INSERT, UPDATE, DELETE` (5): `agents`, `billing_plans`, `email_recipient_leases`, `oauth_exchange_codes`, `sessions`.
  - `SELECT, INSERT, DELETE` (4): `admin_settings`, `email_blacklist`, `homepage_video_settings`, `sandbox_bindings`.
  - `SELECT, INSERT, UPDATE` (31): `account_billing_profiles`, `account_policy_snapshots`, `account_quota_states`, `audit_logs` (`FOR UPDATE`), `bridge_credentials`, `core_entitlement_decisions`, `email_campaigns`, `email_deliveries`, `email_management_settings`, `email_onboarding_steps`, `email_preferences`, `email_suppressions`, `node_health_snapshots`, `referral_rewards`, `referral_settlements`, `referrals` (`FOR UPDATE`), `sandbox_trials`, `stripe_webhook_events`, `subscription_extension_ledger`, `subscription_records`, `subscriptions`, `task_namespaces`, `task_runs`, `task_sessions`, `tenant_domains`, `tenant_memberships`, `tenants`, `traffic_minute_buckets`, `traffic_stat_checkpoints`, `users`, `xworkmate_profiles`.
  - `SELECT, INSERT` (13): `billing_ledger`, `core_idempotency_keys`, `email_preference_tokens`, `identities`, `referral_campaign_revisions`, `referral_codes`, `referral_payment_risks`, `referral_reward_campaign_snapshots` (inserted by `SECURITY INVOKER` trigger `snapshot_referral_campaign()`), `referral_reward_events`, `referral_settlement_items`, `referral_verified_invoices`, `scheduler_decisions`, `task_session_events`.
  - `INSERT` only (2): `core_usage_events`, `email_preference_events`.
- **Explicitly excluded tables** (zero runtime privileges): `schema_migrations`, `accounts_controlled_migration_history`, `rbac_roles`, `rbac_permissions`, `rbac_role_permissions`, `billing_source_sync_state`, `overlay_*`, and any unused `core_v1_*` tables. `public.mfa_reset_requests` is absent prior to Stage 4 and preserved untouched if already created by `sql/repairs/mfa-reset-requests.sql`.
- **12 existing RLS `public` tables** (statement-specific grants + idempotent permissive policies `accounts_runtime_<op>`):
  - `SELECT, INSERT` (3): `account_lifecycle_events`, `finance_operation_events`, `finance_refunds`.
  - `SELECT, INSERT, UPDATE` (9): `finance_invoices`, `finance_operations`, `finance_payments` (`FOR UPDATE`), `mfa_recovery_codes`, `network_team_members` (upsert), `network_teams` (upsert), `password_recovery_challenges`, `subscription_lifecycle_states`, `team_agent_enrollments`.
- **3 sequences (`USAGE, SELECT`)**: `finance_operation_events_id_seq`, `referral_campaign_revisions_revision_seq`, `sandbox_bindings_id_seq`.
- **Routines (`EXECUTE`)**: `public.expire_account_monthly_usage_reset(uuid, boolean)` (with `PUBLIC` and `auditor` `EXECUTE` revoked) plus the 8 live `public` DML trigger functions (`bump_version`, `keep_operator_proxy_pause`, `reject_account_lifecycle_event_mutation`, `reject_finance_fact_mutation`, `reject_referral_campaign_mutation`, `set_updated_at`, `snapshot_referral_campaign`, `validate_finance_invoice_subscription`), and conditionally `guard_pending_account_credentials`, `guard_pending_account_deletion`, `reject_user_hard_delete` when present.
- **`PUBLIC` & `auditor` hardening**:
  - `REVOKE CREATE ON SCHEMA public FROM PUBLIC` (preserving `USAGE` on `public` and `CONNECT` on `account` for existing roles).
  - `REVOKE TEMPORARY ON DATABASE account FROM PUBLIC` (preserving `TEMP` for `accounts_migration` if present; `postgres` superuser unaffected).
  - `auditor` hardened with `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT`, `GRANT pg_monitor TO auditor WITH INHERIT TRUE, SET FALSE`, `default_transaction_read_only = on`, `statement_timeout = '5s'`, `lock_timeout = '1s'`, `SELECT` only on `public.schema_migrations` (status metadata), and zero table/sequence write or sensitive-table privileges.

## Verification & Evidence

Run `files/verify-identities.py` (standalone or via `accounts_db_identity_run_verify: true`)
using **real TCP password logins** for both `accounts_runtime` and `auditor`.
Auditor deny checks execute inside `BEGIN READ WRITE` so isolation is proven
via real PostgreSQL privilege enforcement (`SQLSTATE 42501`), not merely
`default_transaction_read_only`.

Standalone example (isolated PG 18.7 drill):

```bash
ACCOUNTS_DB_RUNTIME_PASSWORD='...' psql -h 127.0.0.1 -p 55432 -U postgres -d account \
  -v system_identifier=<sysid> -v database_oid=<oid> \
  -v expected_migration_version=2026122501 \
  -v runtime_role=accounts_runtime -v auditor_role=auditor \
  -f roles/k8s_helm/accounts_database_identity/files/reconcile-identities.sql

psql -h 127.0.0.1 -p 55432 -U postgres -d account \
  -v system_identifier=<sysid> -v database_oid=<oid> \
  -v expected_migration_version=2026122501 \
  -v runtime_role=accounts_runtime \
  -f roles/k8s_helm/accounts_database_identity/files/runtime-grants.sql

ACCOUNTS_VERIFY_RUNTIME_PASSWORD='...' ACCOUNTS_VERIFY_AUDITOR_PASSWORD='...' \
  python3 roles/k8s_helm/accounts_database_identity/files/verify-identities.py \
  --host 127.0.0.1 --port 55432 --database account --sslmode disable
```

## Idempotency & Rollback Boundary

- `preflight.sql` runs in `BEGIN READ ONLY` and requires no rollback.
- `reconcile-identities.sql` and `runtime-grants.sql` run inside single
  transactions with post-condition assertions; any check failure rolls back
  atomically. Repeated runs converge cleanly without duplicating RLS policies
  or stripping `public.mfa_reset_requests`.
- `deliver-vault-credentials.py` previews by default, uses Vault KV v2 CAS,
  treats matching existing values as a no-op, and refuses conflicting values
  unless `overwrite: true` is explicitly set.
- **Rollback**: Existing workloads (`billing`, `xconnectController`, standby
  workloads) remain on legacy `prod/accounts/runtime` untouched. If an Accounts
  canary cutover fails, revert the Accounts GitOps workload declaration to its
  previous secret reference; do not delete the database or re-grant `PUBLIC`
  `CREATE` unless an emergency compatibility block is confirmed and documented.
