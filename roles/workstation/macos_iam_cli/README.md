# macOS Unified IAM CLI (`workstation/macos_iam_cli`)

Installs the generic `~/.local/bin/iam-cli` wrapper and non-sensitive profile
metadata (`~/.config/iam-cli/profile.env` and `providers.json`, mode `0600`) for
Vault OIDC CLI login and zero-disk-secret subshell execution.

No production domains, environments, account IDs, or secrets are hardcoded in
role defaults. Supply plaintext profile values from GitOps declarations (for
example `resources/svc.plus/prod/iam/macos-cli-profiles.yaml`).

## Subcommands

- `iam-cli login`: runs `vault login -method=oidc -path=<mount> role=<role>` (uses `http://localhost:8250/oidc/callback`).
- `iam-cli exec <provider> -- <cmd...>`: fetches short-lived Vault STS/GCP tokens (`vault_aws_sts`, `vault_gcp_token`) or KV v2 fields (`vault_kv_env`) into an isolated child process environment only. Never writes secrets to `~/.zshrc`, `~/.aws/credentials`, or disk; never prints secret values.
- `iam-cli cf-login <hostname>`: runs `cloudflared access login https://<hostname>`.
- `iam-cli status`: checks installed CLIs and prints non-sensitive Vault token TTL, renewal state, and policies (never prints token ID or accessor).

## Ownership & Safety

- Does not modify `~/.zshrc`, `~/.bashrc`, `~/.aws/credentials`, or cloud/cluster resources.
- Fails closed on missing/invalid `VAULT_ADDR`, unknown providers, inline secret keys in provider definitions, or missing Vault fields.
