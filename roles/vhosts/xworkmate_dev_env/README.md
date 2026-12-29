# `roles/vhosts/xworkmate_dev_env`

Cross-OS, idempotent developer tool environment reconciliation role for **XWorkmate Phase 2**.
It maps platform-agnostic logical tool IDs from `files/tool-catalog.yaml` across:

- **macOS (`darwin`)**: `community.general.homebrew` / `community.general.homebrew_cask` / `mise`, zero unconfirmed `sudo`, `--check --diff` safe.
- **Linux / Cloud-Web (`linux`)**: **ADR-03 strictly enforced** — **zero `sudo`**, `become: false`, **no `apt`/`dnf`/`yum`**, installs exclusively inside tenant-scoped `xworkmate_dev_env_mise_root` (`/mnt/xworkmate/tenants/<tenantId>/<accountId>/env/mise`), and emits a scoped `env.sh` inside that directory (never touches `/etc` or `/usr/local`).
- **Windows (`windows`)**: Renders validated JSON/YAML desired-env manifests for the native PowerShell reconciler (`files/xworkmate-env-reconcile.ps1`, using `winget` / `scoop` / `mise` with argument arrays and explicit `-AllowApply` gating). Optional WSL2 users can run `local-linux.yml` directly inside WSL2.

> **Repository layout note**: Placed under `roles/vhosts/xworkmate_dev_env/` to comply with `tests/test_repository_layout.py` (which restricts `roles/` to `docker`, `k8s_helm`, `saas`, `vhosts`). Entry playbooks `local-darwin.yml` and `local-linux.yml` live at the repository root.

## Architectural Decisions & Security Invariants

1. **ADR-03 (Zero-`sudo` Cloud-Web / Linux)**:
   - Every task runs with `become: false`.
   - Mutating Linux runs refuse to execute as `root` and reject any `mise_root` under system directories (`/etc`, `/usr`, `/bin`, `/sbin`, `/lib`, `/lib64`, `/var`, `/opt`, `/root`, `/boot`, `/proc`, `/sys`, `/dev`).
   - For `edition: cloud-web` (default), `xworkmate_dev_env_mise_root` must match `^/mnt/xworkmate/tenants/[^/]+/[^/]+/env/mise$`.
   - No system package managers (`apt`, `apt-get`, `dnf`, `yum`, `zypper`, `apk`, `pacman`) are permitted in tasks or `tool-catalog.yaml`.
   - Docker on Linux installs only the static **Docker CLI client** (daemon installation is out of scope without root).
2. **Dry-Run Default**: `xworkmate_dev_env_dry_run` defaults to `true`. Applying changes requires passing `-e xworkmate_dev_env_dry_run=false` (and on Windows, `-DryRun:$false -AllowApply`).
3. **Zero Plaintext Secrets / Path Hygiene**: `files/resolve_catalog.py` and `files/xworkmate-env-reconcile.ps1` reject secret/token/password keys, `.env` assignments, credentialed Git remotes (`https://user:pass@host`), unnormalized absolute user paths (`/Users/`, `/home/`, `C:\Users\`), and unknown fields.
4. **Immutable Pinning & Checksums**:
   - Dynamic `daily-build` URLs are banned by both `files/resolve_catalog.py` and `files/reconcile_linux.py`.
   - Binary entries without a verified 64-hex SHA-256 digest carry explicit `UNPINNED_SHA256_REQUIRED_BEFORE_APPLY_*` markers and **fail closed** during download unless a verified 64-hex digest is provided via `xworkmate_dev_env_sha256_overrides` (or `xworkmate_dev_env_mise_sha256` when bootstrapping `mise` itself).

## Covered Core CLIs (23 logical tool IDs)

`git`, `node`, `pnpm`, `python3`, `uv`, `go`, `rustc`, `cargo`, `flutter`, `dart`, `docker`, `kubectl`, `helm`, `terraform`, `packer`, `ansible`, `gh`, `gcloud`, `aws`, `vault`, `jq`, `ripgrep`, `fd`.

## Input Variables (`defaults/main.yml`)

| Variable | Default | Notes |
| --- | --- | --- |
| `xworkmate_dev_env_mode` | `"user_scoped"` | `"user_scoped"` (Linux/Cloud-Web) or `"local_workstation"` (macOS). |
| `xworkmate_dev_env_dry_run` | `true` | Safe default; emits plan only. |
| `xworkmate_dev_env_target_os` | `""` | Optional override: `"darwin"`, `"linux"`, or `"windows"`. |
| `xworkmate_dev_env_edition` | `"cloud-web"` | `"cloud-web"`, `"local-linux"`, or `"desktop"`. |
| `xworkmate_dev_env_cloud_web_strict_path` | `true` | Enforces `/mnt/xworkmate/tenants/<tenantId>/<accountId>/env/mise` on Cloud-Web Linux. |
| `xworkmate_dev_env_mise_root` | `""` | **Required** for Linux. Never defaults to a system path or hardcoded tenant. |
| `xworkmate_dev_env_catalog_path` | `{{ role_path }}/files/tool-catalog.yaml` | Shared tool catalog path. |
| `xworkmate_dev_env_sha256_overrides` | `{}` | Map of `<tool_id>: { amd64|arm64: "<64-hex-sha256>" }`. |
| `xworkmate_dev_env_desired` | `{ tools: [], skills: [], plugins: [] }` | Matches `xworkmate.env.desired.get` RPC schema. |
| `xworkmate_dev_env_darwin_prefer_mise` | `true` | Install `mise`-mapped tools on macOS. |
| `xworkmate_dev_env_darwin_update_homebrew` | `false` | Opt-in Homebrew index update. |
| `xworkmate_dev_env_windows_manifest_dir` | `""` | **Required** when running `windows_manifest.yml`. |
| `xworkmate_dev_env_windows_preferred_manager` | `"auto"` | `"auto"`, `"winget"`, `"scoop"`, or `"mise"`. |

## Dependencies

- Ansible Core `>= 2.16`
- `community.general` (for `homebrew` and `homebrew_cask` on macOS)
- Python 3 + `PyYAML` (already present with Ansible) for `files/resolve_catalog.py`
- Python 3 stdlib only for `files/reconcile_linux.py`
- PowerShell 5.1+ / `pwsh` 7+ on native Windows hosts

## Execution Examples

### macOS (`local-darwin.yml` via `ansible-pull` or local checkout)

```bash
# Dry-run plan preview (read-only)
ansible-pull -U https://github.com/shipyard-platform/playbooks.git \
  -C main -d "$HOME/.local/share/xworkmate/playbooks" \
  -i localhost, local-darwin.yml --check --diff \
  -e @desired-env.json

# Apply approved desired profile
ansible-playbook -i localhost, local-darwin.yml \
  -e xworkmate_dev_env_dry_run=false \
  -e @desired-env.json
```

### Linux / Cloud-Web (`local-linux.yml`, ADR-03 zero-sudo)

```bash
# Dry-run plan preview (unprivileged user)
ansible-pull -U https://github.com/shipyard-platform/playbooks.git \
  -C main -d "$MISE_ROOT/playbooks" \
  -i localhost, local-linux.yml --check --diff \
  -e xworkmate_dev_env_mise_root=/mnt/xworkmate/tenants/<tenantId>/<accountId>/env/mise \
  -e @desired-env.json

# Apply into user-scoped mise_root
ansible-playbook -i localhost, local-linux.yml \
  -e xworkmate_dev_env_dry_run=false \
  -e xworkmate_dev_env_mise_root=/mnt/xworkmate/tenants/<tenantId>/<accountId>/env/mise \
  -e @desired-env.json

# Activate scoped PATH in current shell
. /mnt/xworkmate/tenants/<tenantId>/<accountId>/env/mise/env.sh
```

> On personal Linux workstations (outside Cloud-Web tenant mounts), pass `-e xworkmate_dev_env_edition=local-linux -e xworkmate_dev_env_mise_root="$HOME/.local/share/xworkmate/mise"`.

### Native Windows PowerShell (`files/xworkmate-env-reconcile.ps1`)

```powershell
# Dry-run plan preview (default; exit 0)
pwsh -NoProfile -File roles/vhosts/xworkmate_dev_env/files/xworkmate-env-reconcile.ps1 `
  -DryRun `
  -CatalogPath roles/vhosts/xworkmate_dev_env/files/tool-catalog.yaml `
  -DesiredPath .\xworkmate-desired-env.json

# Apply with explicit confirmation gate (without -AllowApply, exits 3)
pwsh -NoProfile -File roles/vhosts/xworkmate_dev_env/files/xworkmate-env-reconcile.ps1 `
  -DryRun:$false -AllowApply `
  -CatalogPath roles/vhosts/xworkmate_dev_env/files/tool-catalog.yaml `
  -DesiredPath .\xworkmate-desired-env.json `
  -PreferredManager auto
```

Exit codes: `0` success / clean dry-run, `1` tool install failure, `2` invalid input or security rejection, `3` apply attempted without `-AllowApply`.

### Optional WSL2 on Windows

Inside WSL2, run `local-linux.yml` with `-e xworkmate_dev_env_edition=local-linux -e xworkmate_dev_env_mise_root="$HOME/.local/share/xworkmate/mise"`.

## Tags

- `always`: input assertions, platform resolution, and catalog validation.
- `install`: tool installation tasks (Homebrew / `mise` / verified binary).
- `configure`: user-scoped directory creation, `env.sh` rendering, and Windows manifest export.
- `validate`: binary reachability checks, `env.sh` existence, and ADR-03 `sudo_required == false` assertion.
- `vault`: Phase 3 Vault KV v2 policy/JWT role rendering and zero-disk in-memory secret injection.

## Phase 3: Vault KV v2 Per-Account Isolation & Zero-Disk Injection

Disabled by default (`xworkmate_vault_user_kv_enabled: false`). When enabled:

- **Path contract**: `kv/<env>/users/<tenantId>/<accountId>/{cli,mcp,backup,pqc-kek}` with a single explicit `xworkmate_vault_env` in `sit|uat|prod`. Zero `kv/shared`, zero cross-env/cross-tenant/cross-account wildcards.
- **Policy & JWT/OIDC role templates**:
  - `templates/vault-user-kv-policy.hcl.j2` binds Vault identity entity metadata (`{{identity.entity.metadata.tenant_id}}` and `{{identity.entity.metadata.account_id}}`) to exact KV v2 categories.
  - `templates/vault-user-jwt-role.json.j2` enforces `token_ttl: "15m"`, `token_max_ttl: "15m"`, `token_no_default_policy: true`, `bound_audiences`, and `claim_mappings` for `tenant_id` and `account_id`.
- **Zero-disk runtime injection (`tasks/vault_inject.yml` + `files/resolve_vault_refs.py`)**:
  - Reads short-lived `VAULT_TOKEN` exclusively from process env (never CLI args or files).
  - Resolves `vault://kv/<env>/users/<tenantId>/<accountId>/<category>#<KEY>` strictly in memory via HTTPS (or loopback HTTP for tests) / `vault kv get` arg array.
  - Every task touching tokens or secret values sets `no_log: true` and `cacheable: false` (preventing fact-cache persistence to `/tmp/ansible_facts`).
  - Never writes `.env` or temp secret files to disk; redacts tokens and secret values from all stderr errors.

| Phase 3 Variable | Default | Notes |
| --- | --- | --- |
| `xworkmate_vault_user_kv_enabled` | `false` | Opt-in gate for `tasks/vault_inject.yml`. |
| `xworkmate_vault_env` | `""` | **Required** when enabled: `sit`, `uat`, or `prod`. |
| `xworkmate_vault_addr` | `""` | HTTPS Vault URL (or `VAULT_ADDR` env var). |
| `xworkmate_vault_transport` | `"http"` | `"http"` (stdlib) or `"cli"` (`vault kv get`). |
| `xworkmate_vault_token_ttl` | `"15m"` | Must be `<= 15m` (`900s`). |
| `xworkmate_vault_token_max_ttl` | `"15m"` | Must be `<= 15m` (`900s`). |
| `xworkmate_vault_jwt_bound_audiences` | `["xworkmate-bridge"]` | Bound JWT audiences. |
| `xworkmate_vault_render_policies` | `false` | Renders HCL policy + JWT role JSON when `xworkmate_vault_policy_output_dir` is set. |
| `xworkmate_vault_refs` | `[]` | List of `{ key, vaultPath }` references resolved in memory only. |

## Rollback

- **Linux / Cloud-Web**: Everything is strictly isolated inside `xworkmate_dev_env_mise_root`. To roll back, stop sourcing `<mise_root>/env.sh` and remove or restore `<mise_root>` from your pre-apply snapshot (no `/etc`, `/usr/local`, or system packages were modified).
- **macOS**: Uninstall added formulae/casks with `brew uninstall <pkg>` or remove pinned versions via `mise uninstall <tool>@<version>`.
- **Windows**: Remove installed packages via `winget uninstall --id <pkg>`, `scoop uninstall <pkg>`, or `mise uninstall <tool>@<version>`.
