# xworkmate_remote_desktop_node

Single-node **pure systemd** host convergence role (no Docker, no container runtime, no Caddy, no MausBot, no OpenClaw) for the `xworkmate-remote-desktop` stack:

- **Edge proxy**: Fluxgate `v0.2.2` (`:80` HTTP → HTTPS `308`, `:443` TLS with route table) + Certbot HTTP-01 standalone renewal hooks (`certbot.timer`). No Caddy, no MausBot, no OpenClaw.
- **Loopback backends** (strictly bound to `127.0.0.1`):
  - `xworkmate-bridge.service` (`127.0.0.1:8787`, `-listen 127.0.0.1:8787`, env from `0600` `/etc/xworkmate/bridge.env`)
  - `xworkmate-xvfb.service` (`:1` `1280x720x24` + `openbox` via `/usr/local/bin/xworkmate-xvfb-session`)
  - `xworkmate-remote-desktop.service` (`127.0.0.1:8090`, requires `xworkmate-xvfb.service`, token from `0600` `/opt/xworkmate/ai-desktop/secrets/xrd_token`)
  - `xworkmate-web.service` (non-root `xworkmate-web`, DSH `0.4.0-rc.1` / distro `v1.2.7`, `127.0.0.1:3000`, `DSH_HOME=/opt/xworkmate/web/dsh-home`, `--public-url` + `--trusted-host`)
- **Drift alignment**: `ansible-pull-xworkmate-remote-desktop.service` + `.timer` (`OnBootSec=2min`, `OnUnitActiveSec=15min`, `RandomizedDelaySec=60s`).

## Ownership & Security Boundaries

- **GitOps source of truth**: `resources/svc.plus/prod/gcp/xworkmate-remote-desktop.yaml` and `topology/prod/selfhost/xworkmate-remote-desktop.yaml` in `shipyard-platform/gitops`.
- **No plaintext secrets**: `/etc/xworkmate/bridge.env` and `/opt/xworkmate/ai-desktop/secrets/xrd_token` must be provisioned on-host (or via Vault agent) with mode `0600` before `configure`/`validate`. This role asserts their existence and permissions without reading or printing contents.
- **No hardcoded cloud identities**: `xworkmate_rd_domain` and `xworkmate_rd_nat1to1_ip` have empty defaults and must be supplied by CMDB/host_vars, environment (`/etc/xworkmate/pull-config.env`), or extra-vars.
- **No backward compatibility**: Explicitly asserts `caddy` and `mausbot` are not active. Blocks `/acp-server/*` with HTTP `410`.

## Key Variables (`defaults/main.yml`)

| Variable | Default | Purpose |
| --- | --- | --- |
| `xworkmate_rd_domain` | `""` (required) | Public FQDN served by Fluxgate and trusted by DSH Web |
| `xworkmate_rd_nat1to1_ip` | `""` (required when configuring remote-desktop) | VM public IP for WebRTC NAT 1:1 mapping (from CMDB/env, never hardcoded) |
| `xworkmate_rd_accounts_url` | `https://accounts.svc.plus` | Accounts base URL for Bridge/Remote Desktop |
| `xworkmate_rd_fluxgate_version` | `v0.2.2` | Pinned Fluxgate release tag |
| `xworkmate_rd_fluxgate_sha256` | `057201b4...6d458` | Verified linux/amd64 SHA-256 |
| `xworkmate_rd_bridge_release_tag` | `runtime-0922129732f7` | Pinned `xworkmate-bridge` release tag |
| `xworkmate_rd_bridge_sync_vault_token` | `false` | Opt-in non-echoing (`no_log`) sync of `BRIDGE_ACCOUNTS_SERVICE_TOKEN` from Vault |
| `xworkmate_rd_bridge_accounts_service_token_vault_path` | `kv/prod/accounts/runtime` | Vault KV v2 path holding `INTERNAL_SERVICE_TOKEN` |
| `xworkmate_rd_bridge_accounts_service_token_vault_key` | `INTERNAL_SERVICE_TOKEN` | Vault key injected as `BRIDGE_ACCOUNTS_SERVICE_TOKEN` |
| `xworkmate_rd_otel_collector_enabled` | `false` | Opt-in Pattern A co-located neutral OTel Collector (`vhosts/otel-collector`, loopback `127.0.0.1:4317` / `127.0.0.1:4318`) |
| `xworkmate_rd_bridge_otel_sdk_disabled` | `"true"` | Runtime OTel switch for `xworkmate-bridge` (set `"false"` only after Collector is healthy and `/etc/otel-collector/obs-ingest-auth.env` is provisioned) |
| `xworkmate_rd_bridge_otel_service_name` | `xworkmate-cloud` | `OTEL_SERVICE_NAME` written to `/etc/xworkmate/bridge.env` |
| `xworkmate_rd_bridge_otel_environment` | `""` | Optional `deployment.environment` added to `OTEL_RESOURCE_ATTRIBUTES` (never hardcoded to `prod`) |
| `xworkmate_rd_bridge_otel_service_version` | `v1.1.0` | `service.version` added to `OTEL_RESOURCE_ATTRIBUTES` |
| `xworkmate_rd_bridge_otel_protocol` | `grpc` | `OTEL_EXPORTER_OTLP_PROTOCOL` (`grpc` or `http/protobuf`) |
| `xworkmate_rd_bridge_otel_traces_endpoint` | `http://127.0.0.1:4317` | Loopback OTLP traces endpoint (Pattern A) |
| `xworkmate_rd_bridge_otel_metrics_endpoint` | `http://127.0.0.1:4317` | Loopback OTLP metrics endpoint (Pattern A) |
| `xworkmate_rd_bridge_otel_traces_sampler` | `parentbased_traceidratio` | `OTEL_TRACES_SAMPLER` |
| `xworkmate_rd_bridge_otel_traces_sampler_arg` | `"0.1"` | `OTEL_TRACES_SAMPLER_ARG` (`"1.0"` during short E2E checks) |
| `xworkmate_rd_remote_desktop_sha256` | `603e8c68...dee48` | Verified pure-Go linux/amd64 SHA-256 (`d415c1e`) |
| `xworkmate_rd_manage_binaries` | `true` | Download/verify binaries (disabled in pull drift mode) |
| `xworkmate_rd_manage_packages` | `true` | Install Xvfb/Openbox/GStreamer apt baseline |
| `xworkmate_rd_pull_enabled` | `true` | Install and enable `ansible-pull-xworkmate-remote-desktop.timer` |
| `xworkmate_rd_pull_repo_url` | `https://github.com/shipyard-platform/playbooks.git` | Git repository pulled by the timer |
| `xworkmate_rd_pull_checkout` | `main` | Git branch/tag/SHA to pull |
| `xworkmate_rd_pull_on_boot_sec` | `2min` | First pull delay after boot |
| `xworkmate_rd_pull_on_unit_active_sec` | `15min` | Recurring pull cadence |
| `xworkmate_rd_pull_randomized_delay_sec` | `60s` | Jitter to avoid thundering herd |

## Execution Examples

```bash
# Syntax check
ansible-playbook --syntax-check deploy_xworkmate_remote_desktop.yml
ansible-playbook --syntax-check pull_xworkmate_remote_desktop.yml

# Operator deployment with Terraform CMDB inventory
ansible-playbook -i inventory/terraform_cmdb.py deploy_xworkmate_remote_desktop.yml \
  -e xworkmate_rd_domain=xworkmate-remote-desktop.svc.plus \
  -e xworkmate_rd_nat1to1_ip=<from-cmdb>

# Targeted tags
ansible-playbook -i inventory/terraform_cmdb.py deploy_xworkmate_remote_desktop.yml --tags configure,validate
```

## Rollback

- **Fluxgate config drift**: `Fluxgatefile` is validated via `fluxgate validate --config /etc/fluxgate/Fluxgatefile` before SIGHUP reload; restore prior file and re-run `systemctl reload fluxgate`.
- **Disable pull timer**: `systemctl disable --now ansible-pull-xworkmate-remote-desktop.timer` (does not stop running services).
- **Binary rollback**: Replace pinned version/SHA in GitOps/playbook inputs and re-run with `--tags install,configure,validate`.
- **Telemetry rollback (Pattern A, independent)**: Set `xworkmate_rd_bridge_otel_sdk_disabled: "true"` (or `XWORKMATE_RD_BRIDGE_OTEL_SDK_DISABLED=true` in `/etc/xworkmate/pull-config.env`) and restart `xworkmate-bridge.service`. Disabling OTLP export keeps W3C `traceparent`/`tracestate`/`baggage` propagation intact and never affects ACP RPC, WebSocket `/acp`, or feature-flag/lane routing.
