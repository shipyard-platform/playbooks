# Zero-driven XConnect Gateway

`xconnect_gateway_environment` accepts `uat`, `prod`, or `shared`. Use the
`shared` value for a shared-services Gateway; its invitation and credentials
must still be supplied at runtime from a dedicated shared Vault path.

This is the canonical OS-level Gateway role. It installs reviewed Gateway and
external Xray artifacts, initializes protected local state, exchanges a
short-lived Zero invitation, reconciles signed Gateway configuration, starts
the WireGuard/Xray data plane, and keeps it synchronized through a systemd
timer.

Together with `vhosts/xconnect_one`, this forms the two Zero-driven roles:
Gateway is the relay/service role and One is the controlled-client role.

The role does not create cloud resources, VPCs, security groups, DNS records,
or Portal/Accounts data. Binary sources, TLS material, trust bundles, and
invitations are runtime inputs; GitOps remains limited to non-sensitive
topology and release selection.

## Overlay DNS on the Gateway

The shared Vault XConnect topology can enable the optional `dnsmasq` forwarder
on the Gateway. It listens only on the WireGuard interface/address, serves the
records generated from the latest signed WireGuard peer configuration, and
forwards all other names to the declared public recursive resolvers. Every
active One automatically gets `<device-id>.<zone>` using its assigned overlay
address; removed/revoked peers disappear on the next Gateway sync. Explicit
service aliases map a DNS name to a `device_id`, so the service IP follows that
One if its overlay address is reallocated.

On Gateway hosts, dnsmasq binds the Gateway's `xconzero0` interface. The
`xconone0` interface belongs to XConnect One clients and is configured
separately by the One resolver role.

For example, after the SecOPS One enrolls with device ID
`xconnect-linux-secops-shenlan-inspiron-5415-ops`, the Gateway sync reads its
allocated `/32` from the verified peer configuration and writes
`xconnect-linux-secops-shenlan-inspiron-5415-ops.shared.internal`. The declared
`internal-xworkmate-bridge.svc.plus` alias points to that same device ID. On
revocation, the next signed snapshot removes both records automatically.

The pipeline passes `xconnect_gateway_dns_*` values from the topology's `dns`
section. The role reads the Gateway's verified, generated WireGuard
configuration, atomically rebuilds dnsmasq's hosts file after each signed
configuration sync, and reloads dnsmasq when records change. XConnect One Linux
nodes receive the same resolver address and route-only domains; macOS clients
use `/etc/resolver/<domain>` because the native CLI does not change the host
resolver configuration.

`xconnect_gateway_trust_bundle_source` is the Gateway-owned public trust
material (for example Vault `kv/data/CICD/domains/svc.plus` field
`tls_trust_bundle_pem_b64` decoded by the caller). The role installs it at
`/etc/xconnect-gateway/ca.crt`. Set `xconnect_gateway_ca_fetch_dest` when the
controller must fetch that public CA for a subsequent `vhosts/xconnect_one`
deployment. Only the public CA is fetched; the Gateway TLS private key never
leaves the Gateway/Vault boundary. One must consume this handoff and must not
generate its own CA.

## Shared Caddy frontend

For a host that also runs Agent Proxy, set:

```yaml
xconnect_gateway_frontend: caddy-unix-h2c
xconnect_gateway_listen_socket: /run/xconnect-gateway/xray.sock
xconnect_gateway_socket_group: caddy
```

The Gateway Xray then uses its own runtime configuration and Unix socket. It
does not bind TCP `443` and does not reuse Agent Proxy's
`/usr/local/etc/xray/config.json` or `/dev/shm/xray.sock`. Configure the
`vhosts/xconnect_gateway` role with `xconnect_gateway_caddy_enabled: true` to add the
`/xconnect` route beside Agent Proxy's existing `/split` route. Caddy remains
the only TLS listener on TCP `443`.

The Accounts signed Gateway transport must carry the same non-sensitive
frontend contract (`frontend: caddy-unix-h2c` and `listen_socket`). The VLESS
UUID remains runtime-signed and is never placed in Caddy or GitOps.

## Optional Cloudflare Zero Trust Access (Free)

Cloudflare Access wiring is disabled by default
(`xconnect_gateway_cf_access_enabled: false`), leaving existing deployments and
rendered systemd units unchanged.

When enabled, configure one or both modes explicitly (no defaults for domains,
environments, account IDs, or Vault paths):

- **Inbound JWT verification**: set both `xconnect_gateway_cf_access_team_domain`
  (bare FQDN, e.g. from GitOps `zero-trust-access.yaml`) and
  `xconnect_gateway_cf_access_aud` (comma-separated AUD tags).
- **Outbound Service Token**: set `xconnect_gateway_cf_access_vault_kv_path` to
  an explicit KV v2 data path (for example `kv/data/<env>/xconnect-gateway/cf-access`)
  containing `CF_ACCESS_CLIENT_ID` and `CF_ACCESS_CLIENT_SECRET`, and provide
  `VAULT_ADDR` (HTTPS) and `VAULT_TOKEN` at runtime.

Validation fails closed on partial configuration, invalid paths, missing Vault
fields, or multi-line values. Secrets are fetched on `localhost` with
`no_log: true`, rendered only into a `0600` root-owned `EnvironmentFile`
(`xconnect_gateway_cf_access_env_path`, default
`/etc/xconnect-gateway/cf-access.env`) referenced by
`xconnect-gateway-sync.service`, and passed to `join`/`up` via task
`environment`. They are never written to `state.json`, Git, or stdout.
