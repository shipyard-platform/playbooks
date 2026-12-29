#!/usr/bin/env python3
"""Zero-disk runtime Vault KV v2 reference resolver for XWorkmate Phase 3.

Security invariants:
  - Accepts ONLY canonical references matching:
      vault://kv/<env>/users/<tenantId>/<accountId>/<category>#<KEY>
  - Enforces <env> in {sit, uat, prod} matching --env.
  - Enforces <tenantId> == --tenant-id and <accountId> == --account-id.
  - Enforces <category> in {cli, mcp, backup, pqc-kek}.
  - Rejects kv/shared, path traversal ('..', '%2e'), wildcards, or query strings.
  - Reads VAULT_TOKEN exclusively from process environment (never CLI args/files).
  - Never writes any secret value or .env file to disk.
  - Redacts VAULT_TOKEN and resolved secret values from all stderr error messages.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

ALLOWED_ENVS = frozenset({"sit", "uat", "prod"})
ALLOWED_CATEGORIES = frozenset({"cli", "mcp", "backup", "pqc-kek"})
SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SAFE_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
VAULT_REF_RE = re.compile(
    r"^vault://kv/(?P<env>[^/]+)/users/(?P<tenant>[^/]+)/(?P<account>[^/]+)/(?P<category>[^/#?]+)#(?P<key>[^#?/\s]+)$"
)
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


class VaultRefError(ValueError):
    """Raised when Vault reference validation, scoping, or retrieval fails."""


def _redact(text: str, secrets: list[str]) -> str:
    redacted = text
    for secret in secrets:
        if secret and len(secret) >= 4:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


def _validate_vault_addr(addr: str) -> str:
    cleaned = addr.strip().rstrip("/")
    parsed = urllib.parse.urlparse(cleaned)
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        raise VaultRefError("VAULT_ADDR must be a valid https:// URL (or loopback http://)")
    if parsed.scheme == "http" and parsed.hostname not in LOOPBACK_HOSTS:
        raise VaultRefError("Refusing non-TLS VAULT_ADDR for non-loopback host")
    if parsed.username or parsed.password:
        raise VaultRefError("VAULT_ADDR must not contain embedded credentials")
    return cleaned


def _parse_and_validate_ref(
    ref_url: str, expected_env: str, expected_tenant: str, expected_account: str
) -> dict[str, str]:
    raw = ref_url.strip()
    lowered = raw.lower()
    if "kv/shared" in lowered:
        raise VaultRefError("Forbidden kv/shared path rejected")
    if ".." in raw or "%2e" in lowered or "%2f" in lowered or "*" in raw:
        raise VaultRefError("Path traversal, encoded separator, or wildcard rejected")
    match = VAULT_REF_RE.match(raw)
    if not match:
        raise VaultRefError(
            "Invalid Vault reference format; expected "
            "vault://kv/<env>/users/<tenantId>/<accountId>/<category>#<KEY>"
        )

    env = match.group("env")
    tenant = match.group("tenant")
    account = match.group("account")
    category = match.group("category")
    key = match.group("key")

    if env not in ALLOWED_ENVS:
        raise VaultRefError(f"Vault reference env '{env}' is not allowlisted")
    if env != expected_env:
        raise VaultRefError(
            f"Cross-environment Vault reference rejected (ref={env}, expected={expected_env})"
        )
    if not SAFE_SEGMENT_RE.match(tenant) or not SAFE_SEGMENT_RE.match(account):
        raise VaultRefError("Invalid tenant or account segment in Vault reference")
    if tenant != expected_tenant:
        raise VaultRefError("Cross-tenant Vault reference rejected")
    if account != expected_account:
        raise VaultRefError("Cross-account Vault reference rejected")
    if category not in ALLOWED_CATEGORIES:
        raise VaultRefError(f"Vault category '{category}' is not allowlisted")
    if not SAFE_KEY_RE.match(key):
        raise VaultRefError(f"Invalid secret key name '{key}'")

    return {
        "env": env,
        "tenant": tenant,
        "account": account,
        "category": category,
        "key": key,
        "kv_path": f"kv/{env}/users/{tenant}/{account}/{category}",
        "api_path": f"/v1/kv/data/{env}/users/{tenant}/{account}/{category}",
    }


def _fetch_kv_http(
    vault_addr: str, vault_token: str, api_path: str, timeout: int
) -> dict[str, Any]:
    url = f"{vault_addr}{api_path}"
    req = urllib.request.Request(
        url,
        headers={
            "X-Vault-Token": vault_token,
            "Accept": "application/json",
            "User-Agent": "xworkmate-dev-env-vault-resolver/1.0",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
            body = resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        raise VaultRefError(f"Vault HTTP {exc.code} reading {api_path}") from exc
    except urllib.error.URLError as exc:
        raise VaultRefError(
            _redact(f"Vault network error reading {api_path}: {exc.reason}", [vault_token])
        ) from exc

    payload = json.loads(body or "{}")
    data = payload.get("data", {}).get("data")
    if not isinstance(data, dict):
        raise VaultRefError(f"Vault KV v2 response missing data.data at {api_path}")
    return data


def _fetch_kv_cli(
    vault_addr: str, vault_token: str, kv_path: str, timeout: int
) -> dict[str, Any]:
    child_env = {
        "PATH": os.environ.get("PATH", ""),
        "VAULT_ADDR": vault_addr,
        "VAULT_TOKEN": vault_token,
    }
    proc = subprocess.run(
        ["vault", "kv", "get", "-format=json", kv_path],
        env=child_env,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if proc.returncode != 0:
        raise VaultRefError(
            _redact(
                f"vault kv get failed for {kv_path} (rc={proc.returncode})",
                [vault_token],
            )
        )
    payload = json.loads(proc.stdout or "{}")
    data = payload.get("data", {}).get("data")
    if not isinstance(data, dict):
        raise VaultRefError(f"Vault KV v2 CLI response missing data.data at {kv_path}")
    return data


def resolve_refs(
    refs: list[dict[str, str]],
    env_name: str,
    tenant_id: str,
    account_id: str,
    vault_addr: str,
    vault_token: str,
    transport: str = "http",
    timeout: int = 15,
) -> dict[str, Any]:
    if env_name not in ALLOWED_ENVS:
        raise VaultRefError(f"Invalid env '{env_name}'; expected one of {sorted(ALLOWED_ENVS)}")
    if not SAFE_SEGMENT_RE.match(tenant_id) or not SAFE_SEGMENT_RE.match(account_id):
        raise VaultRefError("Invalid --tenant-id or --account-id")
    if not vault_token or not vault_token.strip():
        raise VaultRefError("VAULT_TOKEN environment variable is required")
    if not isinstance(refs, list):
        raise VaultRefError("refs JSON must be a list")

    validated_addr = _validate_vault_addr(vault_addr)
    parsed_refs: list[tuple[str, dict[str, str]]] = []
    for item in refs:
        if not isinstance(item, dict):
            raise VaultRefError("Each ref entry must be an object with 'key' and 'vaultPath'")
        target_key = str(item.get("key", "")).strip()
        vault_path = str(item.get("vaultPath") or item.get("vault_path") or "").strip()
        if not SAFE_KEY_RE.match(target_key):
            raise VaultRefError(f"Invalid target env key '{target_key}'")
        parsed = _parse_and_validate_ref(vault_path, env_name, tenant_id, account_id)
        parsed_refs.append((target_key, parsed))

    cache: dict[str, dict[str, Any]] = {}
    env_values: dict[str, str] = {}
    resolved_keys: list[str] = []
    secret_values: list[str] = [vault_token]

    for target_key, meta in parsed_refs:
        cache_key = meta["kv_path"]
        if cache_key not in cache:
            if transport == "http":
                cache[cache_key] = _fetch_kv_http(
                    validated_addr, vault_token, meta["api_path"], timeout
                )
            elif transport == "cli":
                cache[cache_key] = _fetch_kv_cli(
                    validated_addr, vault_token, meta["kv_path"], timeout
                )
            else:
                raise VaultRefError(f"Unsupported transport '{transport}'")

        kv_data = cache[cache_key]
        if meta["key"] not in kv_data:
            raise VaultRefError(
                f"Key '{meta['key']}' not found at {meta['kv_path']}"
            )
        value = str(kv_data[meta["key"]])
        secret_values.append(value)
        env_values[target_key] = value
        resolved_keys.append(target_key)

    return {
        "ok": True,
        "env": env_name,
        "tenant_id": tenant_id,
        "account_id": account_id,
        "resolved_keys": sorted(set(resolved_keys)),
        "resolved_count": len(resolved_keys),
        "values": env_values,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Resolve scoped XWorkmate Vault KV v2 references strictly in memory"
    )
    parser.add_argument("--env", required=True, choices=sorted(ALLOWED_ENVS))
    parser.add_argument("--tenant-id", required=True)
    parser.add_argument("--account-id", required=True)
    parser.add_argument("--vault-addr", default=os.environ.get("VAULT_ADDR", ""))
    parser.add_argument("--refs-json", required=True, help="JSON list of {key, vaultPath}")
    parser.add_argument("--transport", default="http", choices=("http", "cli"))
    parser.add_argument("--timeout", type=int, default=15)
    args = parser.parse_args(argv)

    vault_token = os.environ.get("VAULT_TOKEN", "")
    try:
        refs = json.loads(args.refs_json)
        result = resolve_refs(
            refs=refs,
            env_name=args.env,
            tenant_id=args.tenant_id,
            account_id=args.account_id,
            vault_addr=args.vault_addr,
            vault_token=vault_token,
            transport=args.transport,
            timeout=args.timeout,
        )
    except (VaultRefError, json.JSONDecodeError, OSError, subprocess.SubprocessError) as exc:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": _redact(str(exc), [vault_token]),
                }
            ),
            file=sys.stderr,
        )
        return 2

    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
