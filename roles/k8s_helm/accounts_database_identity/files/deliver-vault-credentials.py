#!/usr/bin/env python3
"""Controlled Vault KV v2 CAS credential delivery for Accounts dedicated DB login.

Follows vault_config_executor safety contracts:
  - Preview-by-default (`apply: false`).
  - Applying requires `apply: true` (JSON bool) AND exact confirmation token
    `APPLY-ACCOUNTS-DB-VAULT-<ENVIRONMENT>`.
  - Strict path allowlist: `<env>/services/<service>/<cluster>/<secret>` only
    (e.g. `prod/services/web-saas-prod/prod-k3s-v6/accounts-db`).
  - Explicitly refuses legacy shared runtime paths (`*/accounts/runtime`,
    `shared/*`, cross-environment paths, path traversal).
  - Refuses privileged or audit usernames (`postgres`, `root`, `admin`,
    `auditor`, `accounts_migration`, `operator`).
  - Writes `POSTGRES_USER`, `POSTGRES_PASSWORD`, and `DATABASE_URL` atomically
    using Vault KV v2 CAS on the read version. Never overwrites differing
    existing values unless `overwrite: true` (JSON bool).
  - Never prints passwords, DSNs, or Vault tokens in output or errors.
"""
import json
import re
import sys
from urllib.error import HTTPError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

ENVIRONMENTS = frozenset({"sit", "uat", "prod"})
MOUNT_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
DEDICATED_SERVICE_PATH_RE = re.compile(
    r"^(sit|uat|prod)/services/[a-z0-9][a-z0-9_.-]{0,62}/[a-z0-9][a-z0-9_.-]{0,62}/[a-z0-9][a-z0-9_.-]{0,62}$"
)
ROLE_RE = re.compile(r"^[a-z][a-z0-9_]{0,62}$")
DB_RE = re.compile(r"^[a-zA-Z0-9_-]{1,63}$")
FORBIDDEN_USERS = frozenset({
    "postgres",
    "root",
    "admin",
    "superuser",
    "auditor",
    "accounts_migration",
    "operator",
    "public",
})
VALID_SSLMODES = frozenset({"disable", "allow", "prefer", "require", "verify-ca", "verify-full"})


def strict_bool(req, key, default=False):
    val = req.get(key, default)
    if not isinstance(val, bool):
        raise ValueError(f"{key} must be a JSON boolean")
    return val


class VaultClient:
    def __init__(self, address, token, timeout=20):
        url = urlsplit(address)
        if (
            not url.hostname
            or url.username
            or url.password
            or url.path not in ("", "/")
            or url.query
            or url.fragment
            or not (url.scheme == "https" or (url.scheme == "http" and url.hostname == "127.0.0.1"))
        ):
            raise ValueError("explicit HTTPS Vault address required")
        if not isinstance(token, str) or not token:
            raise ValueError("short-lived runtime Vault token required")
        self.base = address.rstrip("/") + "/v1/"
        self.token = token
        self.timeout = timeout

    def call(self, method, path, payload=None, missing_ok=False):
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        req = Request(
            self.base + path,
            data=data,
            method=method,
            headers={"X-Vault-Token": self.token, "Content-Type": "application/json"},
        )
        try:
            with urlopen(req, timeout=self.timeout) as res:
                body = res.read()
                return json.loads(body) if body else {}
        except HTTPError as exc:
            if exc.code == 404 and missing_ok:
                return None
            raise RuntimeError(f"Vault {method} {path.split('/')[0]} failed with HTTP {exc.code}") from None

    def read(self, path):
        body = self.call("GET", path, missing_ok=True)
        return None if body is None else body.get("data", {})


def validate_dedicated_path(env, mount, path):
    if env not in ENVIRONMENTS:
        raise ValueError("environment must be one of sit/uat/prod")
    if not isinstance(mount, str) or not MOUNT_RE.fullmatch(mount):
        raise ValueError("invalid Vault KV mount")
    if not isinstance(path, str) or ".." in path or path.startswith("/") or path.endswith("/"):
        raise ValueError("invalid Vault KV path")
    if path.endswith("/accounts/runtime") or "/accounts/runtime" in path or path.startswith("shared/"):
        raise ValueError("legacy shared path is forbidden; use dedicated service path")
    match = DEDICATED_SERVICE_PATH_RE.fullmatch(path)
    if not match:
        raise ValueError("KV path must match <env>/services/<service>/<cluster>/<secret>")
    if match.group(1) != env:
        raise ValueError("cross-environment KV write rejected")


def build_fields(req):
    user = req.get("runtime_role", "")
    password = req.get("runtime_password", "")
    database = req.get("database", "")
    dsn_host = req.get("dsn_host", "")
    dsn_port = int(req.get("dsn_port", 5432))
    dsn_sslmode = req.get("dsn_sslmode", "require")

    if not isinstance(user, str) or not ROLE_RE.fullmatch(user) or user in FORBIDDEN_USERS:
        raise ValueError("dedicated non-privileged runtime_role required")
    if (
        not isinstance(password, str)
        or len(password) < 16
        or any(ch in password for ch in ("\x00", "\n", "\r", " ", "\t"))
    ):
        raise ValueError("runtime_password must be at least 16 non-whitespace characters")
    if not isinstance(database, str) or not DB_RE.fullmatch(database):
        raise ValueError("valid database name required")
    if not isinstance(dsn_host, str) or not dsn_host or any(c in dsn_host for c in ("/", "@", " ", "?", "#")):
        raise ValueError("valid dsn_host required")
    if not (1 <= dsn_port <= 65535):
        raise ValueError("valid dsn_port required")
    if dsn_sslmode not in VALID_SSLMODES:
        raise ValueError("invalid dsn_sslmode")

    encoded_user = quote(user, safe="")
    encoded_pw = quote(password, safe="")
    dsn = f"postgres://{encoded_user}:{encoded_pw}@{dsn_host}:{dsn_port}/{database}?sslmode={dsn_sslmode}"

    explicit_dsn = req.get("database_url")
    if explicit_dsn:
        parsed = urlsplit(explicit_dsn)
        if parsed.scheme not in ("postgres", "postgresql"):
            raise ValueError("database_url must use postgres/postgresql scheme")
        if parsed.username != user or parsed.password != password or parsed.path.lstrip("/") != database:
            raise ValueError("database_url credentials or database do not match runtime_role/password/database")
        dsn = explicit_dsn

    return {
        "POSTGRES_USER": user,
        "POSTGRES_PASSWORD": password,
        "DATABASE_URL": dsn,
    }


def run(req, vault=None):
    if not isinstance(req, dict):
        raise ValueError("request must be a JSON object")
    env = req.get("environment", "")
    mount = req.get("mount", "kv")
    path = req.get("path", "")
    validate_dedicated_path(env, mount, path)

    apply_flag = strict_bool(req, "apply", False)
    overwrite = strict_bool(req, "overwrite", False)
    expected_confirm = f"APPLY-ACCOUNTS-DB-VAULT-{env.upper()}"
    if apply_flag and req.get("confirm") != expected_confirm:
        raise ValueError("apply requires the exact confirmation token")

    fields = build_fields(req)
    vault = vault or VaultClient(req.get("address", ""), req.get("token", ""))

    current = vault.read(f"{mount}/data/{path}")
    existing_data = (current or {}).get("data") or {}
    version_before = ((current or {}).get("metadata") or {}).get("version", 0)

    pending = []
    conflicts = []
    for key in sorted(fields):
        if key not in existing_data:
            pending.append(key)
        elif existing_data[key] != fields[key]:
            if overwrite:
                pending.append(key)
            else:
                conflicts.append(key)

    if conflicts:
        raise ValueError(
            "existing_secret_conflict_requires_overwrite: " + ",".join(sorted(conflicts))
        )

    version_after = version_before
    if apply_flag and pending:
        merged = dict(existing_data)
        for key in pending:
            merged[key] = fields[key]
        resp = vault.call("POST", f"{mount}/data/{path}", {"options": {"cas": version_before}, "data": merged})
        version_after = ((resp or {}).get("data") or {}).get("version", version_before + 1)

    return {
        "operation": "accounts_db_vault_delivery",
        "environment": env,
        "path": f"{mount}/data/{path}",
        "created": current is None,
        "version_before": version_before,
        "version_after": version_after if apply_flag else None,
        "pending_fields": sorted(pending),
        "applied": apply_flag,
        "changed": len(pending) if apply_flag else 0,
    }


def main():
    try:
        req = json.load(sys.stdin)
        receipt = run(req)
    except (ValueError, KeyError, RuntimeError) as exc:
        print(json.dumps({"status": "failed", "error": str(exc)}, sort_keys=True))
        sys.exit(1)
    print(json.dumps(receipt, sort_keys=True))


if __name__ == "__main__":
    main()
