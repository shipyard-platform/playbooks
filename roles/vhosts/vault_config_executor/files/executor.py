#!/usr/bin/env python3
"""Vault configuration executor (Playbooks owner).

Reads one JSON request on stdin and prints a redacted JSON receipt.
Operations (``operation``):
  ssh_ca        SSH secrets mount + CA + signing role (never regenerates a CA)
  jwt_contract  one JWT role and its ACL policy from a reviewed contract
  oidc_jwt_auth OIDC or JWT auth mount/config (e.g. ZITADEL) + optional role/policy
  kv_fields     set selected KV v2 fields (CAS; PUT only when path is absent)

Default is preview (``apply`` false): every operation reads live state and
reports the pending changes without writing. Values of KV fields, tokens and
CA private material are never printed.
"""
import json
import re
import sys
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

ENVIRONMENTS = {"sit", "uat", "prod"}
NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,62}$")
KV_PATH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_./-]{0,200}$")
FIELD = re.compile(r"^[A-Z][A-Z0-9_]{0,80}$")

# KV writes are confined to the selected environment's prefix. Legacy shared
# layouts are only allowed through this reviewed, exact (environment, mount,
# path) list; there is deliberately no caller-controlled bypass flag.
ENV_KV_PREFIX = {"sit": "sit/", "uat": "uat/", "prod": "prod/"}
REVIEWED_SHARED_KV_PATHS = frozenset()  # e.g. {("prod", "kv", "shared/x")} after owner review
REMOVED_KV_KEYS = ("allow_shared_path",)


def strict_bool(req, key, default=False):
    value = req.get(key, default)
    if not isinstance(value, bool):
        raise ValueError(f"{key} must be a JSON boolean")
    return value


class Vault:
    def __init__(self, address, token, timeout=20):
        url = urlsplit(address)
        if (not url.hostname or url.username or url.password or url.path not in ('', '/')
                or url.query or url.fragment or
                not (url.scheme == 'https' or (url.scheme == 'http' and url.hostname == '127.0.0.1'))):
            raise ValueError("explicit HTTPS Vault address required")
        if not token:
            raise ValueError("runtime Vault identity required")
        self.base = address.rstrip("/") + "/v1/"
        self.token = token
        self.timeout = timeout

    def call(self, method, path, payload=None, missing_ok=False):
        data = None if payload is None else json.dumps(payload).encode()
        req = Request(self.base + path, data=data, method=method,
                      headers={"X-Vault-Token": self.token, "Content-Type": "application/json"})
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


def common(req):
    if req.get("environment") not in ENVIRONMENTS:
        raise ValueError("environment must be one of sit/uat/prod")
    strict_bool(req, "apply")
    if req.get("apply") and req.get("confirm") != f"APPLY-VAULT-{req['operation'].upper()}-{req['environment'].upper()}":
        raise ValueError("apply requires the exact confirmation token")


# ---- ssh_ca -----------------------------------------------------------------
def ssh_ca(vault, req):
    mount, role, principal = req.get("mount", "ssh-client-signer"), req["role"], req["principal"]
    ttl = int(req.get("ttl_seconds", 1800))
    if not NAME.match(mount) or not NAME.match(role) or not re.match(r"^[a-z_][a-z0-9_-]{0,31}$", principal):
        raise ValueError("invalid mount, role or principal")
    if not 60 <= ttl <= 3600:
        raise ValueError("certificate ttl must be between 1m and 1h")
    desired = {"key_type": "ca", "allow_user_certificates": True, "allowed_users": principal,
               "default_user": principal, "allowed_extensions": "", "default_extensions": {},
               "ttl": ttl, "max_ttl": ttl, "algorithm_signer": "default"}
    pending = []
    mounts = vault.read("sys/mounts") or {}
    if f"{mount}/" not in mounts:
        pending.append(("POST", f"sys/mounts/{mount}", {"type": "ssh"}, "mount"))
        has_ca = False
    else:
        has_ca = bool((vault.read(f"{mount}/config/ca") or {}).get("public_key"))
    if not has_ca:
        pending.append(("POST", f"{mount}/config/ca", {"generate_signing_key": True, "key_type": "ed25519"}, "ca"))
    current = (vault.read(f"{mount}/roles/{role}") or {}) if has_ca else {}
    if any(current.get(k) != v for k, v in desired.items() if k != "default_extensions"):
        pending.append(("POST", f"{mount}/roles/{role}", desired, "role"))
    if req.get("apply"):
        for method, path, payload, _ in pending:
            vault.call(method, path, payload)
    public_key = (vault.read(f"{mount}/config/ca") or {}).get("public_key", "") if (has_ca or req.get("apply")) else ""
    return {"pending": [p[3] for p in pending], "ca_public_key": public_key}


# ---- jwt_contract -------------------------------------------------------------
def canonical_contract(contract):
    """Convert parsed GitOps YAML declarations to the Vault API contract."""
    if 'role_declaration' not in contract and 'policy_declaration' not in contract:
        return contract
    role_doc, policy_doc = contract['role_declaration'], contract['policy_declaration']
    if (role_doc.get('apiVersion') != 'security.gitops/v1alpha1' or
            role_doc.get('kind') != 'VaultJWTAuthRole' or
            policy_doc.get('apiVersion') != 'security.gitops/v1alpha1' or
            policy_doc.get('kind') != 'VaultACLPolicy'):
        raise ValueError('unsupported GitOps Vault declaration')
    name = role_doc.get('metadata', {}).get('name')
    if not name or policy_doc.get('metadata', {}).get('name') != name:
        raise ValueError('role and policy names must match')
    paths = policy_doc.get('spec', {}).get('paths')
    if not isinstance(paths, list) or not paths:
        raise ValueError('GitOps policy must contain explicit paths')
    rules = {}
    for entry in paths:
        if not isinstance(entry, dict) or set(entry) != {'path', 'capabilities'}:
            raise ValueError('unsupported GitOps policy path fields')
        path, capabilities = entry['path'], entry['capabilities']
        if not isinstance(path, str) or not path or path in rules or not isinstance(capabilities, list) or not capabilities:
            raise ValueError('invalid or duplicate GitOps policy path')
        rules[path] = {'capabilities': capabilities}
    return {'role_name': name, 'role': role_doc.get('spec', {}), 'policy': {'path': rules}}


def jwt_contract(vault, req):
    contract = canonical_contract(req["contract"])
    name, role, policy = contract["role_name"], contract["role"], contract["policy"]
    if not NAME.fullmatch(name) or name == 'root':
        raise ValueError("invalid role name")
    claims = role.get("bound_claims") or {}
    declared_environment = claims.get('environment')
    if declared_environment is not None:
        environments = declared_environment if isinstance(declared_environment, list) else [declared_environment]
        if req['environment'] not in environments or any(env != req['environment'] for env in environments):
            raise ValueError('role environment does not match the selected environment')
    workflows = [claims[k] for k in ('workflow_ref', 'job_workflow_ref') if claims.get(k)]
    if not claims.get("ref") or not workflows:
        raise ValueError("ref and exact workflow_ref or job_workflow_ref bindings are required")
    for workflow in workflows:
        for ref in workflow if isinstance(workflow, list) else [workflow]:
            if (not isinstance(ref, str) or '@' not in ref or
                    any(c in ref.split('@', 1)[0] for c in '*?[]')):
                raise ValueError("wildcard or invalid workflow names are forbidden")
    allowed = set(req.get("allowed_capabilities", ["read"]))
    for path, rule in (policy.get("path") or {}).items():
        scope = re.match(r'^kv/(?:data|metadata)/([^/]+)', path)
        if scope and any(c in scope.group(1) for c in '*+?[]{}'):
            raise ValueError('KV policy path must have an explicit environment or shared scope')
        scoped_path = re.match(r'^kv/(?:data|metadata)/(sit|uat|prod)(?:/|$)', path)
        if scoped_path and scoped_path.group(1) != req['environment']:
            raise ValueError('policy path belongs to a different environment')
        if not set(rule.get("capabilities", [])) <= allowed:
            raise ValueError(f"policy capability outside the allowed set for {path}")
    if not policy.get("path"):
        raise ValueError("policy must list explicit paths")
    if not isinstance(role.get('token_policies'), list) or set(role['token_policies']) != {name}:
        raise ValueError("role must reference its own policy only")
    mount = req.get("auth_mount", "jwt")
    if not NAME.fullmatch(mount):
        raise ValueError("invalid auth mount")
    pending = []
    policy_text = json.dumps(policy, sort_keys=True)
    current_policy = (vault.read(f"sys/policies/acl/{name}") or {}).get("policy")
    try:
        same_policy = current_policy is not None and json.loads(current_policy) == policy
    except ValueError:
        same_policy = False
    if not same_policy:
        pending.append(("PUT", f"sys/policies/acl/{name}", {"policy": policy_text}, "policy"))
    current = vault.read(f"auth/{mount}/role/{name}") or {}

    def norm(v, field):
        if field in ('token_ttl', 'token_max_ttl', 'token_explicit_max_ttl'):
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                return int(v)
            if isinstance(v, str):
                if v.isdecimal():
                    return int(v)
                parts = re.findall(r'(\d+)(h|m|s)', v)
                if parts and ''.join(a + b for a, b in parts) == v:
                    return sum(int(n) * {'h': 3600, 'm': 60, 's': 1}[unit] for n, unit in parts)
        return sorted(v) if isinstance(v, list) else v
    if any(norm(current.get(k), k) != norm(v, k) for k, v in role.items()):
        pending.append(("POST", f"auth/{mount}/role/{name}", role, "role"))
    if req.get("apply"):
        for method, path, payload, _ in pending:
            vault.call(method, path, payload)
    return {"role": name, "pending": [p[3] for p in pending]}


# ---- oidc_jwt_auth ------------------------------------------------------------
DEFAULT_AUTH_MOUNTS = {"oidc": "zitadel-oidc", "jwt": "jwt-zitadel"}
FORBIDDEN_INLINE_SECRET_KEYS = ("oidc_client_secret", "client_secret", "jwt_validation_pubkeys")
KV_DATA_PATH = re.compile(r"^([a-z0-9][a-z0-9_-]*)/data/([A-Za-z0-9][A-Za-z0-9_./-]{0,200})$")


def _validate_https_url(value, field, allow_loopback_http=False):
    if not isinstance(value, str) or not value or any(c.isspace() for c in value):
        raise ValueError(f"{field} must be a valid HTTPS URL")
    parsed = urlsplit(value)
    if parsed.username or parsed.password or parsed.fragment or not parsed.hostname:
        raise ValueError(f"{field} must not include credentials, fragments, or empty host")
    if parsed.scheme == "https":
        return value
    if allow_loopback_http and parsed.scheme == "http" and parsed.hostname in ("localhost", "127.0.0.1"):
        return value
    raise ValueError(f"{field} must use HTTPS")


def _validate_env_scoped_kv_data_path(kv_data_path, env):
    match = KV_DATA_PATH.fullmatch(kv_data_path or "")
    if not match or ".." in kv_data_path:
        raise ValueError("oidc_client_secret_kv_path must be an explicit KV v2 data path (<mount>/data/<path>)")
    mount, rel_path = match.group(1), match.group(2)
    allowed_prefixes = (ENV_KV_PREFIX[env], f"iam/{env}/")
    if not rel_path.startswith(allowed_prefixes) and (env, mount, rel_path) not in REVIEWED_SHARED_KV_PATHS:
        raise ValueError("OIDC client secret KV path must belong to the selected environment")
    for other, prefix in ENV_KV_PREFIX.items():
        if other != env and rel_path.startswith((prefix, f"iam/{other}/")):
            raise ValueError("cross-environment OIDC client secret KV read rejected")
    return kv_data_path


def _norm_auth_value(v, field):
    if field in ("token_ttl", "token_max_ttl", "token_explicit_max_ttl"):
        if isinstance(v, (int, float)) and not isinstance(v, bool):
            return int(v)
        if isinstance(v, str):
            if v.isdecimal():
                return int(v)
            parts = re.findall(r"(\d+)(h|m|s)", v)
            if parts and "".join(a + b for a, b in parts) == v:
                return sum(int(n) * {"h": 3600, "m": 60, "s": 1}[unit] for n, unit in parts)
    return sorted(v) if isinstance(v, list) else v


def _validate_policy_and_role_env(name, role, policy, env, allowed_capabilities):
    if not NAME.fullmatch(name) or name == "root":
        raise ValueError("invalid role name")
    if not policy.get("path"):
        raise ValueError("policy must list explicit paths")
    for path, rule in (policy.get("path") or {}).items():
        scope = re.match(r"^kv/(?:data|metadata)/([^/]+)", path)
        if scope and any(c in scope.group(1) for c in "*+?[]{} "):
            raise ValueError("KV policy path must have an explicit environment or shared scope")
        scoped_path = re.match(r"^kv/(?:data|metadata)/(?:iam/)?(sit|uat|prod)(?:/|$)", path)
        if scoped_path and scoped_path.group(1) != env:
            raise ValueError("policy path belongs to a different environment")
        if not set(rule.get("capabilities", [])) <= allowed_capabilities:
            raise ValueError(f"policy capability outside the allowed set for {path}")
    if not isinstance(role.get("token_policies"), list) or set(role["token_policies"]) != {name}:
        raise ValueError("role must reference its own policy only")


def oidc_jwt_auth(vault, req):
    auth_type = req.get("auth_type")
    if auth_type not in DEFAULT_AUTH_MOUNTS:
        raise ValueError("auth_type must be 'oidc' or 'jwt'")
    for key in FORBIDDEN_INLINE_SECRET_KEYS:
        if key in req:
            raise ValueError(f"{key} must not be passed inline; read secrets from Vault KV instead")
    mount = req.get("mount", DEFAULT_AUTH_MOUNTS[auth_type])
    if not isinstance(mount, str) or not NAME.fullmatch(mount):
        raise ValueError("invalid auth mount")

    config = {}
    if "oidc_discovery_url" in req and req["oidc_discovery_url"]:
        config["oidc_discovery_url"] = _validate_https_url(req["oidc_discovery_url"], "oidc_discovery_url")
    if "jwks_url" in req and req["jwks_url"]:
        config["jwks_url"] = _validate_https_url(req["jwks_url"], "jwks_url")
    if "bound_issuer" in req and req["bound_issuer"]:
        config["bound_issuer"] = _validate_https_url(req["bound_issuer"], "bound_issuer")
    if "default_role" in req and req["default_role"]:
        default_role = req["default_role"]
        if not isinstance(default_role, str) or not NAME.fullmatch(default_role):
            raise ValueError("invalid default_role")
        config["default_role"] = default_role
    if "oidc_response_mode" in req and req["oidc_response_mode"]:
        if req["oidc_response_mode"] not in ("query", "form_post"):
            raise ValueError("invalid oidc_response_mode")
        config["oidc_response_mode"] = req["oidc_response_mode"]

    rotate_secret = strict_bool(req, "rotate_client_secret", False)
    kv_path = None
    kv_field = "oidc_client_secret"

    if auth_type == "oidc":
        if "oidc_discovery_url" not in config:
            raise ValueError("oidc mount requires HTTPS oidc_discovery_url")
        client_id = req.get("oidc_client_id", "")
        if not isinstance(client_id, str) or not client_id.strip():
            raise ValueError("oidc mount requires non-empty oidc_client_id")
        config["oidc_client_id"] = client_id.strip()
        kv_path = _validate_env_scoped_kv_data_path(req.get("oidc_client_secret_kv_path", ""), req["environment"])
        kv_field = req.get("oidc_client_secret_kv_field", "oidc_client_secret")
        if not isinstance(kv_field, str) or not kv_field.strip() or any(c.isspace() for c in kv_field):
            raise ValueError("invalid oidc_client_secret_kv_field")
        kv_field = kv_field.strip()
    else:
        if req.get("oidc_client_secret_kv_path"):
            raise ValueError("jwt mount does not use oidc_client_secret_kv_path")
        if "oidc_discovery_url" not in config and "jwks_url" not in config:
            raise ValueError("jwt mount requires HTTPS oidc_discovery_url or jwks_url")

    role_name = ""
    role_pending = []
    contract_data = None
    if req.get("contract") is not None:
        contract = canonical_contract(req["contract"])
        role_name, role, policy = contract["role_name"], contract["role"], contract["policy"]
        allowed = set(req.get("allowed_capabilities", ["read"]))
        _validate_policy_and_role_env(role_name, role, policy, req["environment"], allowed)
        if role.get("role_type") != auth_type:
            raise ValueError(f"role_type must match auth_type '{auth_type}'")
        if not isinstance(role.get("user_claim"), str) or not role["user_claim"].strip():
            raise ValueError("role requires non-empty user_claim")
        audiences = role.get("bound_audiences")
        if not isinstance(audiences, list) or not audiences or not all(isinstance(a, str) and a.strip() for a in audiences):
            raise ValueError("role requires non-empty bound_audiences list")
        if auth_type == "oidc":
            redirect_uris = role.get("allowed_redirect_uris")
            if not isinstance(redirect_uris, list) or not redirect_uris:
                raise ValueError("oidc role requires non-empty allowed_redirect_uris")
            for uri in redirect_uris:
                _validate_https_url(uri, "allowed_redirect_uris", allow_loopback_http=True)
                match = re.search(r"/ui/vault/auth/([^/]+)/oidc/callback$", urlsplit(uri).path)
                if match and match.group(1) != mount:
                    raise ValueError(f"redirect URI mount '{match.group(1)}' does not match auth mount '{mount}'")
        contract_data = (role_name, role, policy)

    # Validate Vault KV secret exists and is non-empty (value never logged or returned).
    client_secret = None
    if auth_type == "oidc":
        kv_doc = vault.read(kv_path) or {}
        secret_data = kv_doc.get("data") or {}
        raw_secret = secret_data.get(kv_field)
        if not isinstance(raw_secret, str) or not raw_secret.strip():
            raise ValueError("Vault KV secret is missing the required OIDC client secret field")
        client_secret = raw_secret

    pending = []
    auths = vault.read("sys/auth") or {}
    mount_entry = auths.get(f"{mount}/")
    if mount_entry is None:
        pending.append(("POST", f"sys/auth/{mount}", {"type": auth_type}, "mount"))
    elif mount_entry.get("type") != auth_type:
        raise ValueError(f"existing auth mount '{mount}' has type '{mount_entry.get('type')}', expected '{auth_type}'")

    current_config = vault.read(f"auth/{mount}/config") if mount_entry is not None else None
    config_differs = current_config is None or any(
        _norm_auth_value(current_config.get(k), k) != _norm_auth_value(v, k)
        for k, v in config.items()
    )
    if config_differs or (auth_type == "oidc" and rotate_secret):
        payload = dict(config)
        if auth_type == "oidc":
            payload["oidc_client_secret"] = client_secret
        pending.append(("POST", f"auth/{mount}/config", payload, "config"))

    if contract_data is not None:
        role_name, role, policy = contract_data
        policy_text = json.dumps(policy, sort_keys=True)
        current_policy = (vault.read(f"sys/policies/acl/{role_name}") or {}).get("policy")
        try:
            same_policy = current_policy is not None and json.loads(current_policy) == policy
        except ValueError:
            same_policy = False
        if not same_policy:
            role_pending.append(("PUT", f"sys/policies/acl/{role_name}", {"policy": policy_text}, "policy"))
        current_role = (vault.read(f"auth/{mount}/role/{role_name}") or {}) if mount_entry is not None else {}
        if any(_norm_auth_value(current_role.get(k), k) != _norm_auth_value(v, k) for k, v in role.items()):
            role_pending.append(("POST", f"auth/{mount}/role/{role_name}", role, "role"))
        pending.extend(role_pending)

    if req.get("apply"):
        for method, path, payload, _ in pending:
            vault.call(method, path, payload)

    return {"auth_type": auth_type, "mount": mount, "role": role_name, "pending": [p[3] for p in pending]}


# ---- kv_fields ----------------------------------------------------------------
def kv_fields(vault, req):
    mount, path, fields = req.get("mount", "kv"), req["path"], req["fields"]
    if not NAME.match(mount) or not KV_PATH.match(path) or ".." in path:
        raise ValueError("invalid KV mount or path")
    for key in REMOVED_KV_KEYS:
        if key in req:
            raise ValueError(f"{key} is not supported; shared paths need a reviewed exact exception")
    env = req["environment"]
    if not path.startswith(ENV_KV_PREFIX[env]) and (env, mount, path) not in REVIEWED_SHARED_KV_PATHS:
        raise ValueError("KV path must live under the selected environment")
    for other, prefix in ENV_KV_PREFIX.items():
        if other != env and path.startswith(prefix):
            raise ValueError("cross-environment KV write rejected")
    if not fields or not all(FIELD.match(k) and isinstance(v, str) and v for k, v in fields.items()):
        raise ValueError("explicit non-empty field values required")
    overwrite = strict_bool(req, "overwrite")
    current = vault.read(f"{mount}/data/{path}")
    data = (current or {}).get("data") or {}
    version = ((current or {}).get("metadata") or {}).get("version", 0)
    pending, preserved = [], []
    for key, value in fields.items():
        if key not in data:
            pending.append(key)
        elif data[key] != value:
            (pending if overwrite else preserved).append(key)
    if req.get("apply") and pending:
        merged = dict(data)
        merged.update({k: fields[k] for k in pending})
        vault.call("POST", f"{mount}/data/{path}", {"options": {"cas": version}, "data": merged})
    return {"path": f"{mount}/data/{path}", "created": current is None, "pending": sorted(pending),
            "preserved_existing": sorted(preserved)}


OPERATIONS = {"ssh_ca": ssh_ca, "jwt_contract": jwt_contract, "oidc_jwt_auth": oidc_jwt_auth, "kv_fields": kv_fields}


def run(req, vault=None):
    op = req.get("operation")
    if op not in OPERATIONS:
        raise ValueError("unknown operation")
    common(req)
    vault = vault or Vault(req.get("address", ""), req.get("token", ""))
    result = OPERATIONS[op](vault, req)
    result.update({"operation": op, "environment": req["environment"], "applied": bool(req.get("apply")),
                   "changed": len(result.get("pending", [])) if req.get("apply") else 0})
    return result


def main():
    try:
        print(json.dumps(run(json.load(sys.stdin)), sort_keys=True))
    except (ValueError, KeyError, RuntimeError) as exc:
        msg = str(exc) if not isinstance(exc, KeyError) else f"missing input {exc}"
        print(json.dumps({"error": msg}))
        sys.exit(1)


if __name__ == "__main__":
    main()
