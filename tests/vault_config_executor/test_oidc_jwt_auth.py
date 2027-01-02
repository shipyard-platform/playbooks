import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "executor", ROOT / "roles/vhosts/vault_config_executor/files/executor.py")
ex = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ex)


class FakeVault:
    def __init__(self, state=None):
        self.state = state or {}
        self.writes = []

    def read(self, path):
        return self.state.get(path)

    def call(self, method, path, payload=None, missing_ok=False):
        self.writes.append((method, path, payload))
        if path.startswith("sys/auth/"):
            mount = path.split("/", 2)[2]
            self.state.setdefault("sys/auth", {})[f"{mount}/"] = {"type": payload["type"]}
        elif path.endswith("/config"):
            stored = {k: v for k, v in payload.items() if k != "oidc_client_secret"}
            self.state[path] = stored
        elif path.startswith("sys/policies/acl/"):
            self.state[path] = payload
        elif "/role/" in path:
            self.state[path] = payload
        return {}


class GuardVault(FakeVault):
    def read(self, path):
        raise AssertionError(f"Vault read before validation: {path}")

    def call(self, *args, **kwargs):
        raise AssertionError("Vault write before validation")


def oidc_contract(mount="zitadel-oidc"):
    return {
        "role_declaration": {
            "apiVersion": "security.gitops/v1alpha1",
            "kind": "VaultJWTAuthRole",
            "metadata": {"name": "zitadel-oidc-platform-admin"},
            "spec": {
                "role_type": "oidc",
                "user_claim": "sub",
                "groups_claim": "roles",
                "bound_audiences": ["vault-ui"],
                "bound_claims_type": "string",
                "bound_claims": {"actor_type": "human", "roles": "platform:admin"},
                "allowed_redirect_uris": [
                    f"https://vault.example.com/ui/vault/auth/{mount}/oidc/callback",
                    "http://localhost:8250/oidc/callback",
                ],
                "token_policies": ["zitadel-oidc-platform-admin"],
                "token_no_default_policy": True,
                "token_ttl": "1h",
                "token_max_ttl": "4h",
            },
        },
        "policy_declaration": {
            "apiVersion": "security.gitops/v1alpha1",
            "kind": "VaultACLPolicy",
            "metadata": {"name": "zitadel-oidc-platform-admin"},
            "spec": {
                "paths": [
                    {"path": "kv/data/prod/platform/status", "capabilities": ["read"]},
                ]
            },
        },
    }


def jwt_contract_doc():
    return {
        "role_declaration": {
            "apiVersion": "security.gitops/v1alpha1",
            "kind": "VaultJWTAuthRole",
            "metadata": {"name": "zitadel-jwt-finops-readonly-agent"},
            "spec": {
                "role_type": "jwt",
                "user_claim": "sub",
                "bound_audiences": ["vault-finops"],
                "bound_claims_type": "string",
                "bound_claims": {"actor_type": "machine", "roles": "finops:readonly"},
                "token_policies": ["zitadel-jwt-finops-readonly-agent"],
                "token_no_default_policy": True,
                "token_type": "batch",
                "token_ttl": "15m",
                "token_max_ttl": "20m",
            },
        },
        "policy_declaration": {
            "apiVersion": "security.gitops/v1alpha1",
            "kind": "VaultACLPolicy",
            "metadata": {"name": "zitadel-jwt-finops-readonly-agent"},
            "spec": {
                "paths": [
                    {"path": "kv/data/prod/finops/summary", "capabilities": ["read"]},
                ]
            },
        },
    }


def oidc_req(**over):
    req = {
        "operation": "oidc_jwt_auth",
        "environment": "prod",
        "auth_type": "oidc",
        "oidc_discovery_url": "https://iam.example.com",
        "oidc_client_id": "vault-ui",
        "oidc_client_secret_kv_path": "kv/data/iam/prod/vault/workforce/workforce",
        "contract": oidc_contract(),
    }
    req.update(over)
    return req


class OidcJwtAuthTests(unittest.TestCase):
    def test_oidc_preview_reads_kv_and_never_writes_or_leaks_secret(self):
        secret = "super-secret-oidc-value-123456"
        v = FakeVault({
            "kv/data/iam/prod/vault/workforce/workforce": {"data": {"oidc_client_secret": secret}},
            "sys/auth": {},
        })
        r = ex.run(oidc_req(), v)
        self.assertEqual(r["mount"], "zitadel-oidc")
        self.assertEqual(r["pending"], ["mount", "config", "policy", "role"])
        self.assertEqual(v.writes, [])
        self.assertNotIn(secret, json.dumps(r))

    def test_oidc_apply_and_idempotent_rerun_plus_rotation(self):
        secret = "super-secret-oidc-value-123456"
        v = FakeVault({
            "kv/data/iam/prod/vault/workforce/workforce": {"data": {"oidc_client_secret": secret}},
            "sys/auth": {},
        })
        r1 = ex.run(oidc_req(apply=True, confirm="APPLY-VAULT-OIDC_JWT_AUTH-PROD"), v)
        self.assertEqual(r1["pending"], ["mount", "config", "policy", "role"])
        self.assertNotIn(secret, json.dumps(r1))
        cfg_write = next(w for w in v.writes if w[1] == "auth/zitadel-oidc/config")
        self.assertEqual(cfg_write[2]["oidc_client_secret"], secret)

        v.writes.clear()
        r2 = ex.run(oidc_req(apply=True, confirm="APPLY-VAULT-OIDC_JWT_AUTH-PROD"), v)
        self.assertEqual(r2["pending"], [])
        self.assertEqual(v.writes, [])

        r3 = ex.run(oidc_req(rotate_client_secret=True, apply=True, confirm="APPLY-VAULT-OIDC_JWT_AUTH-PROD"), v)
        self.assertEqual(r3["pending"], ["config"])
        self.assertNotIn(secret, json.dumps(r3))

    def test_oidc_accepts_prod_prefixed_kv_path(self):
        v = FakeVault({
            "kv/data/prod/iam/vault-oidc": {"data": {"client_secret": "s" * 24}},
            "sys/auth": {},
        })
        r = ex.run(
            oidc_req(
                oidc_client_secret_kv_path="kv/data/prod/iam/vault-oidc",
                oidc_client_secret_kv_field="client_secret",
            ),
            v,
        )
        self.assertEqual(r["pending"], ["mount", "config", "policy", "role"])

    def test_jwt_mount_default_and_apply(self):
        req = {
            "operation": "oidc_jwt_auth",
            "environment": "prod",
            "auth_type": "jwt",
            "oidc_discovery_url": "https://iam.example.com",
            "jwks_url": "https://iam.example.com/oauth/v2/keys",
            "contract": jwt_contract_doc(),
            "apply": True,
            "confirm": "APPLY-VAULT-OIDC_JWT_AUTH-PROD",
        }
        v = FakeVault({"sys/auth": {}})
        r = ex.run(req, v)
        self.assertEqual(r["mount"], "jwt-zitadel")
        self.assertEqual(r["pending"], ["mount", "config", "policy", "role"])
        v.writes.clear()
        r2 = ex.run(req, v)
        self.assertEqual(r2["pending"], [])

    def test_rejects_inline_secrets_before_vault(self):
        for bad_key in ("oidc_client_secret", "client_secret", "jwt_validation_pubkeys"):
            with self.subTest(bad_key=bad_key), self.assertRaisesRegex(ValueError, "Vault KV"):
                ex.run(oidc_req(**{bad_key: "plaintext"}), GuardVault())

    def test_rejects_cross_environment_kv_path_before_vault(self):
        for path in (
            "kv/data/uat/iam/vault-oidc",
            "kv/data/iam/uat/vault/workforce/workforce",
            "kv/data/shared/vault-oidc",
        ):
            with self.subTest(path=path), self.assertRaises(ValueError):
                ex.run(oidc_req(oidc_client_secret_kv_path=path), GuardVault())

    def test_rejects_non_https_discovery_and_redirect_mount_mismatch(self):
        with self.assertRaisesRegex(ValueError, "HTTPS"):
            ex.run(oidc_req(oidc_discovery_url="http://iam.example.com"), GuardVault())
        with self.assertRaisesRegex(ValueError, "does not match auth mount"):
            ex.run(oidc_req(contract=oidc_contract(mount="oidc")), GuardVault())

    def test_rejects_role_type_mismatch_and_existing_wrong_mount_type(self):
        with self.assertRaisesRegex(ValueError, "role_type must match"):
            ex.run(oidc_req(contract=jwt_contract_doc()), GuardVault())

        v = FakeVault({
            "kv/data/iam/prod/vault/workforce/workforce": {"data": {"oidc_client_secret": "x" * 24}},
            "sys/auth": {"zitadel-oidc/": {"type": "jwt"}},
        })
        with self.assertRaisesRegex(ValueError, "expected 'oidc'"):
            ex.run(oidc_req(), v)

    def test_rejects_missing_kv_secret_field(self):
        v = FakeVault({
            "kv/data/iam/prod/vault/workforce/workforce": {"data": {"other": "val"}},
            "sys/auth": {},
        })
        with self.assertRaisesRegex(ValueError, "missing the required OIDC client secret"):
            ex.run(oidc_req(), v)

    def test_jwt_rejects_oidc_secret_kv_path(self):
        req = {
            "operation": "oidc_jwt_auth",
            "environment": "prod",
            "auth_type": "jwt",
            "jwks_url": "https://iam.example.com/oauth/v2/keys",
            "oidc_client_secret_kv_path": "kv/data/prod/iam/vault-oidc",
        }
        with self.assertRaisesRegex(ValueError, "does not use oidc_client_secret_kv_path"):
            ex.run(req, GuardVault())


if __name__ == "__main__":
    unittest.main()
