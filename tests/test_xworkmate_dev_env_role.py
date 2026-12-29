from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

from jinja2 import Environment, FileSystemLoader
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE_DIR = ROOT / "roles" / "vhosts" / "xworkmate_dev_env"
CATALOG_PATH = ROLE_DIR / "files" / "tool-catalog.yaml"
RESOLVE_SCRIPT = ROLE_DIR / "files" / "resolve_catalog.py"
VAULT_RESOLVE_SCRIPT = ROLE_DIR / "files" / "resolve_vault_refs.py"
LINUX_SCRIPT = ROLE_DIR / "files" / "reconcile_linux.py"
PS1_SCRIPT = ROLE_DIR / "files" / "xworkmate-env-reconcile.ps1"
TEMPLATES_DIR = ROLE_DIR / "templates"
VAULT_INJECT_TASKS = ROLE_DIR / "tasks" / "vault_inject.yml"

REQUIRED_TOOLS = {
    "git",
    "node",
    "pnpm",
    "python3",
    "uv",
    "go",
    "rustc",
    "cargo",
    "flutter",
    "dart",
    "docker",
    "kubectl",
    "helm",
    "terraform",
    "packer",
    "ansible",
    "gh",
    "gcloud",
    "aws",
    "vault",
    "jq",
    "ripgrep",
    "fd",
}

FORBIDDEN_LINUX_MODULES = (
    "ansible.builtin.apt",
    "ansible.builtin.apt_repository",
    "ansible.builtin.dnf",
    "ansible.builtin.yum",
    "ansible.builtin.package",
    "ansible.builtin.zypper",
    "ansible.builtin.apk",
    "ansible.builtin.pacman",
)

IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class XWorkmateDevEnvRoleTest(unittest.TestCase):
    def test_tool_catalog_covers_required_clis_and_adr03(self) -> None:
        catalog = yaml.safe_load(CATALOG_PATH.read_text(encoding="utf-8"))
        self.assertEqual(catalog["schema_version"], 1)
        tools = catalog["tools"]
        missing = REQUIRED_TOOLS - set(tools.keys())
        self.assertEqual(missing, set(), f"Missing required tools: {sorted(missing)}")

        for tool_id, entry in tools.items():
            self.assertIn("platforms", entry, tool_id)
            for plat in ("darwin", "linux", "windows"):
                self.assertIn(plat, entry["platforms"], f"{tool_id}.{plat}")
                url_tpl = str(entry["platforms"][plat].get("url_template", ""))
                self.assertNotIn("daily-build", url_tpl.lower(), f"{tool_id}.{plat}")
            linux = entry["platforms"]["linux"]
            self.assertTrue(linux.get("user_scoped"), f"{tool_id}.linux.user_scoped")
            self.assertFalse(linux.get("requires_sudo"), f"{tool_id}.linux.requires_sudo")
            self.assertNotIn(
                linux.get("manager"),
                {"apt", "apt-get", "dnf", "yum", "zypper", "apk", "pacman"},
                tool_id,
            )
            if linux.get("manager") == "binary":
                self.assertIsInstance(linux.get("sha256"), dict)
                self.assertTrue(linux["sha256"], f"{tool_id}.linux.sha256 empty")

    def test_yaml_files_have_no_become_true_or_system_pkg_managers_or_prod_ips(self) -> None:
        files = [
            ROOT / "local-darwin.yml",
            ROOT / "local-linux.yml",
            ROLE_DIR / "defaults" / "main.yml",
            ROLE_DIR / "meta" / "main.yml",
            ROLE_DIR / "tasks" / "main.yml",
            ROLE_DIR / "tasks" / "darwin.yml",
            ROLE_DIR / "tasks" / "linux.yml",
            ROLE_DIR / "tasks" / "windows_manifest.yml",
            CATALOG_PATH,
        ]
        for path in files:
            text = path.read_text(encoding="utf-8")
            parsed = yaml.safe_load(text)
            self.assertIsNotNone(parsed, f"Empty YAML: {path}")
            self.assertNotRegex(text, r"(?m)^\s*become:\s*true\b", f"become: true in {path}")
            for ip in IP_RE.findall(text):
                self.assertIn(ip, {"127.0.0.1"}, f"Unexpected IP {ip} in {path}")

        linux_code = "\n".join(
            line
            for line in (ROLE_DIR / "tasks" / "linux.yml").read_text(encoding="utf-8").splitlines()
            if not line.lstrip().startswith("#")
        )
        for mod in FORBIDDEN_LINUX_MODULES:
            self.assertNotIn(mod, linux_code, f"Forbidden module {mod} in linux.yml")
        self.assertNotRegex(linux_code, r"\b(apt-get|apt\s+install|dnf\s+install|yum\s+install|sudo)\b")

    def test_resolve_catalog_positive_and_negative_guards(self) -> None:
        desired = {
            "schemaVersion": 1,
            "tools": [
                {"id": "node", "versionPolicy": "minor", "version": "22.14.0"},
                "git",
                "terraform",
            ],
            "skills": [{"id": "harness-workflow", "source": "local"}],
            "plugins": [{"id": "dsh-env-sync", "enabled": True}],
            "secretRefs": [{"key": "OPENAI_API_KEY", "vaultPath": "vault://kv/dev/openai"}],
        }
        proc = subprocess.run(
            [
                sys.executable,
                str(RESOLVE_SCRIPT),
                "--catalog",
                str(CATALOG_PATH),
                "--platform",
                "linux",
                "--desired-json",
                json.dumps(desired),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        payload = json.loads(proc.stdout)
        self.assertFalse(payload["sudo_required"])
        self.assertEqual(payload["summary"]["tool_count"], 3)
        self.assertEqual(payload["secret_ref_keys"], ["OPENAI_API_KEY"])

        bad_cases = [
            {"tools": ["nonexistent-tool"]},
            {"tools": ["node"], "secret": "leak"},
            {"skills": [{"id": "/Users/alice/secret-skill"}]},
            {"skills": [{"id": "https://user:pass@github.com/org/repo.git"}]},
            {"tools": ["node"], "unknownField": True},
        ]
        for bad in bad_cases:
            res = subprocess.run(
                [
                    sys.executable,
                    str(RESOLVE_SCRIPT),
                    "--catalog",
                    str(CATALOG_PATH),
                    "--platform",
                    "linux",
                    "--desired-json",
                    json.dumps(bad),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(res.returncode, 2, f"Expected reject for {bad}, got {res.stdout}")

    def test_reconcile_linux_dry_run_and_adr03_path_guards(self) -> None:
        resolved_proc = subprocess.run(
            [
                sys.executable,
                str(RESOLVE_SCRIPT),
                "--catalog",
                str(CATALOG_PATH),
                "--platform",
                "linux",
                "--desired-json",
                json.dumps({"tools": ["node", "jq", "docker"]}),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        resolved = resolved_proc.stdout

        # Valid Cloud-Web tenant mise_root in dry-run
        ok_proc = subprocess.run(
            [
                sys.executable,
                str(LINUX_SCRIPT),
                "--resolved-json",
                resolved,
                "--mise-root",
                "/mnt/xworkmate/tenants/tenant-a/account-b/env/mise",
                "--edition",
                "cloud-web",
                "--strict-cloud-web-path",
                "--dry-run",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(ok_proc.returncode, 0, ok_proc.stderr)
        summary = json.loads(ok_proc.stdout)
        self.assertTrue(summary["ok"])
        self.assertTrue(summary["dry_run"])
        self.assertFalse(summary["changed"])
        self.assertFalse(summary["sudo_required"])

        # Reject system paths and non-tenant Cloud-Web paths
        for bad_root in (
            "/usr/local/mise",
            "/etc/xworkmate/mise",
            "/opt/mise",
            "/tmp/not-a-tenant-path",
            "/mnt/xworkmate/tenants/../escape/env/mise",
        ):
            bad_proc = subprocess.run(
                [
                    sys.executable,
                    str(LINUX_SCRIPT),
                    "--resolved-json",
                    resolved,
                    "--mise-root",
                    bad_root,
                    "--edition",
                    "cloud-web",
                    "--strict-cloud-web-path",
                    "--dry-run",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(bad_proc.returncode, 2, f"Expected reject for {bad_root}")

        # Fail closed when binary apply lacks a verified SHA-256 checksum
        with tempfile.TemporaryDirectory() as tmpdir:
            local_root = str(Path(tmpdir) / "mise")
            docker_only = subprocess.run(
                [
                    sys.executable,
                    str(RESOLVE_SCRIPT),
                    "--catalog",
                    str(CATALOG_PATH),
                    "--platform",
                    "linux",
                    "--desired-json",
                    json.dumps({"tools": ["docker"]}),
                ],
                capture_output=True,
                text=True,
                check=True,
            ).stdout
            # Only meaningful if docker isn't already on PATH as a host fallback;
            # verify _download_verified directly so test is deterministic everywhere.
            import importlib.util

            spec = importlib.util.spec_from_file_location("reconcile_linux", LINUX_SCRIPT)
            assert spec and spec.loader
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            with self.assertRaises(mod.ReconcileError):
                mod._download_verified(
                    "https://download.docker.com/linux/static/stable/x86_64/docker-28.0.4.tgz",
                    "UNPINNED_SHA256_REQUIRED_BEFORE_APPLY_DOCKER_CLI_LINUX_AMD64",
                    Path(tmpdir) / "docker.tgz",
                )
            with self.assertRaises(mod.ReconcileError):
                mod._download_verified(
                    "https://example.com/daily-build-2026.12.29/tool.tgz",
                    "a" * 64,
                    Path(tmpdir) / "tool.tgz",
                )
            self.assertTrue(docker_only)
            self.assertTrue(local_root)

    def test_windows_ps1_static_safety_contract(self) -> None:
        ps1 = PS1_SCRIPT.read_text(encoding="utf-8")
        for param in ("$DryRun", "$CatalogPath", "$DesiredPath", "$AllowApply"):
            self.assertIn(param, ps1)
        self.assertNotIn("Invoke-Expression", ps1)
        self.assertNotRegex(ps1, r"\biex\b")
        stripped = re.sub(r"'[^']*'", "", ps1)
        stripped = re.sub(r'"[^"]*"', "", stripped)
        self.assertEqual(stripped.count("{"), stripped.count("}"), "Unbalanced braces in .ps1")
        self.assertEqual(stripped.count("("), stripped.count(")"), "Unbalanced parens in .ps1")
        self.assertIn("exit 3", ps1)
        self.assertIn("exit 2", ps1)
        self.assertIn("exit 1", ps1)
        self.assertIn("exit 0", ps1)

    def test_phase3_vault_policy_and_jwt_role_templates(self) -> None:
        env = Environment(loader=FileSystemLoader(str(TEMPLATES_DIR)))
        env.filters["to_json"] = json.dumps

        for target_env in ("sit", "uat", "prod"):
            hcl = env.get_template("vault-user-kv-policy.hcl.j2").render(
                xworkmate_vault_env=target_env
            )
            hcl_code = "\n".join(
                line for line in hcl.splitlines() if not line.lstrip().startswith("#")
            )
            for category in ("cli", "mcp", "backup", "pqc-kek"):
                expected = (
                    f'path "kv/data/{target_env}/users/'
                    '{{identity.entity.metadata.tenant_id}}/'
                    f'{{{{identity.entity.metadata.account_id}}}}/{category}"'
                )
                self.assertIn(expected, hcl_code)
            self.assertNotIn("kv/shared", hcl_code)
            self.assertNotIn("sudo", hcl_code)
            self.assertNotIn('kv/data/*"', hcl_code)
            self.assertNotIn(f'kv/data/{target_env}/users/*"', hcl_code)

            rendered_json = env.get_template("vault-user-jwt-role.json.j2").render(
                xworkmate_vault_env=target_env,
                xworkmate_vault_jwt_bound_audiences=["xworkmate-bridge"],
                xworkmate_vault_jwt_user_claim="sub",
                xworkmate_vault_jwt_token_policies=[f"xworkmate-user-kv-{target_env}"],
                xworkmate_vault_token_ttl="15m",
                xworkmate_vault_token_max_ttl="15m",
            )
            role = json.loads(rendered_json)
            self.assertEqual(role["role_type"], "jwt")
            self.assertEqual(role["token_ttl"], "15m")
            self.assertEqual(role["token_max_ttl"], "15m")
            self.assertEqual(role["token_explicit_max_ttl"], "15m")
            self.assertTrue(role["token_no_default_policy"])
            self.assertEqual(role["bound_audiences"], ["xworkmate-bridge"])
            self.assertEqual(role["bound_claims"], {"env": target_env})
            self.assertEqual(
                role["claim_mappings"],
                {"tenant_id": "tenant_id", "account_id": "account_id"},
            )

    def test_phase3_vault_inject_tasks_enforce_no_log_and_zero_disk(self) -> None:
        raw_text = VAULT_INJECT_TASKS.read_text(encoding="utf-8")
        raw_code = "\n".join(
            line for line in raw_text.splitlines() if not line.lstrip().startswith("#")
        )
        self.assertNotRegex(raw_code, r"(?m)^\s*become:\s*true\b")
        self.assertNotIn("kv/shared", raw_code)
        resolve_block = raw_code.split("Resolve scoped Vault", 1)[1]
        self.assertNotRegex(resolve_block, r"(?<!ansible\.builtin)\.env\b")
        self.assertNotIn("ansible.builtin.copy", resolve_block)
        self.assertNotIn("ansible.builtin.template", resolve_block)
        self.assertNotIn("ansible.builtin.lineinfile", resolve_block)

        tasks = yaml.safe_load(raw_text)
        self.assertIsInstance(tasks, list)

        def iter_tasks(items: list) -> list[dict]:
            out: list[dict] = []
            for item in items:
                if isinstance(item, dict):
                    if "block" in item and isinstance(item["block"], list):
                        out.extend(iter_tasks(item["block"]))
                    else:
                        out.append(item)
            return out

        for task in iter_tasks(tasks):
            serialized = json.dumps(task)
            if (
                "VAULT_TOKEN" in serialized
                or "xworkmate_vault_resolve_cmd" in serialized
                or "xworkmate_vault_resolved_env" in serialized
            ):
                self.assertTrue(
                    task.get("no_log") is True,
                    f"Secret-bearing task must set no_log: true -> {task.get('name')}",
                )
            if "xworkmate_vault_resolved_env" in serialized:
                self.assertNotIn("ansible.builtin.copy", task)
                self.assertNotIn("ansible.builtin.template", task)
                self.assertNotIn("ansible.builtin.lineinfile", task)
                if "ansible.builtin.set_fact" in task:
                    self.assertFalse(
                        task["ansible.builtin.set_fact"].get("cacheable", True),
                        f"Secret set_fact must set cacheable: false -> {task.get('name')}",
                    )

    def test_phase3_resolve_vault_refs_mock_server_and_security_guards(self) -> None:
        secret_token = "s.mock-short-lived-vault-token-987654"
        secret_value = "sk-synthetic-never-leak-to-disk-or-stderr"
        store = {
            "/v1/kv/data/uat/users/tenant-a/account-1/cli": {"OPENAI_API_KEY": secret_value},
            "/v1/kv/data/uat/users/tenant-a/account-1/mcp": {"MCP_KEY": "mcp-val-1234"},
            "/v1/kv/data/uat/users/tenant-a/account-1/backup": {"BACKUP_KEY": "bkp-val-1234"},
            "/v1/kv/data/uat/users/tenant-a/account-1/pqc-kek": {"KEK_B64": "kek-val-1234"},
        }

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802
                if self.headers.get("X-Vault-Token") != secret_token:
                    self.send_response(403)
                    self.end_headers()
                    return
                data = store.get(self.path)
                if data is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                body = json.dumps({"data": {"data": data}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, format: str, *args: object) -> None:
                return

        server = HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with tempfile.TemporaryDirectory() as tmpdir:
                base_env = dict(os.environ)
                base_env["VAULT_TOKEN"] = secret_token

                good_refs = [
                    {
                        "key": "OPENAI_API_KEY",
                        "vaultPath": "vault://kv/uat/users/tenant-a/account-1/cli#OPENAI_API_KEY",
                    },
                    {
                        "key": "MCP_KEY",
                        "vaultPath": "vault://kv/uat/users/tenant-a/account-1/mcp#MCP_KEY",
                    },
                    {
                        "key": "BACKUP_KEY",
                        "vaultPath": "vault://kv/uat/users/tenant-a/account-1/backup#BACKUP_KEY",
                    },
                    {
                        "key": "KEK_B64",
                        "vaultPath": "vault://kv/uat/users/tenant-a/account-1/pqc-kek#KEK_B64",
                    },
                ]
                proc = subprocess.run(
                    [
                        sys.executable,
                        str(VAULT_RESOLVE_SCRIPT),
                        "--env",
                        "uat",
                        "--tenant-id",
                        "tenant-a",
                        "--account-id",
                        "account-1",
                        "--vault-addr",
                        f"http://127.0.0.1:{port}",
                        "--refs-json",
                        json.dumps(good_refs),
                    ],
                    cwd=tmpdir,
                    env=base_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                parsed = json.loads(proc.stdout)
                self.assertEqual(parsed["resolved_count"], 4)
                self.assertEqual(parsed["values"]["OPENAI_API_KEY"], secret_value)
                self.assertEqual(list(Path(tmpdir).iterdir()), [], "Zero disk writes violated")

                rejected_refs = [
                    # Cross-account
                    "vault://kv/uat/users/tenant-a/account-2/cli#OPENAI_API_KEY",
                    # Cross-tenant
                    "vault://kv/uat/users/tenant-b/account-1/cli#OPENAI_API_KEY",
                    # Cross-env
                    "vault://kv/prod/users/tenant-a/account-1/cli#OPENAI_API_KEY",
                    # Forbidden kv/shared
                    "vault://kv/shared/users/tenant-a/account-1/cli#OPENAI_API_KEY",
                    # Traversal
                    "vault://kv/uat/users/tenant-a/../tenant-b/cli#OPENAI_API_KEY",
                    # Invalid category
                    "vault://kv/uat/users/tenant-a/account-1/admin#OPENAI_API_KEY",
                ]
                for ref in rejected_refs:
                    bad = subprocess.run(
                        [
                            sys.executable,
                            str(VAULT_RESOLVE_SCRIPT),
                            "--env",
                            "uat",
                            "--tenant-id",
                            "tenant-a",
                            "--account-id",
                            "account-1",
                            "--vault-addr",
                            f"http://127.0.0.1:{port}",
                            "--refs-json",
                            json.dumps([{"key": "TEST_KEY", "vaultPath": ref}]),
                        ],
                        cwd=tmpdir,
                        env=base_env,
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    self.assertEqual(bad.returncode, 2, f"Expected reject for {ref}")
                    self.assertNotIn(secret_token, bad.stderr)
                    self.assertNotIn(secret_value, bad.stderr)

                # Missing VAULT_TOKEN must fail closed
                no_tok_env = {k: v for k, v in os.environ.items() if k != "VAULT_TOKEN"}
                no_tok = subprocess.run(
                    [
                        sys.executable,
                        str(VAULT_RESOLVE_SCRIPT),
                        "--env",
                        "uat",
                        "--tenant-id",
                        "tenant-a",
                        "--account-id",
                        "account-1",
                        "--vault-addr",
                        f"http://127.0.0.1:{port}",
                        "--refs-json",
                        json.dumps(good_refs[:1]),
                    ],
                    cwd=tmpdir,
                    env=no_tok_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(no_tok.returncode, 2)

                # Non-HTTPS non-loopback VAULT_ADDR rejected
                insecure = subprocess.run(
                    [
                        sys.executable,
                        str(VAULT_RESOLVE_SCRIPT),
                        "--env",
                        "uat",
                        "--tenant-id",
                        "tenant-a",
                        "--account-id",
                        "account-1",
                        "--vault-addr",
                        "http://vault.example.internal:8200",
                        "--refs-json",
                        json.dumps(good_refs[:1]),
                    ],
                    cwd=tmpdir,
                    env=base_env,
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(insecure.returncode, 2)
                self.assertNotIn(secret_token, insecure.stderr)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()
