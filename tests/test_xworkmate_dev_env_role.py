from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE_DIR = ROOT / "roles" / "vhosts" / "xworkmate_dev_env"
CATALOG_PATH = ROLE_DIR / "files" / "tool-catalog.yaml"
RESOLVE_SCRIPT = ROLE_DIR / "files" / "resolve_catalog.py"
LINUX_SCRIPT = ROLE_DIR / "files" / "reconcile_linux.py"
PS1_SCRIPT = ROLE_DIR / "files" / "xworkmate-env-reconcile.ps1"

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


if __name__ == "__main__":
    unittest.main()
