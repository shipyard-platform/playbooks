import json
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

from jinja2 import Environment, FileSystemLoader
import yaml


ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "roles/workstation/macos_iam_cli"
PLAYBOOK = ROOT / "bootstrap_macos_iam_cli.yml"
IAM_CLI = ROLE / "files/iam-cli"


class MacosIamCliContractTest(unittest.TestCase):
    def setUp(self):
        self.defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text(encoding="utf-8"))
        self.tasks = yaml.safe_load((ROLE / "tasks/main.yml").read_text(encoding="utf-8"))
        self.playbook = yaml.safe_load(PLAYBOOK.read_text(encoding="utf-8"))
        self.jinja = Environment(
            loader=FileSystemLoader(str(ROLE / "templates")),
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self.jinja.filters["to_nice_json"] = lambda v: json.dumps(v, indent=2, sort_keys=True)

    def test_defaults_free_of_hardcoded_prod_values_or_secrets(self):
        defaults_text = (ROLE / "defaults/main.yml").read_text(encoding="utf-8")
        for forbidden in ("svc.plus", "cloudflareaccess.com", "curly-haze", "kv/data/prod", "zitadel-oidc-platform-admin"):
            self.assertNotIn(forbidden, defaults_text)
        self.assertEqual(self.defaults["macos_iam_cli_vault_addr"], "")
        self.assertEqual(self.defaults["macos_iam_cli_vault_oidc_role"], "")
        self.assertEqual(self.defaults["macos_iam_cli_cf_access_team_domain"], "")
        self.assertEqual(self.defaults["macos_iam_cli_providers"], {})

    def test_playbook_and_tasks_do_not_escalate_or_touch_shell_rc(self):
        self.assertIs(self.playbook[0]["become"], False)
        self.assertEqual(self.playbook[0]["connection"], "local")
        tasks_text = (ROLE / "tasks/main.yml").read_text(encoding="utf-8")
        for forbidden in (".zshrc", ".bashrc", ".aws/credentials", "state.json"):
            self.assertNotIn(forbidden, tasks_text)
        by_name = {t["name"]: t for t in self.tasks}
        self.assertEqual(by_name["Install non-sensitive iam-cli wrapper script"]["ansible.builtin.copy"]["mode"], "0755")
        self.assertEqual(by_name["Render non-sensitive macOS IAM CLI profile metadata"]["ansible.builtin.template"]["mode"], "0600")
        self.assertEqual(by_name["Render non-sensitive macOS IAM CLI provider mappings"]["ansible.builtin.template"]["mode"], "0600")

    def test_templates_render_cleanly_without_secrets(self):
        profile = self.jinja.get_template("profile.env.j2").render(
            _macos_iam_cli_vault_addr="https://vault.example.com",
            _macos_iam_cli_oidc_mount="zitadel-oidc",
            _macos_iam_cli_oidc_role="platform-admin",
            _macos_iam_cli_cf_team_domain="team.cloudflareaccess.com",
        )
        self.assertIn("VAULT_ADDR=https://vault.example.com", profile)
        self.assertIn("VAULT_OIDC_MOUNT=zitadel-oidc", profile)
        self.assertIn("VAULT_OIDC_ROLE=platform-admin", profile)
        self.assertIn("CF_ACCESS_TEAM_DOMAIN=team.cloudflareaccess.com", profile)

        providers = self.jinja.get_template("providers.json.j2").render(
            macos_iam_cli_providers={
                "aws": {"mode": "vault_aws_sts", "vault_path": "aws/sts/example-role"},
            }
        )
        self.assertEqual(json.loads(providers)["aws"]["mode"], "vault_aws_sts")


class MacosIamCliBehaviorTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.bin_dir = self.root / "bin"
        self.cfg_dir = self.root / "cfg"
        self.bin_dir.mkdir()
        self.cfg_dir.mkdir()

        (self.cfg_dir / "profile.env").write_text(
            "VAULT_ADDR=https://vault.example.com\n"
            "VAULT_OIDC_MOUNT=zitadel-oidc\n"
            "VAULT_OIDC_ROLE=platform-admin\n"
            "CF_ACCESS_TEAM_DOMAIN=team.cloudflareaccess.com\n",
            encoding="utf-8",
        )
        (self.cfg_dir / "providers.json").write_text(
            json.dumps({
                "cf": {
                    "mode": "vault_kv_env",
                    "vault_path": "kv/data/uat/cloudflare/cli",
                    "env_map": {"CLOUDFLARE_API_TOKEN": "api_token"},
                    "extra_env": {"CLOUDFLARE_ACCOUNT_ID": "acct-example"},
                },
                "aws": {
                    "mode": "vault_aws_sts",
                    "vault_path": "aws/sts/ops",
                },
                "gcp": {
                    "mode": "vault_gcp_token",
                    "vault_path": "gcp/token/ops",
                },
            }),
            encoding="utf-8",
        )

        # Stub vault CLI returning synthetic secrets only (never real tokens).
        vault_stub = self.bin_dir / "vault"
        vault_stub.write_text(
            "#!/usr/bin/env bash\n"
            "if [[ \"$1 $2\" == \"token lookup\" ]]; then\n"
            "  echo '{\"data\":{\"id\":\"secret-token-id-do-not-print\",\"ttl\":1800,\"renewable\":true,\"policies\":[\"demo\"]}}'\n"
            "elif [[ \"$1\" == \"read\" && \"$3\" == \"kv/data/uat/cloudflare/cli\" ]]; then\n"
            "  echo '{\"data\":{\"data\":{\"api_token\":\"cf-ephemeral-value\"}}}'\n"
            "elif [[ \"$1\" == \"read\" && \"$3\" == \"aws/sts/ops\" ]]; then\n"
            "  echo '{\"data\":{\"access_key\":\"AKIAFAKE\",\"secret_key\":\"SECRETFAKE\",\"security_token\":\"SESSFAKE\"}}'\n"
            "elif [[ \"$1\" == \"read\" && \"$3\" == \"gcp/token/ops\" ]]; then\n"
            "  echo '{\"data\":{\"token\":\"ya29.fake-ephemeral\"}}'\n"
            "elif [[ \"$1\" == \"login\" ]]; then\n"
            "  echo \"LOGIN_ARGS:$*\"\n"
            "else\n"
            "  exit 1\n"
            "fi\n",
            encoding="utf-8",
        )
        vault_stub.chmod(vault_stub.stat().st_mode | stat.S_IXUSR)

        cf_stub = self.bin_dir / "cloudflared"
        cf_stub.write_text(
            "#!/usr/bin/env bash\n"
            "echo \"CF_ARGS:$*\"\n",
            encoding="utf-8",
        )
        cf_stub.chmod(cf_stub.stat().st_mode | stat.S_IXUSR)

        self.env = os.environ.copy()
        self.env["PATH"] = f"{self.bin_dir}:{self.env['PATH']}"
        self.env["IAM_CLI_CONFIG_DIR"] = str(self.cfg_dir)
        self.env.pop("VAULT_ADDR", None)
        self.env.pop("VAULT_OIDC_MOUNT", None)
        self.env.pop("VAULT_OIDC_ROLE", None)
        self.env.pop("CF_ACCESS_TEAM_DOMAIN", None)

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *args):
        return subprocess.run(
            ["/bin/bash", str(IAM_CLI), *args],
            env=self.env,
            capture_output=True,
            text=True,
        )

    def test_login_uses_oidc_mount_and_role(self):
        r = self.run_cli("login")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("LOGIN_ARGS:login -method=oidc -path=zitadel-oidc role=platform-admin", r.stdout)

    def test_cf_login_validates_hostname_and_calls_cloudflared(self):
        bad = self.run_cli("cf-login", "https://evil.example.com/path")
        self.assertNotEqual(bad.returncode, 0)
        ok = self.run_cli("cf-login", "app.example.com")
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertIn("CF_ARGS:access login https://app.example.com", ok.stdout)

    def test_status_prints_ttl_but_never_token_id(self):
        r = self.run_cli("status")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("ttl_seconds: 1800", r.stdout)
        self.assertIn("policies:    demo", r.stdout)
        self.assertNotIn("secret-token-id-do-not-print", r.stdout)

    def test_exec_injects_ephemeral_credentials_for_all_modes(self):
        cf = self.run_cli("exec", "cf", "--", "python3", "-c",
                          "import os; print(os.environ['CLOUDFLARE_API_TOKEN'], os.environ['CLOUDFLARE_ACCOUNT_ID'])")
        self.assertEqual(cf.returncode, 0, cf.stderr)
        self.assertEqual(cf.stdout.strip(), "cf-ephemeral-value acct-example")

        aws = self.run_cli("exec", "aws", "--", "python3", "-c",
                           "import os; print(os.environ['AWS_ACCESS_KEY_ID'], os.environ['AWS_SECRET_ACCESS_KEY'], os.environ['AWS_SESSION_TOKEN'])")
        self.assertEqual(aws.returncode, 0, aws.stderr)
        self.assertEqual(aws.stdout.strip(), "AKIAFAKE SECRETFAKE SESSFAKE")

        gcp = self.run_cli("exec", "gcp", "--", "python3", "-c",
                           "import os; print(os.environ['CLOUDSDK_AUTH_ACCESS_TOKEN'], os.environ['GOOGLE_OAUTH_ACCESS_TOKEN'])")
        self.assertEqual(gcp.returncode, 0, gcp.stderr)
        self.assertEqual(gcp.stdout.strip(), "ya29.fake-ephemeral ya29.fake-ephemeral")

    def test_exec_fails_closed_on_unknown_provider_or_missing_separator(self):
        self.assertNotEqual(self.run_cli("exec", "unknown", "--", "true").returncode, 0)
        self.assertNotEqual(self.run_cli("exec", "cf", "true").returncode, 0)


if __name__ == "__main__":
    unittest.main()
