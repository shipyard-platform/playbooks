import json
import os
import unittest
from pathlib import Path

from jinja2 import Environment, FileSystemLoader
import yaml


ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / "roles/vhosts/xconnect_gateway"


class XConnectGatewayCFAccessContractTest(unittest.TestCase):
    def setUp(self):
        self.defaults = yaml.safe_load((ROLE / "defaults/main.yml").read_text(encoding="utf-8"))
        self.cf_tasks_text = (ROLE / "tasks/cf_access.yml").read_text(encoding="utf-8")
        self.cf_tasks = yaml.safe_load(self.cf_tasks_text)
        self.main_tasks = yaml.safe_load((ROLE / "tasks/main.yml").read_text(encoding="utf-8"))
        self.jinja = Environment(
            loader=FileSystemLoader(str(ROLE / "templates")),
            trim_blocks=True,
            lstrip_blocks=True,
        )
        self.jinja.filters["dirname"] = os.path.dirname
        self.jinja.filters["bool"] = bool

    def test_defaults_disabled_and_free_of_hardcoded_env_or_domains(self):
        self.assertIs(self.defaults["xconnect_gateway_cf_access_enabled"], False)
        for key in (
            "xconnect_gateway_cf_access_team_domain",
            "xconnect_gateway_cf_access_aud",
            "xconnect_gateway_cf_access_vault_kv_path",
        ):
            self.assertEqual(self.defaults[key], "")
        defaults_text = (ROLE / "defaults/main.yml").read_text(encoding="utf-8")
        for forbidden in ("svc.plus", "cloudflareaccess.com", "curly-haze", "kv/data/prod"):
            self.assertNotIn(forbidden, defaults_text)

    def test_cf_access_tasks_delegate_vault_read_suppress_logs_and_avoid_state_json(self):
        self.assertNotIn("state.json", json.dumps(self.cf_tasks))
        by_name = {t["name"]: t for t in self.cf_tasks}

        normalize = by_name["Normalize Cloudflare Access inputs"]
        validate = by_name["Validate Cloudflare Access runtime configuration (fail-closed)"]
        init_env = by_name["Initialize Cloudflare Access environment mapping"]
        write_env = by_name["Write protected Cloudflare Access EnvironmentFile"]

        for task in (normalize, validate, init_env, write_env):
            self.assertIs(task.get("no_log"), True, task["name"])

        self.assertEqual(write_env["ansible.builtin.template"]["owner"], "root")
        self.assertEqual(write_env["ansible.builtin.template"]["group"], "root")
        self.assertEqual(write_env["ansible.builtin.template"]["mode"], "0600")

        fetch_block = by_name["Fetch Cloudflare Access Service Token from Vault KV"]["block"]
        uri_task = next(t for t in fetch_block if "ansible.builtin.uri" in t)
        self.assertEqual(uri_task["delegate_to"], "localhost")
        self.assertIs(uri_task["become"], False)
        self.assertIs(uri_task["ansible.builtin.uri"]["validate_certs"], True)
        self.assertIs(uri_task["no_log"], True)

        for task in fetch_block:
            self.assertIs(task.get("no_log"), True, task["name"])

    def test_fail_closed_validation_guards_present(self):
        validate = next(
            t for t in self.cf_tasks
            if t["name"] == "Validate Cloudflare Access runtime configuration (fail-closed)"
        )
        checks = "\n".join(str(c) for c in validate["ansible.builtin.assert"]["that"])
        # Partial inbound JWT rejected
        self.assertIn("(_xconnect_cf_team_domain | length > 0) == (_xconnect_cf_aud | length > 0)", checks)
        # Neither mode enabled rejected
        self.assertIn("(_xconnect_cf_team_domain | length > 0) or (_xconnect_cf_kv_path | length > 0)", checks)
        # KV v2 data path & traversal guard
        self.assertIn("/data/", checks)
        self.assertIn("..", checks)
        # HTTPS Vault address & non-empty token required for outbound mode
        self.assertIn("https://", checks)
        self.assertIn("_xconnect_cf_vault_token | length > 0", checks)

    def test_main_tasks_include_cf_access_conditionally_before_join_and_reconcile(self):
        names = [t.get("name") for t in self.main_tasks]
        cf_idx = names.index("Configure optional Cloudflare Zero Trust Access runtime environment")
        join_idx = names.index("Join XConnect Gateway with protected invitation")
        reconcile_idx = names.index("Reconcile signed Gateway configuration")

        self.assertLess(cf_idx, join_idx)
        self.assertLess(cf_idx, reconcile_idx)
        self.assertEqual(
            self.main_tasks[cf_idx]["when"],
            "xconnect_gateway_cf_access_enabled | default(false) | bool",
        )
        reconcile_env = self.main_tasks[reconcile_idx]["environment"]
        self.assertIn("xconnect_gateway_cf_access_env | default({})", reconcile_env)
        join_task = next(
            t for t in self.main_tasks[join_idx]["block"]
            if t.get("name") == "Exchange Gateway invitation with Zero"
        )
        self.assertIn("xconnect_gateway_cf_access_env | default({})", join_task["environment"])

    def test_env_template_renders_only_active_modes(self):
        tmpl = self.jinja.get_template("cf-access.env.j2")

        jwt_only = tmpl.render(xconnect_gateway_cf_access_env={
            "XCONNECT_CF_ACCESS_TEAM_DOMAIN": "example-team.cloudflareaccess.com",
            "XCONNECT_CF_ACCESS_AUD": "aud-one,aud-two",
        })
        self.assertEqual(
            jwt_only.strip().splitlines(),
            [
                "XCONNECT_CF_ACCESS_TEAM_DOMAIN=example-team.cloudflareaccess.com",
                "XCONNECT_CF_ACCESS_AUD=aud-one,aud-two",
            ],
        )

        token_only = tmpl.render(xconnect_gateway_cf_access_env={
            "XCONNECT_CF_ACCESS_CLIENT_ID": "test-client-id",
            "XCONNECT_CF_ACCESS_CLIENT_SECRET": "test-client-secret",
        })
        self.assertEqual(
            token_only.strip().splitlines(),
            [
                "XCONNECT_CF_ACCESS_CLIENT_ID=test-client-id",
                "XCONNECT_CF_ACCESS_CLIENT_SECRET=test-client-secret",
            ],
        )

        both = tmpl.render(xconnect_gateway_cf_access_env={
            "XCONNECT_CF_ACCESS_TEAM_DOMAIN": "example-team.cloudflareaccess.com",
            "XCONNECT_CF_ACCESS_AUD": "aud-one",
            "XCONNECT_CF_ACCESS_CLIENT_ID": "test-client-id",
            "XCONNECT_CF_ACCESS_CLIENT_SECRET": "test-client-secret",
        })
        self.assertEqual(len(both.strip().splitlines()), 4)

    def test_sync_service_template_backward_compatible_and_fail_closed(self):
        tmpl = self.jinja.get_template("xconnect-gateway-sync.service.j2")
        base_vars = {
            "xconnect_gateway_xray_binary_path": "/usr/local/lib/xconnect-gateway/xray",
            "xconnect_gateway_frontend": "direct-tls",
            "xconnect_gateway_listen_socket": "/run/xconnect-gateway/xray.sock",
            "xconnect_gateway_binary_path": "/usr/local/bin/xconnect-gateway",
            "xconnect_gateway_state_dir": "/var/lib/xconnect-gateway/prod",
            "xconnect_gateway_tls_cert_path": "/etc/xconnect-gateway/tls.crt",
            "xconnect_gateway_tls_key_path": "/etc/xconnect-gateway/tls.key",
            "xconnect_gateway_dns_enabled": False,
            "xconnect_gateway_cf_access_env_path": "/etc/xconnect-gateway/cf-access.env",
        }

        disabled = tmpl.render(**base_vars, xconnect_gateway_cf_access_enabled=False)
        self.assertNotIn("EnvironmentFile=", disabled)

        enabled = tmpl.render(**base_vars, xconnect_gateway_cf_access_enabled=True)
        self.assertIn("EnvironmentFile=/etc/xconnect-gateway/cf-access.env", enabled)
        self.assertNotIn("EnvironmentFile=-", enabled)


if __name__ == "__main__":
    unittest.main()
