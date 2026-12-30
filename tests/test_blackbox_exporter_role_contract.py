import os
import re
import unittest

import yaml


class TestBlackboxExporterRoleContract(unittest.TestCase):
    def setUp(self):
        self.root = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        self.role_root = os.path.join(self.root, "roles", "vhosts", "blackbox_exporter")

    def test_gomemlimit_uses_valid_go_unit(self):
        defaults_path = os.path.join(self.role_root, "defaults", "main.yml")
        with open(defaults_path, encoding="utf-8") as f:
            defaults = yaml.safe_load(f)

        self.assertIn("blackbox_gomemlimit", defaults)
        self.assertRegex(
            str(defaults["blackbox_gomemlimit"]),
            r"^\d+(?:B|KiB|MiB|GiB|TiB)$",
            "GOMEMLIMIT must use a valid Go byte unit suffix",
        )
        self.assertIs(defaults.get("blackbox_service_enabled"), True)

    def test_systemd_unit_uses_blackbox_gomemlimit(self):
        tmpl_path = os.path.join(self.role_root, "templates", "blackbox.service.j2")
        with open(tmpl_path, encoding="utf-8") as f:
            content = f.read()

        self.assertIn("Environment=GOMEMLIMIT={{ blackbox_gomemlimit | default('96MiB') }}", content)
        self.assertNotIn("GOMEMLIMIT={{ blackbox_memory_max", content)
        self.assertIn("MemoryHigh={{ blackbox_memory_high | default('64M') }}", content)
        self.assertIn("MemoryMax={{ blackbox_memory_max | default('96M') }}", content)

    def test_tasks_gate_install_and_disable_when_false(self):
        tasks_path = os.path.join(self.role_root, "tasks", "main.yml")
        with open(tasks_path, encoding="utf-8") as f:
            tasks = yaml.safe_load(f)

        install_blocks = [t for t in tasks if "block" in t]
        self.assertEqual(len(install_blocks), 1)
        self.assertEqual(install_blocks[0].get("when"), "blackbox_service_enabled | bool")

        disable_tasks = [t for t in tasks if t.get("ansible.builtin.systemd")]
        self.assertEqual(len(disable_tasks), 1)
        systemd_args = disable_tasks[0]["ansible.builtin.systemd"]
        self.assertEqual(systemd_args["name"], "blackbox")
        self.assertIs(systemd_args["enabled"], False)
        self.assertEqual(systemd_args["state"], "stopped")
        self.assertIn("not (blackbox_service_enabled | bool)", disable_tasks[0]["when"])

    def test_pull_observability_agent_disables_blackbox_by_default(self):
        pb_path = os.path.join(self.root, "pull_observability_agent.yml")
        with open(pb_path, encoding="utf-8") as f:
            plays = yaml.safe_load(f)

        tasks = plays[0]["tasks"]
        bb_tasks = [
            t
            for t in tasks
            if (t.get("ansible.builtin.import_role") or {}).get("name") == "vhosts/blackbox_exporter"
        ]
        self.assertEqual(len(bb_tasks), 1)
        self.assertEqual(
            bb_tasks[0]["vars"]["blackbox_service_enabled"],
            "{{ pull_blackbox_exporter_enabled | default(false) | bool }}",
        )


if __name__ == "__main__":
    unittest.main()
