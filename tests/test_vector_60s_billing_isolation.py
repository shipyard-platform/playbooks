import json
import re
import tomllib
import unittest
from pathlib import Path
from urllib.parse import quote

import yaml
from jinja2 import Environment, FileSystemLoader

ROOT = Path(__file__).resolve().parents[1]
ROLE_DIR = ROOT / "roles/vhosts/vector-agent"
TEMPLATE_DIR = ROLE_DIR / "templates"


def make_env():
    env = Environment(loader=FileSystemLoader(TEMPLATE_DIR))
    env.filters.update(
        bool=lambda value: str(value).lower() in ("true", "1", "yes"),
        to_json=json.dumps,
        regex_replace=lambda value, pattern, replacement: re.sub(pattern, replacement, value),
        urlencode=lambda value: quote(str(value), safe=""),
    )
    return env


class Vector60sBillingIsolationTests(unittest.TestCase):
    def render_vector(self, **overrides):
        env = make_env()
        context = dict(
            groups={},
            inventory_hostname="jp-xconnect-01.svc.plus",
            vector_observability_node_identity="jp-xconnect-01.svc.plus",
            vector_observability_environment="prod",
            vector_observability_provider="akamai",
            vector_observability_service_domain="svc.plus",
            vector_billing_ingest_enabled=True,
            vector_xray_exporter_enabled=True,
            xray_merged_mode=False,
            vector_system_journald_enabled=False,
            vector_xhttp_monitoring_enabled=True,
            vector_caddy_metrics_enabled=True,
            vector_haproxy_metrics_enabled=True,
            vector_fluxgate_metrics_enabled=True,
            vector_postgres_exporter_enabled=True,
            vector_docker_logs_enabled_effective=False,
            blackbox_ssl_targets=[],
            blackbox_exporter_role_defaults={"blackbox_ssl_targets": []},
        )
        context.update(overrides)
        rendered = env.get_template("vector.toml.j2").render(**context)
        return tomllib.loads(rendered)

    def render_override(self, **overrides):
        env = make_env()
        context = dict(groups={})
        context.update(overrides)
        return env.get_template("vector.service.d_override.conf.j2").render(**context)

    def test_defaults_match_64m_128m_60s_policy(self):
        defaults = yaml.safe_load((ROLE_DIR / "defaults/main.yml").read_text())
        self.assertEqual(defaults["vector_scrape_interval"], "60s")
        self.assertEqual(defaults["vector_batch_timeout"], 60)
        self.assertEqual(defaults["vector_memory_high"], "64M")
        self.assertEqual(defaults["vector_memory_max"], "128M")
        self.assertEqual(defaults["vector_buffer_max_events"], 250)

        config = self.render_vector()
        for source_name in (
            "internal_metrics",
            "node_metrics",
            "process_metrics",
            "caddy_metrics",
            "caddy_health_probe",
            "haproxy_metrics",
            "haproxy_health_probe",
            "fluxgate_metrics",
            "fluxgate_health_probe",
            "xhttp_caddy_metrics",
            "xray_xhttp_metrics",
            "xray_tcp_metrics",
            "postgres_metrics",
        ):
            self.assertEqual(
                config["sources"][source_name]["scrape_interval_secs"],
                60,
                f"expected 60s scrape interval on {source_name}",
            )

        self.assertEqual(config["sinks"]["prometheus_remote"]["batch"]["timeout_secs"], 60)
        self.assertEqual(config["sinks"]["prometheus_remote"]["buffer"]["max_events"], 250)
        self.assertEqual(config["sinks"]["victorialogs"]["batch"]["timeout_secs"], 60)

        billing = config["sinks"]["billing_snapshot_ingest"]
        self.assertEqual(billing["batch"]["max_events"], 1)
        self.assertEqual(billing["batch"]["timeout_secs"], 5)
        self.assertEqual(billing["buffer"]["type"], "disk")
        self.assertEqual(billing["buffer"]["max_size"], 268435488)

        override = self.render_override()
        self.assertIn("MemoryHigh=64M", override)
        self.assertIn("MemoryMax=128M", override)

    def test_policy_overrides_legacy_vars_while_keeping_billing_realtime(self):
        policy = {
            "scrape_interval_secs": 60,
            "internal_metrics_scrape_interval_secs": 60,
            "sink_batch_timeout_secs": 60,
            "prometheus_batch_max_events": 250,
            "prometheus_buffer_max_events": 250,
            "sink_batch_max_bytes": 131072,
            "sink_buffer_max_events": 128,
            "memory_high": "64M",
            "memory_max": "128M",
            "billing_disk_buffer_max_bytes": 268435488,
        }
        config = self.render_vector(
            vector_scrape_interval="15s",
            vector_batch_timeout=5,
            vector_buffer_max_events=500,
            vector_memory_high="72M",
            vector_memory_max="256M",
            xconnect_node_maintenance={"vector": policy},
        )

        for source_name in (
            "internal_metrics",
            "node_metrics",
            "process_metrics",
            "caddy_metrics",
            "haproxy_metrics",
            "fluxgate_metrics",
            "xhttp_caddy_metrics",
            "xray_xhttp_metrics",
            "xray_tcp_metrics",
            "postgres_metrics",
        ):
            self.assertEqual(
                config["sources"][source_name]["scrape_interval_secs"],
                60,
                f"policy scrape_interval_secs must win for {source_name}",
            )

        self.assertEqual(config["sinks"]["prometheus_remote"]["batch"]["timeout_secs"], 60)
        self.assertEqual(config["sinks"]["prometheus_remote"]["buffer"]["max_events"], 250)
        self.assertEqual(config["sinks"]["victorialogs"]["batch"]["timeout_secs"], 60)
        self.assertEqual(config["sinks"]["victorialogs"]["batch"]["max_bytes"], 131072)
        self.assertEqual(config["sinks"]["victorialogs"]["buffer"]["max_events"], 128)

        billing = config["sinks"]["billing_snapshot_ingest"]
        self.assertEqual(billing["batch"]["max_events"], 1)
        self.assertEqual(billing["batch"]["timeout_secs"], 5)
        self.assertEqual(billing["buffer"]["type"], "disk")
        self.assertEqual(billing["buffer"]["max_size"], 268435488)

        override = self.render_override(
            vector_memory_high="72M",
            vector_memory_max="256M",
            xconnect_node_maintenance={"vector": policy},
        )
        self.assertIn("MemoryHigh=64M", override)
        self.assertIn("MemoryMax=128M", override)


if __name__ == "__main__":
    unittest.main()
