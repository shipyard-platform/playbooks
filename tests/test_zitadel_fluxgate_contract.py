"""Source-level contract tests for ZITADEL v4 trimming and Fluxgate edge proxy."""
import json
from pathlib import Path
import unittest

from jinja2 import Environment
import yaml

ROOT = Path(__file__).resolve().parents[1]
ROLE = ROOT / 'roles/docker/zitadel'


def _jinja_env() -> Environment:
    env = Environment(trim_blocks=True, lstrip_blocks=False)
    env.filters['to_json'] = json.dumps
    env.globals['lookup'] = lambda plugin, name: f'env-{name}'
    return env


def _base_config_vars() -> dict:
    return {
        'zitadel_domain': 'iam.svc.plus',
        'zitadel_db_host': 'postgresql-svc-plus',
        'zitadel_db_port': 5432,
        'zitadel_db_name': 'zitadel',
        'zitadel_db_user': 'zitadel_user',
        'zitadel_db_password': 'p1',
        'zitadel_db_admin_user': 'postgres',
        'zitadel_db_admin_password': 'p2',
        'zitadel_admin_password_override': 'Adm1n!pass',
    }


def _base_fluxgate_vars(**overrides) -> dict:
    values = {
        'zitadel_domain': 'iam.svc.plus',
        'zitadel_api_bind_host': '127.0.0.1',
        'zitadel_api_port': 19080,
        'zitadel_login_bind_host': '127.0.0.1',
        'zitadel_login_port': 19081,
        'zitadel_login_cf_upstream_url': '',
        'zitadel_login_cf_rewrite_host': '',
        'zitadel_admin_allowed_cidrs': ['127.0.0.1/8', '10.0.0.0/8', '100.64.0.0/10'],
    }
    values.update(overrides)
    return values


class ZitadelFluxgateContract(unittest.TestCase):
    def test_config_yaml_includes_zero_fork_v4_trimming(self):
        template = _jinja_env().from_string((ROLE / 'templates/config.yaml.j2').read_text())
        rendered = yaml.safe_load(template.render(**_base_config_vars()))
        self.assertIs(rendered['ServicePing']['Enabled'], False)
        self.assertIs(rendered['Telemetry']['Enabled'], False)
        self.assertIs(rendered['Quotas']['Access']['Enabled'], False)
        self.assertIs(rendered['Quotas']['Execution']['Enabled'], False)
        self.assertIs(rendered['LogStore']['Access']['Stdout']['Enabled'], False)
        self.assertIs(rendered['LogStore']['Execution']['Stdout']['Enabled'], False)
        self.assertEqual(rendered['Instrumentation']['Trace']['Exporter']['Type'], 'none')
        self.assertEqual(rendered['Console']['PostHog'], {'URL': '', 'Token': ''})
        self.assertEqual(rendered['Projections']['RequeueEvery'], '5m')
        self.assertEqual(rendered['Projections']['MaxParallelTriggers'], 2)
        self.assertEqual(rendered['DefaultInstance']['Limits']['AuditLogRetention'], '720h')
        self.assertIs(rendered['DefaultInstance']['LoginPolicy']['AllowRegister'], False)
        self.assertIs(rendered['DefaultInstance']['LoginPolicy']['AllowExternalIdp'], False)
        pg = rendered['Database']['Postgres']
        self.assertEqual(pg['MaxOpenConns'], 8)
        self.assertEqual(pg['MaxIdleConns'], 2)
        self.assertEqual(pg['MaxConnLifetime'], '30m')
        self.assertEqual(pg['MaxConnIdleTime'], '2m')

    def test_defaults_select_fluxgate_with_caddy_fallback_and_db_pool(self):
        defaults = yaml.safe_load((ROLE / 'defaults/main.yml').read_text())
        self.assertEqual(defaults['zitadel_edge_proxy'], 'fluxgate')
        self.assertEqual(defaults['zitadel_fluxgate_base_dir'], '/etc/fluxgate')
        self.assertEqual(
            defaults['zitadel_fluxgate_fragment_path'],
            '{{ zitadel_fluxgate_base_dir }}/conf.d/{{ zitadel_domain }}.conf',
        )
        self.assertEqual(
            defaults['zitadel_fluxgatefile_path'],
            '{{ zitadel_fluxgate_base_dir }}/Fluxgatefile',
        )
        self.assertEqual(defaults['zitadel_caddy_fragment_path'],
                         '{{ zitadel_caddy_base_dir }}/conf.d/{{ zitadel_domain }}.caddy')
        self.assertEqual(defaults['zitadel_login_cf_upstream_url'], '')
        self.assertEqual(
            defaults['zitadel_admin_allowed_cidrs'],
            ['127.0.0.1/8', '10.0.0.0/8', '100.64.0.0/10'],
        )
        self.assertEqual(defaults['zitadel_db_max_open_conns'], 8)
        self.assertEqual(defaults['zitadel_db_max_idle_conns'], 2)
        self.assertEqual(defaults['zitadel_db_max_conn_lifetime'], '30m')
        self.assertEqual(defaults['zitadel_db_max_conn_idle_time'], '2m')

    def test_fluxgate_template_renders_default_local_mode(self):
        template = _jinja_env().from_string(
            (ROLE / 'templates/zitadel-site.fluxgate.conf.j2').read_text()
        )
        rendered = template.render(**_base_fluxgate_vars())
        self.assertTrue(rendered.startswith('iam.svc.plus {'))
        self.assertIn('encode zstd gzip', rendered)
        self.assertIn('@blocked', rendered)
        for path in ('/saml/v2*', '/scim/v2*', '/openapi*', '/debug/*'):
            self.assertIn(path, rendered)
        self.assertIn('respond "Not Found" 404', rendered)
        self.assertIn('@login_static', rendered)
        self.assertIn('@login_app', rendered)
        self.assertNotIn('hybrid_proxy', rendered)
        self.assertIn('reverse_proxy 127.0.0.1:19081', rendered)
        self.assertIn('@oidc_public', rendered)
        for path in ('/.well-known/*', '/oauth/v2/*', '/oidc/v1/*'):
            self.assertIn(path, rendered)
        self.assertIn('reverse_proxy 127.0.0.1:19080', rendered)
        self.assertIn('versions h2c 2', rendered)
        self.assertIn('header_up Host {host}', rendered)
        self.assertIn('header_up X-Forwarded-Proto https', rendered)
        self.assertIn('@admin_allowed', rendered)
        for path in ('/ui/console*', '/admin/v1*', '/management/v1*', '/system/v1*', '/zitadel.*'):
            self.assertIn(path, rendered)
        self.assertIn('remote_ip 127.0.0.1/8 10.0.0.0/8 100.64.0.0/10', rendered)
        self.assertIn('respond "Forbidden" 403', rendered)
        self.assertEqual(rendered.count('{'), rendered.count('}'))

    def test_fluxgate_template_renders_hybrid_proxy_cf_offload_mode(self):
        template = _jinja_env().from_string(
            (ROLE / 'templates/zitadel-site.fluxgate.conf.j2').read_text()
        )
        rendered = template.render(
            **_base_fluxgate_vars(
                zitadel_login_cf_upstream_url='https://iam-login.pages.dev',
                zitadel_login_cf_rewrite_host='iam-login.pages.dev',
            )
        )
        self.assertEqual(rendered.count('hybrid_proxy {'), 2)
        self.assertIn('upstream cf_login https://iam-login.pages.dev {', rendered)
        self.assertIn('weight 100', rendered)
        self.assertIn('rewrite_host iam-login.pages.dev', rendered)
        self.assertIn('upstream local_login http://127.0.0.1:19081 {', rendered)
        self.assertIn('weight 0', rendered)
        self.assertIn('role fallback', rendered)
        self.assertEqual(rendered.count('{'), rendered.count('}'))

    def test_doco_cd_validates_and_reloads_fluxgate_before_stack_wait(self):
        tasks = yaml.safe_load((ROLE / 'tasks/doco-cd.yml').read_text())
        names = [task.get('name') for task in tasks]

        guard = tasks[names.index('Validate edge proxy selection')]
        self.assertIn("zitadel_edge_proxy in ['fluxgate', 'caddy']", guard['ansible.builtin.assert']['that'])

        conf = tasks[names.index('Configure public IAM entry (Fluxgate)')]
        self.assertEqual(conf['ansible.builtin.template']['src'], 'zitadel-site.fluxgate.conf.j2')
        self.assertEqual(conf['ansible.builtin.template']['dest'], '{{ zitadel_fluxgate_fragment_path }}')
        self.assertEqual(conf['notify'], 'Reload fluxgate')
        self.assertEqual(conf['when'], "zitadel_edge_proxy == 'fluxgate'")

        validate = tasks[names.index('Validate Fluxgate entry before continuing')]
        self.assertEqual(
            validate['ansible.builtin.command']['argv'],
            [
                '{{ zitadel_fluxgate_binary }}',
                'validate',
                '--strict-gitops',
                '--offline',
                '--config',
                '{{ zitadel_fluxgatefile_path }}',
            ],
        )
        self.assertEqual(validate['changed_when'], False)
        self.assertEqual(validate['when'], "zitadel_edge_proxy == 'fluxgate'")

        apply = tasks[names.index('Apply validated Fluxgate entry')]
        self.assertEqual(
            apply['ansible.builtin.command']['argv'],
            ['{{ zitadel_fluxgate_binary }}', 'reload'],
        )
        self.assertEqual(apply['when'], "zitadel_edge_proxy == 'fluxgate'")

        self.assertLess(
            names.index('Validate Fluxgate entry before continuing'),
            names.index('Apply validated Fluxgate entry'),
        )
        self.assertLess(
            names.index('Apply validated Fluxgate entry'),
            names.index('Install independently scoped IAM GitOps reconciler'),
        )
        self.assertLess(
            names.index('Apply validated Fluxgate entry'),
            names.index('Wait for Doco-CD to reconcile the ZITADEL stack'),
        )

    def test_handlers_define_fluxgate_and_caddy_reloads(self):
        handlers = yaml.safe_load((ROLE / 'handlers/main.yml').read_text())
        by_name = {h['name']: h for h in handlers}
        self.assertEqual(
            by_name['Reload fluxgate']['ansible.builtin.command']['argv'],
            ['{{ zitadel_fluxgate_binary }}', 'reload'],
        )
        self.assertEqual(
            by_name['Reload caddy']['ansible.builtin.service'],
            {'name': 'caddy', 'state': 'reloaded'},
        )


if __name__ == '__main__':
    unittest.main()
