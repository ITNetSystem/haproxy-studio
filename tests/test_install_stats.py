import json
from pathlib import Path
import runpy
import subprocess
import tempfile
import unittest
from unittest.mock import patch


class InstallStatsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.config = self.root / 'config.json'
        self.haproxy = self.root / 'haproxy.cfg'
        self.original = b'global\n    maxconn 100\ndefaults\n    mode http\n'
        self.haproxy.write_bytes(self.original)
        self.config.write_text(json.dumps(dict(config_file=str(self.haproxy), haproxy_binary='/usr/sbin/haproxy',
                                               runtime_socket='/var/lib/haproxy/stats')))
        source = Path(__file__).resolve().parents[1] / 'scripts/setup-config.py'
        self.setup_stats = runpy.run_path(str(source))['setup_stats']
        self.scope = self.setup_stats.__globals__

    def test_management_enabled_only_after_config_and_health_checks(self):
        enable = self.scope['enable_management']
        before = self.config.read_bytes()
        with patch('haproxy_studio.startup.require_compatible') as compatible, patch('subprocess.run') as run:
            run.side_effect = subprocess.CalledProcessError(1, ['haproxy', '-c'])
            with self.assertRaises(subprocess.CalledProcessError):
                enable(self.config)
            self.assertEqual(before, self.config.read_bytes())
            run.side_effect = None
            run.reset_mock()
            enable(self.config)
        compatible.assert_called_with('/usr/sbin/haproxy')
        self.assertEqual(['/usr/sbin/haproxy', '-c', '-f', str(self.haproxy)], run.call_args_list[0].args[0])
        self.assertEqual(['systemctl', 'is-active', '--quiet', 'haproxy'], run.call_args_list[1].args[0])
        self.assertFalse(json.loads(self.config.read_text())['read_only'])
        self.assertEqual(self.original, self.haproxy.read_bytes())

    def test_move_direct_listener_updates_ip_origin_and_certificate(self):
        config = dict(bind='192.0.2.10', port=9130, public_url='https://192.0.2.10:9130',
                      studio_name='Панель', tls_cert='/old/cert.pem', tls_key='/old/key.pem',
                      studio_certificate_label='previous.pem', read_only=False)
        self.config.write_text(json.dumps(config))
        with patch.dict(self.scope, create_certificate=lambda state, address: (address + '.crt', address + '.key')):
            self.scope['configure']('192.0.2.20', self.config, self.config)
        actual = json.loads(self.config.read_text())
        self.assertEqual('https://192.0.2.20:9130', actual['public_url'])
        self.assertEqual('192.0.2.20.crt', actual['tls_cert'])
        self.assertEqual('Панель', actual['studio_name'])
        self.assertFalse(actual['read_only'])
        self.assertNotIn('studio_certificate_label', actual)

    def test_backup_listener_keeps_the_published_address(self):
        config=dict(bind='127.0.0.1',public_url='https://studio.example.test',read_only=False)
        self.config.write_text(json.dumps(config))
        with patch.dict(self.scope, create_certificate=lambda state,address:(address+'.crt',address+'.key')):
            self.scope['configure']('192.0.2.20',self.config,self.config,backup=True)
        actual=json.loads(self.config.read_text())
        self.assertEqual('192.0.2.20',actual['bind'])
        self.assertEqual(config['public_url'],actual['public_url'])
        self.assertTrue(actual['backup_https'])
        self.assertEqual('192.0.2.20.crt',actual['tls_cert'])

    def test_move_listener_keeps_existing_https_origin(self):
        config = dict(bind='192.0.2.10', public_url='https://studio.example.test',
                      tls_cert='/custom/cert.pem', tls_key='/custom/key.pem')
        self.config.write_text(json.dumps(config))
        self.scope['configure']('192.0.2.20', self.config, self.config)
        self.assertEqual(dict(config, bind='192.0.2.20'), json.loads(self.config.read_text()))
        self.scope['configure']('127.0.0.1', self.config, self.config)
        self.assertEqual(dict(bind='127.0.0.1', public_url=config['public_url']), json.loads(self.config.read_text()))

    def test_existing_configured_socket_is_used_without_reload(self):
        self.haproxy.write_bytes(self.original.replace(b'    maxconn', b'    stats socket /run/local.sock level user\n    maxconn'))
        before = self.haproxy.read_bytes()
        with patch.dict(self.scope, runtime_ready=lambda name: name == '/run/local.sock'):
            with patch('subprocess.run') as run:
                self.setup_stats(self.config)
                run.assert_not_called()
        self.assertEqual('/run/local.sock', json.loads(self.config.read_text())['runtime_socket'])
        self.assertEqual(before, self.haproxy.read_bytes())

    def test_new_socket_is_backed_up_validated_and_checked_after_reload(self):
        ready = False

        def run(args, *, check):
            nonlocal ready
            if args[0] == 'systemctl':
                ready = True
            else:
                self.assertEqual(self.original, self.haproxy.read_bytes())
                self.assertIn(b'mode 600 level user', Path(args[3]).read_bytes())

        with patch.dict(self.scope, runtime_ready=lambda name: ready and name == '/run/haproxy-studio-stats.sock'):
            with patch('subprocess.run', side_effect=run):
                self.setup_stats(self.config)
        self.assertIn(b'stats socket /run/haproxy-studio-stats.sock mode 600 level user', self.haproxy.read_bytes())
        self.assertEqual('/run/haproxy-studio-stats.sock', json.loads(self.config.read_text())['runtime_socket'])
        self.assertEqual(self.original, next(self.root.glob('haproxy.cfg.before-stats-*')).read_bytes())


    def test_reload_failure_restores_config_and_leaves_studio_settings(self):
        before = self.config.read_bytes()

        def run(args, *, check):
            if args[0] == 'systemctl' and check:
                raise subprocess.CalledProcessError(1, args)

        with patch.dict(self.scope, runtime_ready=lambda name: False):
            with patch('subprocess.run', side_effect=run):
                with self.assertRaises(subprocess.CalledProcessError):
                    self.setup_stats(self.config)
        self.assertEqual(self.original, self.haproxy.read_bytes())
        self.assertEqual(before, self.config.read_bytes())
