import importlib.util
import json
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
def module(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'scripts' / (name + '.py'))
    value = importlib.util.module_from_spec(spec); spec.loader.exec_module(value)
    return value
service = module('protocol_service')
modules = module('protocol_modules')

class ProtocolTests(unittest.TestCase):
    def test_status_reports_actual_binary_version_and_refreshes_after_replacement(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); binary = root / 'core'
            binary.write_text('#!/bin/sh\necho "sing-box version 1.14.1"\n'); binary.chmod(0o700)
            supervisor = service.Supervisor(root / 'runtime', str(binary))
            supervisor.write_status(None, 'idle')
            self.assertEqual('1.14.1', json.loads((root/'runtime/status.json').read_text())['core_version'])
            binary.write_text('#!/bin/sh\necho "3.37.0"\n')
            supervisor.write_status(None, 'idle')
            self.assertEqual('3.37.0', json.loads((root/'runtime/status.json').read_text())['core_version'])
            binary.write_text('#!/bin/sh\nexit 1\n')
            supervisor.write_status(None, 'idle')
            self.assertEqual('', json.loads((root/'runtime/status.json').read_text())['core_version'])

    def test_optional_ss_migration_preserves_custom_nginx_routes(self):
        before = 'location /custom {\n  proxy_pass http://ss:8388/;\n}\nlocation /manual { proxy_pass http://other:8388/; }\n# proxy_pass http://ss:8388/;'
        after = modules.migrate_nginx(before)
        self.assertIn('proxy_pass http://10.10.0.6:8388/;', after)
        self.assertIn('proxy_pass http://other:8388/;', after)
        self.assertIn('# proxy_pass http://10.10.0.6:8388/;', after)
        self.assertEqual(after, modules.migrate_nginx(after))
        self.assertEqual('  proxy_pass\n    http://10.10.0.6:8388/;\n',
                         modules.migrate_nginx('  proxy_pass\n    http://ss:8388/;\n'))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root/'config').mkdir(); (root/'update').mkdir()
            path = root/'config/nginx.conf'; path.write_text(before); inode = path.stat().st_ino
            with patch.object(modules, 'validate_upstream', side_effect=RuntimeError('invalid')):
                with self.assertRaises(RuntimeError): modules.prepare_upstream(root, 'nginx.conf')
            self.assertEqual(before, path.read_text())
            with patch.object(modules, 'validate_upstream'):
                modules.prepare_upstream(root, 'nginx.conf')
            self.assertEqual(after, path.read_text())
            self.assertEqual(inode, path.stat().st_ino)
            self.assertEqual(before, (root/'update/nginx.before-protocols.conf').read_text())

    def test_stored_xray_config_is_converted_before_the_core_starts(self):
        # Ядро 26.12.22 с settings.servers и settings.vnext не запускается, а стартует
        # оно раньше, чем бот перепишет xray.json: после обновления Xray не поднялся бы.
        server, user = {'address': '192.0.2.1', 'port': 443}, {'id': 'u', 'encryption': 'none', 'flow': ''}
        config = {'outbounds': [{'tag': 'direct', 'protocol': 'freedom'},
            {'tag': 'warp', 'protocol': 'socks', 'settings': {'servers': [{'address': '192.0.2.13', 'port': 1080}]}},
            {'tag': 'own', 'protocol': 'vless', 'settings': {'vnext': [server | {'users': [user | {'alterId': 0}]}]}, 'mux': {'enabled': True, 'xudpConcurrency': 16, 'xudpProxyUDP443': 'skip'}},
            {'tag': 'two', 'protocol': 'trojan', 'settings': {'servers': [server, server]}}],
            'dns': {'hosts': {'a.test': '1.1.1.1'}}, 'inbounds': [{'settings': {'clients': [{'email': 'Алиса/1'}]}}]}
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root/'config').mkdir(); (root/'logs/core').mkdir(parents=True)
            path = root/'config/xray.json'
            modules.prepare_xray(root)
            self.assertFalse(path.exists())
            for core, mux in (('origin', True), ('fork', False)):
                with self.subTest(core=core):
                    (root/'logs/core/xray_core').write_text(core + '\n')
                    path.write_text(json.dumps(config, ensure_ascii=False)); inode = path.stat().st_ino
                    modules.prepare_xray(root)
                    after = json.loads(path.read_text())
                    direct, warp, own, two = after['outbounds']
                    self.assertEqual((direct, two), (config['outbounds'][0], config['outbounds'][3]))
                    self.assertEqual(warp['settings'], {'address': '192.0.2.13', 'port': 1080})
                    # Свой выход с mux форк 26.12.23 иначе не примет, а потерять настройку нельзя.
                    moved = {} if mux else {'multiplex': {'maxInnerConns': 8, 'xudpMaxInnerConns': 16, 'xudpProxyUDP443': 'skip'}}
                    self.assertEqual(own['settings'], user | server | moved)
                    self.assertEqual('mux' in own, mux)
                    self.assertEqual(after['dns'], {'hosts': {'a.test': '1.1.1.1'}, 'servers': ['localhost']})
                    self.assertEqual(after['inbounds'], config['inbounds'])
                    self.assertEqual(path.stat().st_ino, inode)
                    text = path.read_text(); stamp = path.stat().st_mtime_ns
                    modules.prepare_xray(root)
                    self.assertEqual((path.read_text(), path.stat().st_mtime_ns), (text, stamp))
            # Слот 3 (26.7.28) читает прежний вид сам, а VLESS и Trojan без TLS на внешний
            # адрес принимает только в нём: после переноса ядро не поднималось.
            text = json.dumps(config, ensure_ascii=False)
            for core, kept in (('origin', False), ('', False), ('origin2', False), ('fork', False), ('origin3', True)):
                with self.subTest(core=core, kept=kept):
                    (root/'logs/core/xray_core').write_text(core + '\n'); path.write_text(text)
                    modules.prepare_xray(root)
                    self.assertEqual(path.read_text() == text, kept)
            # S3 у XDRIVE: 26.12.31 не запускается с отдельным бакетом, прежние ядра не знают нового вида.
            nested = {'remoteFolder': 'xd', 'service': 's3', 'secrets': ['a', 'b'], 's3': {'endpoint': 'https://s3.test', 'bucket': 'bkt', 'pathStyle': True, 'region': 'r1'}}
            flat = {'endpoint': 'https://s3.test/bkt', 'service': 's3', 'secrets': ['a', 'b'], 's3': {'prefix': 'xd', 'region': 'r1'}}
            stored = lambda x: {'inbounds': [{'tag': 'xdrive', 'streamSettings': {'method': 'xdrive', 'xdriveSettings': x}}], 'outbounds': []}
            for core, wanted in (('origin', flat), ('', flat), ('origin2', flat), ('fork', nested)):
                with self.subTest(xdrive=core):
                    (root/'logs/core/xray_core').write_text(core + '\n'); path.write_text(json.dumps(stored(nested)))
                    modules.prepare_xray(root)
                    self.assertEqual(json.loads(path.read_text()), stored(wanted))
            # Ядро 26.12.22 и новее в слоте 3: уберите исключение здесь, в prepare_xray и в Bot::ensureCoreFormat.
            pin = re.search(r'^XRAY_VERSION_3=v(\d+)\.(\d+)\.(\d+)', (ROOT/'.env').read_text(), re.M)
            self.assertLess(tuple(map(int, pin.groups())), (26, 12, 22))
            # Пустой файл новой установки и повреждённый файл не трогаем: их разбирает бот.
            for broken in ('', '[]', '{"outbounds": null}', '{"outbounds": ["x", {"protocol": "vless", "settings": []}]}',
                           '{"outbounds": [{"protocol": "vless", "settings": {}, "mux": {"enabled": true, "concurrency": "x"}}]}'):
                path.write_text(broken); modules.prepare_xray(root); self.assertEqual(path.read_text(), broken)
            path.write_text('{"outbounds": [')
            modules.prepare_xray(root)
            self.assertEqual(path.read_text(), '{"outbounds": [')

    def test_fresh_install_creates_self_certificate_before_nginx_check(self):
        # Чистая установка: nginx -t в compose up шёл раньше, чем php создавал
        # /certs/self_*, и make start отказывал на «cannot load certificate».
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root/'certs').mkdir()
            with patch.dict(os.environ, {'IP': '203.0.113.7'}):
                modules.ensure_self_certificate(root)
            public, private = root/'certs/self_public', root/'certs/self_private'
            self.assertEqual((0o644, 0o600), (public.stat().st_mode & 0o777, private.stat().st_mode & 0o777))
            subject = subprocess.run(['openssl', 'x509', '-noout', '-subject', '-in', str(public)],
                                     capture_output=True, text=True, check=True).stdout
            self.assertIn('CN=203.0.113.7', subject.replace(' ', ''))
            pubkey = lambda *args: subprocess.run(['openssl', *args], capture_output=True, check=True).stdout
            self.assertEqual(pubkey('x509', '-noout', '-pubkey', '-in', str(public)), pubkey('pkey', '-pubout', '-in', str(private)),
                             'ключ и сертификат из одной пары')
            before = (public.read_bytes(), private.read_bytes())
            modules.ensure_self_certificate(root)
            self.assertEqual(before, (public.read_bytes(), private.read_bytes()), 'готовая пара не перевыпускается')
            private.write_bytes(b'')
            modules.ensure_self_certificate(root)
            self.assertNotEqual(before[0], public.read_bytes(), 'пустой ключ — новая пара')
            self.assertEqual(['.well-known', 'self_private', 'self_public'], sorted(p.name for p in (root/'certs').iterdir()))
        calls = []
        with patch.object(modules, 'migrate_systemd_stop'), patch.object(modules, 'sync_certificates'), \
                patch.object(modules, 'settings'), patch.object(modules, 'compose') as compose, \
                patch.object(modules, 'ensure_self_certificate', side_effect=lambda root: calls.append('cert')), \
                patch.object(modules, 'prepare_upstream', side_effect=lambda root, name='upstream.conf': calls.append(name)), \
                patch.object(modules.sys, 'argv', ['protocol_modules.py', 'compose', 'up', '-d']):
            compose.return_value.returncode = 0
            modules.main()
        self.assertEqual(['cert', 'upstream.conf', 'nginx.conf', 'nginx_default.conf'], calls)

    def test_optional_ss_migration_covers_inactive_domain_template(self):
        before = ('#-domain\n    # server {\n    #     location /v2ray {\n'
                  '    #         proxy_pass http://ss:8388/;\n    #     }\n    # }\n#-domain\n'
                  '# Explanation: proxy_pass http://ss:8388/;\n'
                  '# proxy_pass http://custom:8388/;\n# proxy_pass http://ss:9000/;\n')
        after = modules.migrate_nginx(before)
        self.assertIn('    #         proxy_pass http://10.10.0.6:8388/;', after)
        self.assertIn('# Explanation: proxy_pass http://ss:8388/;', after)
        self.assertIn('# proxy_pass http://custom:8388/;', after)
        self.assertIn('# proxy_pass http://ss:9000/;', after)
        self.assertEqual(after, modules.migrate_nginx(after))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root/'config').mkdir(); (root/'update').mkdir()
            path = root/'config/nginx_default.conf'; path.write_text(before)
            inode = path.stat().st_ino
            with patch.object(modules, 'validate_upstream'):
                modules.prepare_upstream(root, path.name)
            self.assertEqual(after, path.read_text())
            self.assertEqual(inode, path.stat().st_ino)

    def test_shipped_nginx_templates_do_not_require_optional_ss_dns(self):
        for name in ('nginx.conf', 'nginx_default.conf'):
            with self.subTest(template=name):
                text = (ROOT/'config'/name).read_text()
                self.assertNotIn('proxy_pass http://ss:8388/;', text)
                self.assertEqual(2, text.count('proxy_pass http://10.10.0.6:8388/;'))

    def test_hysteria_container_starts_saved_configuration(self):
        for configured in (True, False):
            with self.subTest(configured=configured), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); (root/'authorized').write_text(''); (root/'public').write_text('fixture')
                if configured: (root/'hysteria.yaml').write_text('auth: {type: password, password: fixture}')
                script = (ROOT/'scripts/start_hysteria.sh').read_text()
                for old, new in [('/root/.ssh/authorized_keys', root/'authorized'), ('/ssh/key.pub', root/'public'),
                                 ('/config/hysteria.yaml', root/'hysteria.yaml'), ('/logs/hysteria', root/'log'), ('/usr/sbin/sshd', root/'sshd')]:
                    script = script.replace(old, str(new))
                for name, body in {'sshd':'exit 0', 'ssh-keygen':'exit 0',
                                   'tail':'sleep 0.2', 'hysteria':'printf "%s\\n" "$@" > "' + str(root/'started') + '"'}.items():
                    path = root/name; path.write_text('#!/bin/sh\n'+body+'\n'); path.chmod(0o700)
                subprocess.run(['sh'], input=script, text=True, capture_output=True, check=True, timeout=5,
                               env=os.environ | {'PATH':str(root)+':'+os.environ['PATH']})
                self.assertEqual(configured, (root/'started').exists())
                if configured: self.assertEqual(['server', '-c', str(root/'hysteria.yaml')], (root/'started').read_text().splitlines())

    def test_anytls_cover_keeps_website_after_last_access_is_revoked(self):
        for cover, enabled, expected in [(True, True, 'cover_only'), (False, True, 'idle'), (True, False, 'disabled')]:
            with self.subTest(cover=cover, enabled=enabled), tempfile.TemporaryDirectory() as directory:
                root = Path(directory); desired = root / 'desired.json'; generation = root / 'generation-test'
                generation.mkdir()
                inbound = {'type': 'anytls', 'users': []}
                if cover: inbound['fallback_server_name'] = 'website.example.test'
                desired.write_text(json.dumps({'schema': 1, 'protocol': 'anytls', 'revision': 1,
                    'enabled': enabled, 'users': {}, 'config': {'inbounds': [inbound], 'experimental': {'v2ray_api': {}}}}))
                with patch.dict('os.environ', {'PROTOCOL_DESIRED': str(desired)}):
                    supervisor = service.Supervisor(root / 'runtime')
                    with patch.object(supervisor, 'candidate', return_value=(generation, 'test')) as candidate, patch.object(supervisor, 'start') as start:
                        supervisor.tick()
                        self.assertEqual(cover and enabled, start.called)
                        self.assertEqual(cover and enabled, candidate.called)
                    self.assertEqual(expected, json.loads((root / 'runtime/status.json').read_text())['phase'])

    def test_trusttunnel_starts_without_dns_when_disabled(self):
        old = 'stream { upstream trusttunnel { server tt:8443; } map $ssl_preread_server_name $sni_name { default other; } }'
        new = modules.migrate_upstream(old)
        self.assertIn('server 10.10.0.18:8443;', new)
        self.assertIn('#anytls\n default other;', new)
        self.assertEqual(new, modules.migrate_upstream(new))
        with patch.object(modules, 'bindings', return_value={}):
            self.assertIn('tt', modules.environment(modules.DEFAULTS)['COMPOSE_PROFILES'].split(','))
            self.assertNotIn('tt', modules.environment(modules.DEFAULTS | {'tt': False})['COMPOSE_PROFILES'].split(','))

    def test_ipsec_filter_preserves_secrets_and_other_connections(self):
        text = 'connections { ikev2 { local { auth = pubkey } } l2tp { version = 1 } custom { key = "{text}" } }\nsecrets { eap-user { secret = "synthetic } secret" } }'
        only_ike = modules.filter_ipsec(text, True, False)
        self.assertIn('ikev2 {', only_ike); self.assertNotIn('l2tp {', only_ike)
        self.assertIn('custom {', only_ike); self.assertIn('secret = "synthetic } secret"', only_ike)
        only_l2tp = modules.filter_ipsec(text, False, True)
        self.assertNotIn('ikev2 {', only_l2tp); self.assertIn('l2tp {', only_l2tp)
        self.assertEqual(text, modules.filter_ipsec(text))
        with self.assertRaises(ValueError): modules.filter_ipsec('connections { ikev2 {', False, True)

    def test_profiles_exclude_disabled_containers(self):
        settings = modules.DEFAULTS | {'oc': False, 'ovpn': False, 'tt': False, 'hy': False, 'ss': False, 'dnstt': False, 'telemt': False, 'l2tp': False, 'ikev2': False}
        with patch.dict('os.environ', {'VER': 'test'}):
            self.assertEqual('', modules.environment(settings)['COMPOSE_PROFILES'])
            settings['ikev2'] = True
            env = modules.environment(settings)
            self.assertEqual('ipsec', env['COMPOSE_PROFILES'])
            self.assertEqual('1', env['IPSEC_IKEV2_ENABLED']); self.assertEqual('0', env['IPSEC_L2TP_ENABLED'])

    def test_telemt_toggle_recreates_only_its_container_and_keeps_state(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root/'config/telemt').mkdir(parents=True); (root/'update').mkdir()
            saved = root/'config/telemt/telemt.toml'; saved.write_text('synthetic saved configuration')
            status = root/'config/protocol-services.status.json'
            desired = root/'config/protocol-services.json'
            old = modules.DEFAULTS.copy()
            status.write_text(json.dumps({'ok': True, 'settings': old, 'bindings': {}}))
            with patch.object(modules, 'bindings', return_value={}), patch.object(modules, 'sync_certificates'), \
                 patch.object(modules, 'container_states', side_effect=[{}, {'telemt': 'running'}, {'telemt': 'running'}]), \
                 patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)) as compose:
                desired.write_text(json.dumps(old | {'telemt': False}))
                modules.apply(root)
                self.assertEqual([['stop', '--timeout', '45', 'telemt'], ['rm', '--force', 'telemt']],
                                 [call.args[1] for call in compose.call_args_list])
                self.assertEqual(['telemt'], json.loads(status.read_text())['changed'])
                compose.reset_mock()
                desired.write_text(json.dumps(old))
                modules.apply(root)
                self.assertEqual([['up', '-d', '--no-deps', 'telemt']], [call.args[1] for call in compose.call_args_list])
                self.assertEqual('synthetic saved configuration', saved.read_text())

    def test_upstream_migration_preserves_customization_and_is_repeatable(self):
        old = 'stream {\n upstream ocserv { server oc:443; }\n upstream openvpn { server ovpn:1194; }\n map $ssl_preread_server_name $sni_name { custom.test other; }\n}'
        new = modules.migrate_upstream(old)
        self.assertIn('server 10.10.0.11:443;', new); self.assertIn('custom.test other;', new)
        self.assertIn('listen 127.0.0.1:10444 proxy_protocol;', new)
        self.assertEqual(new, modules.migrate_upstream(new))

    def test_upstream_fixed_addresses_preserve_custom_backends_and_old_zones(self):
        old = 'stream {\n upstream ocserv { zone ocserv 64k; server oc:443 resolve; }\n upstream openvpn { server ovpn:1194; }\n upstream trusttunnel { zone trusttunnel 64k; server custom.test:8443 resolve; }\n upstream anytls_backend { zone anytls_backend 64k; server anytls:8443 resolve; }\n upstream anytls_bridge { server 127.0.0.1:10444; }\n upstream custom { server oc:443 resolve; }\n map $ssl_preread_server_name $sni_name { custom.test other; }\n}'
        new = modules.migrate_upstream(old)
        self.assertIn('zone ocserv 64k; server 10.10.0.11:443;', new)
        self.assertIn('server 10.10.0.19:1194;', new)
        self.assertIn('zone anytls_backend 64k; server 10.10.0.22:8443;', new)
        self.assertIn('server custom.test:8443 resolve;', new)
        self.assertIn('upstream custom { server oc:443 resolve; }', new)
        self.assertEqual(new, modules.migrate_upstream(new))
        self.assertIn('server oc:9443;', modules.migrate_upstream(old.replace('oc:443 resolve;', 'oc:9443;')))

    def test_log_mounts_and_static_upstreams_match_compose(self):
        compose = (ROOT / 'docker-compose.yml').read_text()
        def block(service):
            return re.search(r'^    ' + service + r':\n(.*?)(?=^    [a-z][a-z0-9_-]*:|\Z)', compose, re.M | re.S).group(1)
        for service, log in [('wg', 'wireguard'), ('wg1', 'wireguard1'), ('wp', 'warp'), ('proxy', 'shadowsocks_proxy')]:
            self.assertIn(f'- ./logs/{log}:/logs/{log}', block(service))
        upstream = modules.migrate_upstream((ROOT / 'config/upstream.conf').read_text())
        for service, name, port in [('oc', 'ocserv', 443), ('ovpn', 'openvpn', 1194), ('tt', 'trusttunnel', 8443), ('anytls', 'anytls_backend', 8443)]:
            address = re.search(r'ipv4_address: ([0-9.]+)', block(service)).group(1)
            self.assertRegex(upstream, r'upstream ' + name + r'\s*\{[^}]*server ' + re.escape(address) + ':' + str(port) + ';')

    def test_usage_deltas_reset_and_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            supervisor = service.Supervisor(directory)
            supervisor.active = ['0123456789abcdef']
            record = {'upload': 10, 'download': 20, 'last': {'upload': 2, 'download': 3}}
            supervisor.usage['users'][supervisor.active[0]] = record
            with patch.object(supervisor, 'alive', return_value=True), patch.object(supervisor, 'counters', return_value={supervisor.active[0]: {'upload': 7, 'download': 13}}):
                supervisor.collect(); supervisor.collect()
            self.assertEqual((15,30), (record['upload'],record['download']))
            persisted = service.Supervisor(directory)
            self.assertEqual(30, persisted.usage['users'][supervisor.active[0]]['download'])
            with patch.object(supervisor, 'alive', return_value=True), patch.object(supervisor, 'counters', return_value={supervisor.active[0]: {'upload': 1, 'download': 2}}): supervisor.collect()
            self.assertEqual((16,32), (record['upload'],record['download']))
            (Path(directory) / 'usage.json').write_text('{broken')
            with self.assertRaises(ValueError): service.Supervisor(directory)

    def test_new_counter_is_confirmed_before_the_core_starts(self):
        # Бот считает новый счётчик подтверждённым по usage.json. Ядро, которое не
        # запускается (занят порт, нет сертификата), не должно задерживать запись.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); uid = '0123456789abcdef'
            def desired(revision, reset):
                service.atomic_json(root / 'desired.json', {'schema': 1, 'protocol': 'anytls', 'revision': revision, 'enabled': True, 'settings': {'sni': 'x'},
                    'users': {uid: {'enabled': True, 'password': ''.ljust(43, 'p'), 'reset': reset, 'expires': None, 'quota': 100}},
                    'config': {'inbounds': [{'type': 'anytls', 'users': []}], 'experimental': {'v2ray_api': {}}}})
            service.atomic_json(root / 'usage.json', {'users': {}})
            desired(1, 'a' * 16)
            supervisor = service.Supervisor(root)
            with patch.object(supervisor, 'candidate', side_effect=RuntimeError('port_in_use')):
                for revision, reset in ((1, 'a' * 16), (2, 'b' * 16)):
                    desired(revision, reset)
                    with self.assertRaisesRegex(RuntimeError, 'port_in_use'): supervisor.tick()
                    row = json.loads((root / 'usage.json').read_text())['users'][uid]
                    self.assertEqual((reset, 0, 0), (row['reset'], row['upload'], row['download']))
                    supervisor.usage['users'][uid]['upload'] = 60
                with patch.object(service, 'atomic_json') as write, self.assertRaisesRegex(RuntimeError, 'port_in_use'): supervisor.tick()
                write.assert_not_called()

    def test_migration_validates_before_writing_and_keeps_concurrent_edit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root / 'config').mkdir(); (root / 'update').mkdir()
            path = root / 'config/upstream.conf'
            old = 'stream { map $ssl_preread_server_name $sni_name { default other; } }'
            path.write_text(old)
            with patch.object(modules, 'validate_upstream', side_effect=ValueError('invalid')):
                with self.assertRaises(ValueError): modules.prepare_upstream(root)
            self.assertEqual(old, path.read_text())
            def concurrent_edit(_root, _candidate, _service='up'):
                if 'custom' not in path.read_text(): path.write_text(old.replace('default other;', 'default other; custom.test other;'))
            with patch.object(modules, 'validate_upstream', side_effect=concurrent_edit) as validate:
                modules.prepare_upstream(root)
            self.assertEqual(2, validate.call_count)
            self.assertIn('custom.test other;', path.read_text())
            self.assertIn('custom.test other;', (root / 'update/upstream.before-protocols.conf').read_text())

    def test_failed_usage_write_keeps_exact_totals_in_memory(self):
        with tempfile.TemporaryDirectory() as directory:
            supervisor = service.Supervisor(directory)
            uid = '0123456789abcdef'
            supervisor.active = [uid]
            supervisor.usage['users'][uid] = {'upload': 0, 'download': 0}
            supervisor.stats_time = 123
            with patch.object(supervisor, 'alive', return_value=True), patch.object(supervisor, 'counters', return_value={uid: {'upload': 10, 'download': 20}}):
                with patch.object(service, 'atomic_json', side_effect=OSError('disk full')):
                    supervisor.collect()
                self.assertGreater(supervisor.stats_time, 123)
                self.assertEqual(20, supervisor.usage['users'][uid]['download'])
                self.assertFalse((Path(directory) / 'usage.json').exists())
                supervisor.collect()
            self.assertEqual(20, service.Supervisor(directory).usage['users'][uid]['download'])

    def test_full_disk_keeps_the_core_and_still_closes_an_expired_user(self):
        with tempfile.TemporaryDirectory() as disk, tempfile.TemporaryDirectory() as memory:
            root = Path(disk)
            users = {c * 16: {'enabled': True, 'password': ''.ljust(43, c), 'reset': 'b' * 16, 'quota': None, 'expires': None} for c in 'ac'}
            users['a' * 16]['expires'] = int(service.time.time()) + 3600
            state = {'schema': 1, 'protocol': 'anytls', 'revision': 1, 'enabled': True, 'users': users, 'settings': {'sni': ''},
                     'config': {'inbounds': [{'type': 'anytls', 'users': []}], 'experimental': {'v2ray_api': {}}}}
            service.atomic_json(root / 'desired.json', state); service.atomic_json(root / 'usage.json', {'users': {}})
            supervisor = service.Supervisor(root, '/bin/true')
            supervisor.generations = Path(memory)
            write, starts = service.atomic_json, []
            def full(path, data):
                if root in Path(path).parents: raise OSError('disk full')
                write(path, data)
            def start(directory, active):
                starts.append((directory.parent, sorted(active)))
                supervisor.process, supervisor.active = subprocess.Popen(['sleep', '30']), list(active)
            with patch.object(supervisor, 'start', side_effect=start), patch.object(supervisor, 'counters', return_value={}):
                supervisor.tick()
                running = supervisor.process
                with patch.object(service, 'atomic_json', side_effect=full):
                    for _ in range(3):
                        supervisor.last_poll = -10
                        supervisor.tick()
                    self.assertIs(running, supervisor.process)
                    self.assertTrue(supervisor.alive())
                    now = service.time.time()
                    with patch.object(service.time, 'time', return_value=now + 7200): supervisor.tick()
                self.assertEqual([(Path(memory), ['a' * 16, 'c' * 16]), (Path(memory), ['c' * 16])], starts)
                self.assertIsNotNone(running.poll())
                supervisor.stop()
            self.assertEqual([], list(root.glob('generation-*')))

    def test_control_state_is_separate_from_writable_runtime(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); control = root / 'desired.json'; runtime = root / 'runtime'
            control.write_text(json.dumps({'schema': 1, 'protocol': 'anytls', 'revision': 1, 'enabled': False, 'users': {},
                'config': {'inbounds': [{'type': 'anytls', 'users': []}], 'experimental': {'v2ray_api': {}}}}))
            before = control.read_bytes()
            with patch.dict('os.environ', {'PROTOCOL_DESIRED': str(control)}):
                supervisor = service.Supervisor(runtime); supervisor.tick()
            self.assertEqual(before, control.read_bytes())
            self.assertFalse((runtime / 'desired.json').exists())
            self.assertEqual('disabled', json.loads((runtime / 'status.json').read_text())['phase'])
            self.assertTrue((runtime / 'usage.json').exists())

    def test_empty_stats_response_is_available_zero(self):
        with tempfile.TemporaryDirectory() as directory:
            supervisor = service.Supervisor(directory)
            for payload in ({}, {'stat': None}, {'stat': []}):
                with patch.object(service.subprocess, 'run') as run:
                    run.return_value.stdout = json.dumps(payload)
                    self.assertEqual({}, supervisor.counters())

    def test_only_selected_certificates_are_copied_and_symlinks_cannot_escape(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); certs = root / 'certs'; certs.mkdir()
            (certs / 'public').write_bytes(b'public'); (certs / 'private').write_bytes(b'synthetic-key')
            (certs / 'other-vpn-ca').write_bytes(b'must-not-copy')
            desired = root / 'config/protocols/anytls/desired.json'; desired.parent.mkdir(parents=True)
            desired.write_text(json.dumps({'settings': {'certificate': '/certs/public', 'private_key': '/certs/private'}}))
            modules.sync_certificates(root, modules.DEFAULTS | {'anytls': True})
            destination = root / 'update/protocol-certs/anytls'
            self.assertEqual(['private', 'public'], sorted(p.name for p in destination.iterdir()))
            self.assertEqual(0o600, (destination / 'private').stat().st_mode & 0o777)
            (certs / 'private').unlink(); (root / 'outside').write_text('outside'); (certs / 'private').symlink_to(root / 'outside')
            with self.assertRaises(ValueError): modules.sync_certificates(root, modules.DEFAULTS | {'anytls': True})
            self.assertEqual(b'synthetic-key', (destination / 'private').read_bytes())

    def test_runtime_log_is_bounded_without_changing_its_inode(self):
        with tempfile.TemporaryDirectory() as directory:
            supervisor = service.Supervisor(directory)
            log = Path(directory) / 'core.log'; log.write_bytes(b'A' * (2 * 1024 * 1024))
            inode = log.stat().st_ino
            supervisor.tick()
            self.assertEqual(inode, log.stat().st_ino)
            self.assertEqual(65536, log.stat().st_size)

    def test_busy_port_does_not_block_disabling_another_protocol(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root / 'config').mkdir(); (root / 'update').mkdir()
            old = modules.DEFAULTS | {'tuic': True}
            current = old | {'oc': False}
            (root / 'config/protocol-services.json').write_text(json.dumps(current))
            status = root / 'config/protocol-services.status.json'
            status.write_text(json.dumps({'ok': True, 'settings': old, 'bindings': {'tuic': 9443}}))
            calls = []
            def compose(_settings, arguments, **_kwargs):
                calls.append(arguments)
                return subprocess.CompletedProcess(arguments, 0, b'')
            with patch.object(modules, 'sync_certificates'), patch.object(modules, 'bindings', return_value={'tuic': 24445}), \
                    patch.object(modules, 'check_port', side_effect=RuntimeError('occupied')), patch.object(modules, 'compose', side_effect=compose):
                modules.apply(root)
            actual = json.loads(status.read_text())
            self.assertFalse(actual['ok']); self.assertFalse(actual['settings']['oc'])
            self.assertEqual(9443, actual['bindings']['tuic'])
            self.assertEqual('port_unavailable', actual['errors']['tuic'])
            self.assertIn(['rm', '--force', 'oc'], calls)
            self.assertFalse(any(args[-1] == 'tuic' for args in calls))

    def test_tls_identity_mismatch_is_rejected_before_core_change(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cert, key = root / 'cert.pem', root / 'key.pem'
            subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                            '-subj', '/CN=protocol.test', '-addext', 'subjectAltName=DNS:protocol.test',
                            '-keyout', str(key), '-out', str(cert)], capture_output=True, check=True)
            supervisor = service.Supervisor(root / 'state', binary='/bin/true')
            config = {'inbounds': [{'tls': {'certificate_path': str(cert), 'key_path': str(key)}}]}
            import copy
            generation, fingerprint = supervisor.candidate(copy.deepcopy(config), {'settings': {'sni': 'protocol.test'}})
            self.assertTrue((generation / 'config.json').exists())
            supervisor.fingerprint = fingerprint
            with patch.object(supervisor, 'alive', return_value=True):
                with self.assertRaisesRegex(RuntimeError, 'tls_name_mismatch'):
                    supervisor.candidate(copy.deepcopy(config), {'settings': {'sni': 'wrong.test'}})
            self.assertTrue((generation / 'config.json').exists())

class DiagnosticTests(unittest.TestCase):
    def test_tcp_time_wait_does_not_block_restart(self):
        import socket
        with tempfile.TemporaryDirectory() as directory:
            with socket.socket() as listener:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                listener.bind(('127.0.0.1', 0)); listener.listen()
                port = listener.getsockname()[1]
                with socket.create_connection(('127.0.0.1', port), timeout=2) as peer:
                    connection, _ = listener.accept()
                    with connection:
                        connection.shutdown(socket.SHUT_WR)
                        self.assertEqual(peer.recv(1), b'')
                        peer.shutdown(socket.SHUT_WR)
                        self.assertEqual(connection.recv(1), b'')
            supervisor = service.Supervisor(Path(directory) / 'state', binary='/bin/true')
            config = {'inbounds': [{'type': 'anytls', 'listen': '127.0.0.1', 'listen_port': port}]}
            supervisor.check_ports(config)

    def test_busy_port_and_own_port_are_distinguished(self):
        import socket
        with tempfile.TemporaryDirectory() as directory, socket.socket() as occupied:
            occupied.bind(('127.0.0.1', 0)); occupied.listen()
            config = {'inbounds': [{'type': 'anytls', 'listen': '127.0.0.1', 'listen_port': occupied.getsockname()[1]}]}
            supervisor = service.Supervisor(Path(directory) / 'state', binary='/bin/true')
            with self.assertRaisesRegex(RuntimeError, 'port_in_use'):
                supervisor.check_ports(config)
            current = Path(directory) / 'current'; current.mkdir()
            service.atomic_json(current / 'config.json', config); supervisor.current = current
            with patch.object(supervisor, 'alive', return_value=True):
                supervisor.check_ports(config)
            supervisor.last_success = 1234; supervisor.last_validation = 1233
            supervisor.write_status(None, 'error')
            result = service.read_json(supervisor.root / 'status.json')
            self.assertEqual(result['last_success'], 1234)
            self.assertEqual(result['last_validation'], 1233)

    def test_missing_core_has_safe_category(self):
        with tempfile.TemporaryDirectory() as directory:
            supervisor = service.Supervisor(Path(directory) / 'state', binary='/definitely-missing-core')
            with self.assertRaisesRegex(RuntimeError, '^core_unavailable$'):
                supervisor.candidate({'inbounds': [{}]}, {'settings': {'sni': 'test'}})


class SystemdMigrationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        directory = Path(temporary.name)
        self.root = directory / 'installation with spaces'; (self.root / 'update').mkdir(parents=True)
        self.unit = directory / 'vpnbot.service'
        self.old_stop = b'ExecStop=/bin/sh -c "docker compose down --remove-orphans"'
        self.before = (b'[Unit]\n# Example: ' + self.old_stop + b'\n[Service]\nWorkingDirectory='
                       + str(self.root).encode() + b'\nEnvironment=KEEP_CUSTOM=true\n' + self.old_stop
                       + b'\nExecStopPost=/bin/true\n')
        self.unit.write_bytes(self.before); self.unit.chmod(0o640)
        mocked = patch.object(modules, 'SYSTEMD_UNIT', self.unit); mocked.start(); self.addCleanup(mocked.stop)
        self.backup = self.root / 'update/vpnbot.service.before-protocols'

    def test_stock_stop_is_upgraded_without_changing_custom_data(self):
        with patch.object(modules.subprocess, 'run') as reload:
            self.assertTrue(modules.migrate_systemd_stop(self.root))
            self.assertFalse(modules.migrate_systemd_stop(self.root))
        text = self.unit.read_bytes()
        self.assertIn(b'# Example: ' + self.old_stop + b'\n', text)
        self.assertIn(b'Environment=KEEP_CUSTOM=true\n', text)
        self.assertIn(b'ExecStopPost=/bin/true\n', text)
        self.assertIn(b'\nExecStop=/bin/sh -c "sh ./scripts/stop_update.sh ./update/update_pid && docker compose --profile \'*\' down --remove-orphans"\n', text)
        self.assertEqual(self.before, self.backup.read_bytes())
        self.assertEqual(0o600, self.backup.stat().st_mode & 0o777)
        self.assertEqual(0o640, self.unit.stat().st_mode & 0o777)
        reload.assert_called_once_with(['systemctl', 'daemon-reload'], capture_output=True, check=True, timeout=30)

    def test_previous_profile_aware_stop_is_also_upgraded(self):
        previous = self.before.replace(b'\n' + self.old_stop + b'\n',
                                       b'\nExecStop=/bin/sh -c "docker compose --profile \'*\' down --remove-orphans"\n')
        self.unit.write_bytes(previous)
        with patch.object(modules.subprocess, 'run'):
            self.assertTrue(modules.migrate_systemd_stop(self.root))
            self.assertFalse(modules.migrate_systemd_stop(self.root))
        self.assertIn(b'stop_update.sh ./update/update_pid && docker compose', self.unit.read_bytes())
        self.assertEqual(previous, self.backup.read_bytes())

    def test_foreign_custom_and_symlink_units_are_preserved(self):
        with patch.object(modules.subprocess, 'run') as reload:
            foreign = self.before.replace(str(self.root).encode(), b'/different/installation')
            self.unit.write_bytes(foreign)
            self.assertFalse(modules.migrate_systemd_stop(self.root)); self.assertEqual(foreign, self.unit.read_bytes())
            custom = self.before.replace(b'\n' + self.old_stop + b'\n', b'\nExecStop=/usr/local/bin/custom-stop\n')
            self.unit.write_bytes(custom)
            self.assertFalse(modules.migrate_systemd_stop(self.root)); self.assertEqual(custom, self.unit.read_bytes())
            target = self.root / 'custom.service'; target.write_bytes(self.before)
            self.unit.unlink(); self.unit.symlink_to(target)
            self.assertFalse(modules.migrate_systemd_stop(self.root)); self.assertEqual(self.before, target.read_bytes())
            reload.assert_not_called()

    def test_daemon_reload_failure_restores_original_unit(self):
        failure = subprocess.CalledProcessError(1, ['systemctl', 'daemon-reload'])
        with patch.object(modules.subprocess, 'run', side_effect=[failure, subprocess.CompletedProcess([], 0)]):
            with self.assertRaises(subprocess.CalledProcessError): modules.migrate_systemd_stop(self.root)
        self.assertEqual(self.before, self.unit.read_bytes())
        self.assertEqual(self.before, self.backup.read_bytes())
        self.assertFalse(list(self.unit.parent.glob('*.tmp')))

    def test_failed_unit_replace_keeps_working_unit(self):
        replace = modules.os.replace
        def fail_unit(source, target):
            if target == self.unit: raise OSError('ENOSPC')
            return replace(source, target)
        with patch.object(modules.os, 'replace', side_effect=fail_unit), patch.object(modules.subprocess, 'run') as reload:
            with self.assertRaises(OSError): modules.migrate_systemd_stop(self.root)
            reload.assert_not_called()
        self.assertEqual(self.before, self.unit.read_bytes())
        self.assertFalse(list(self.unit.parent.glob('*.tmp')))

    def test_concurrent_unit_edit_is_not_overwritten(self):
        replace = modules.os.replace
        edited = self.before + b'# concurrent administrator edit\n'
        def edit_after_backup(source, target):
            result = replace(source, target)
            if target == self.backup: self.unit.write_bytes(edited)
            return result
        with patch.object(modules.os, 'replace', side_effect=edit_after_backup), patch.object(modules.subprocess, 'run') as reload:
            with self.assertRaises(RuntimeError): modules.migrate_systemd_stop(self.root)
            reload.assert_not_called()
        self.assertEqual(edited, self.unit.read_bytes())


if __name__ == '__main__': unittest.main()
