"""Связь между источниками в Compose и каталогом Menu → config → логи."""
import ast
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]


class LogSourcesTest(unittest.TestCase):
    def test_service_coverage(self):
        compose = (ROOT / 'docker-compose.yml').read_text().split('\nservices:', 1)[1]
        parts = re.split(r'^    ([\w-]+):[ \t]*$', compose, flags=re.M)
        services = dict(zip(parts[1::2], parts[2::2]))
        bot = (ROOT / 'app/bot.php').read_text()
        flat = ast.literal_eval(bot.split('private const FLAT_LOGS = ')[1].split(';', 1)[0])
        self.assertEqual(len(flat), len(set(flat)))
        catalog = bot.split('protected function logPaths()')[1].split('return $out;', 1)[0]
        shared = {
            'up': 'upstream_access upstream_error', 'ng': 'nginx_error nginx_http_access',
            'php': 'php_error unit_access unit_error', 'service': 'php_error',
            'dockerproxy': 'dockerproxy_access dockerproxy_error',
            'wg': 'wireguard', 'wg1': 'wireguard1', 'ad': 'adguard', 'telemt': 'telemt',
            'xr': 'xray xray_stdout', 'oc': 'ocserv.log', 'np': 'caddy', 'wp': 'warp',
            'proxy': 'shadowsocks_proxy', 'ss': 'shadowsocks', 'dnstt': 'dnstt',
            'ovpn': 'openvpn.log openvpn-connections.log',
            'ipsec': 'ipsec.log ipsec-connections.log l2tp.log', 'tt': 'trusttunnel.log',
            'hy': 'hysteria',
        }
        native = {'anytls', 'mieru', 'tuic', 'masque', 'snolc', 'shadowtls'}
        self.assertEqual(set(services), set(shared) | native | {'turn', 'call'})
        for name, names in shared.items():
            if name in ('php', 'service'):
                self.assertRegex(services[name], r'\./logs/?:/logs/?\s')
            elif name == 'np':
                self.assertIn('./logs/np:/logs', services[name])
            else:
                for source in names.split():
                    self.assertIn(f'./logs/{source}:/logs/{source}', services[name])
            self.assertFalse(set(names.split()) - set(flat), name)
        for name in ('php', 'service'):
            self.assertIn('./config/:/config/', services[name])
        self.assertIn('./config/hysteria/runtime:/var/lib/hysteria', services['hy'])
        self.assertIn("'hysteria'", catalog)
        for name in native:
            self.assertIn(f'./config/protocols/{name}/runtime:/state', services[name])
            self.assertIn(f"'{name}'", catalog)
        for name, folder in [('turn', 'runtime'), ('call', 'state')]:
            self.assertIn(f'./config/{name}/{folder}:/state', services[name])
            self.assertIn(f'/{folder}/{name}.log', catalog)
        for source in [*ROOT.glob('scripts/start*.sh'), *ROOT.glob('config/nginx*.conf')]:
            files = set(re.findall(r'/logs/([\w.-]+)', source.read_text()))
            state = {'.lock.ovpn-pki', '.lock.telemt', 'geodata', 'core'}
            self.assertFalse(files - state - set(flat), source.name)

    def test_turn_log_and_retarget(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            script = (ROOT / 'scripts/start_turn.sh').read_text()
            # Проверяем непривилегированную часть без сети и реального моста.
            script = script.replace('/turn/target', './target').replace('/state', '.')
            script = script.replace('sleep 5', 'sleep 0.05').replace('sleep 2', 'sleep 0.05')
            (root / 'start').write_text(script)
            server = root / 'turn-server'
            server.write_text('#!/bin/sh\necho unfiltered-data\nexec sleep 30\n')
            server.chmod(0o755)
            if not os.geteuid():
                os.chown(root, 65534, 65534)
            path = root / 'turn.log'
            env = dict(os.environ, PATH=directory + os.pathsep + os.environ['PATH'])
            opts = dict(user=65534, group=65534, extra_groups=[]) if not os.geteuid() else {}
            proc = subprocess.Popen(['sh', 'start'], cwd=root, env=env, stdout=subprocess.DEVNULL, **opts)
            try:
                for target in ('wg', 'wg1'):
                    (root / 'target').write_text(target)
                    for _ in range(100):
                        if path.exists() and f'starting -> {target}\n' in path.read_text():
                            break
                        time.sleep(0.05)
                    else:
                        self.fail(target)
            finally:
                proc.terminate()
                proc.wait(timeout=5)
            self.assertIn('target changed', path.read_text())
            self.assertIn('stopped', path.read_text())
            self.assertNotIn('unfiltered-data', path.read_text())
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
