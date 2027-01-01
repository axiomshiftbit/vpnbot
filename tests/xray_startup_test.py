import json
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest


class XrayStartupTest(unittest.TestCase):
    def start(self, marker, missing=None, clients=True, config=None):
        with tempfile.TemporaryDirectory(prefix='vpnbot-xray-start-') as directory:
            root = Path(directory)
            for name in ('bin', 'active', 'logs', 'ssh'):
                (root / name).mkdir()
            (root / 'key.pub').write_text('test-public-key')
            (root / 'config.json').write_text(config if config is not None else json.dumps({'inbounds': [{'settings': {
                'clients': [{'id': 'test-client'}] if clients else []}}]}))
            if marker is not None:
                (root / 'logs/core').mkdir()
                (root / 'logs/core/xray_core').write_text(marker + '\n')
            def executable(name, body):
                path = root / 'bin' / name
                path.write_text(body)
                path.chmod(0o755)
            for name in ('ssh-keygen', 'sshd', 'tail'):
                executable(name, '#!/bin/sh\nexit 0\n')
            # Только форма вызова из start_xray.sh: jq -e '<входы есть>' файл.
            executable('jq', f'#!{sys.executable}\nimport json,sys\n'
                       'try: c=json.load(open(sys.argv[-1]))\n'
                       'except ValueError: sys.exit(2)\n'
                       'sys.exit(0 if isinstance(c,dict) and c.get("inbounds") else 1)\n')
            for name in ('xray', 'xray-3', 'xray-smux'):
                if name != missing:
                    executable(name, f'#!/bin/sh\nprintf "%s" "{name}" > "{root}/logs/started"\n')
            script = (Path(__file__).resolve().parents[1] / 'scripts/start_xray.sh').read_text()
            for old, new in [('/usr/sbin/sshd', str(root / 'bin/sshd')),
                             ('/root/.ssh', str(root / 'ssh')), ('/ssh/key.pub', str(root / 'key.pub')),
                             ('/usr/local/bin', str(root / 'active')), ('/usr/bin/', str(root / 'bin') + '/'),
                             ('/xray.json', str(root / 'config.json')), ('/logs', str(root / 'logs'))]:
                script = script.replace(old, new)
            # Надзор за помощником AmneziaWG и фильтром списка блокировки — вечные
            # циклы, wait их не дождался бы.
            for supervised, output in (('python3 -I /node-carrier/node_awg_client.py', ' >/dev/null 2>&1'),
                                       ('sh /block_filter.sh', '')):
                supervised = f'while :; do {supervised}; sleep 5; done'
                self.assertIn(supervised + output + ' &', script)
                script = script.replace(supervised, 'true')
            # В контейнере tail живёт постоянно. Наш tail завершается сразу;
            # дождёмся фоновых fixtures, прежде чем читать файл запуска.
            script += '\nwait\n'
            result = subprocess.run(['sh', '-c', script], env=os.environ | {
                'PATH': f'{root}/active:{root}/bin:' + os.environ['PATH']}, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            started = root / 'logs/started'
            log = root / 'logs/xray_stdout'
            return ((root / 'active/xray').readlink().name,
                    started.read_text() if started.exists() else '', log.read_text() if log.exists() else '')

    def test_saved_selection_and_legacy_default(self):
        for marker, binary in [(None, 'xray'), ('origin', 'xray'), ('origin2', 'xray'),
                               ('origin3', 'xray-3'), ('fork', 'xray-smux'), ('unknown', 'xray')]:
            with self.subTest(marker=marker):
                link, started, _ = self.start(marker)
                self.assertEqual(link, binary)
                self.assertEqual(started, binary)

    def test_missing_selected_binary_does_not_run_another_version(self):
        for marker, binary in [('origin3', 'xray-3'), ('fork', 'xray-smux')]:
            with self.subTest(marker=marker):
                _, started, log = self.start(marker, missing=binary)
                self.assertEqual(started, '')
                self.assertIn('selected core', log)
                self.assertIn('missing', log)

    def test_no_clients_still_starts_service_inbounds(self):
        # Без клиентов ядро держит wg-in (WireGuard/AWG) и api бота.
        _, started, log = self.start('origin3', clients=False)
        self.assertEqual(started, 'xray-3')
        self.assertNotIn('NOT started', log)

    def test_no_inbounds_or_broken_config_does_not_start(self):
        for config in ('{"inbounds": []}', '{}', '{broken'):
            with self.subTest(config=config):
                _, started, log = self.start('origin', config=config)
                self.assertEqual(started, '')
                self.assertIn('no inbounds', log)


if __name__ == '__main__':
    unittest.main()
