"""Service mount boundaries and migration from the old flat layout."""
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import protocol_modules as modules


class Mounts(unittest.TestCase):
    def test_compose_boundaries(self):
        text = (ROOT / 'docker-compose.yml').read_text().split('\nservices:', 1)[1]
        parts = re.split(r'^    ([\w-]+):[ \t]*$', text, flags=re.M)
        services = dict(zip(parts[1::2], parts[2::2]))
        writable_logs = {}
        for name, block in services.items():
            with self.subTest(service=name):
                if name not in ('php', 'service'):
                    self.assertNotRegex(block, r'- \./logs/?:/logs/?\s')
                    self.assertNotRegex(block, r'- \./config/?:/config/?\s')
                    for source in re.findall(r'^\s+- \./logs/([\w.-]+):/logs(?:/[\w.-]+)?$', block, re.M):
                        self.assertNotIn(source, writable_logs, f'{source} writable by {name} and {writable_logs.get(source)}')
                        writable_logs[source] = name
                for path in re.findall(r'^\s+- (\./(?:scripts/|config/sshd_config)[^\s]+)', block, re.M):
                    self.assertTrue(path.endswith(':ro'), path)
        self.assertEqual('wg1', writable_logs['block_torrent1'])
        for name in ('ng', 'up', 'xr', 'np', 'ss', 'proxy', 'hy', 'tt', 'telemt', 'dockerproxy'):
            self.assertIn('cap_drop: [NET_RAW]', services[name])
        self.assertIn('./config/adguard:/config', services['ad'])
        self.assertIn('./logs/core:/logs/core:ro', services['xr'])
        self.assertIn('./logs/geodata:/logs/geodata:ro', services['xr'])
        self.assertIn('./logs/np:/logs', services['np'])
        self.assertEqual(['dockerproxy'], [n for n, s in services.items() if '/var/run/docker.sock:' in s])

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name)
        (self.root / 'config').mkdir()
        self.logs = self.root / 'logs'
        self.logs.mkdir()
        (self.root / 'config/AdGuardHome.yaml').write_text('example')
        (self.root / 'docker-compose.yml').write_text((ROOT / 'docker-compose.yml').read_text())

    def test_fresh_and_upgrade(self):
        for label in ('caddy', 'xray_core', 'xray'):
            (self.logs / label).write_text(label)
        modules.prepare_mounts(self.root)
        for name in re.findall(r'- \./logs/([\w.-]+):/logs/[\w.-]+\s', (self.root / 'docker-compose.yml').read_text()):
            self.assertTrue((self.logs / name).is_file(), name)
        for path, content in [('logs/np/caddy', 'caddy'), ('logs/core/xray_core', 'xray_core'),
                              ('logs/xray', 'xray'), ('config/adguard/AdGuardHome.yaml', 'example')]:
            p = self.root / path
            self.assertEqual(content, p.read_text())
            p.write_text('modified')
            inode = p.stat().st_ino
            modules.prepare_mounts(self.root)
            self.assertEqual(p.stat().st_ino, inode)
            self.assertEqual(p.read_text(), 'modified')

    def test_validation_creates_binds_before_running_docker(self):
        # Both compose up and the module supervisor may run nginx -t before up.
        with patch.object(modules, 'compose') as compose, patch.object(modules.subprocess, 'run') as run:
            compose.return_value.stdout = '{"services":{"ng":{"image":"fixture"}}}'
            def docker(command, **kwargs):
                self.assertTrue((self.logs / 'nginx_error').is_file())
                self.assertTrue((self.logs / 'upstream_access').is_file())
                return modules.subprocess.CompletedProcess(command, 0)
            run.side_effect = docker
            modules.validate_upstream(self.root, '', 'ng')
            self.assertEqual('run', run.call_args.args[0][1])

    def test_links_and_directories_refused(self):
        outside = self.root / 'outside'
        outside.write_text('unchanged')
        for rel in ('logs/xray', 'logs/core', 'config/adguard', 'logs/.lock.telemt'):
            path = self.root / rel
            saved = path.with_suffix('.saved')
            if path.exists():
                path.rename(saved)
            path.symlink_to(outside)
            with self.assertRaises((RuntimeError, OSError)):
                modules.prepare_mounts(self.root)
            path.unlink()
            if saved.exists():
                saved.rename(path)
            modules.prepare_mounts(self.root)
        self.assertEqual('unchanged', outside.read_text())
        path = self.logs / 'xray'
        path.unlink(missing_ok=True)
        os.link(outside, path)
        with self.assertRaises((RuntimeError, OSError)):
            modules.prepare_mounts(self.root)
        path.unlink()
        path.mkdir()
        with self.assertRaises((RuntimeError, OSError)):
            modules.prepare_mounts(self.root)

if __name__ == '__main__':
    unittest.main()
