"""Смена порта без перезапуска проекта: scripts/protocol_modules.py apply_ports."""
import importlib.util
import json
import os
import subprocess
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('protocol_modules_ports', ROOT / 'scripts/protocol_modules.py')
modules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(modules)


def done(code=0, out=''):
    return subprocess.CompletedProcess([], code, out, '')


class FakeDocker:
    """Compose config — желаемое, inspect — фактическое; up применяет желаемое."""

    def __init__(self, desired, actual, up_fails=(), running=True, rollback_dead=False):
        self.desired = desired          # service -> list of compose port dicts
        self.actual = actual            # service -> list of compose port dicts (как опубликовано)
        self.running = running
        self.up_fails = set(up_fails)
        self.rollback_dead = rollback_dead
        self.calls = []
        self.env = {}

    def compose(self, current, arguments, capture=False, input_data=None, port_overrides=None, extra_files=()):
        self.calls.append((list(arguments), tuple(str(f) for f in extra_files)))
        if arguments[:1] == ['config']:
            return done(0, json.dumps({'services': {s: {'ports': p, 'environment': self.env.get(s, {})}
                                                    for s, p in self.desired.items()}}))
        if arguments[:1] == ['ps']:
            service = arguments[-1]
            return done(0, ('id-' + service + '\n') if service in self.actual else '')
        if arguments[:1] == ['up']:
            service = arguments[-1]
            if extra_files:
                text = Path(extra_files[0]).read_text()
                self.rollback_text = text
                self.actual[service] = json.loads(text.split('!override', 1)[1])
                self.running = not self.rollback_dead
                return done(0)
            if service in self.up_fails:
                self.actual[service] = []
                self.running = False
                return done(1)
            self.actual[service] = self.desired[service]
            self.running = True
            return done(0)
        raise AssertionError(arguments)

    def run(self, args, **kwargs):
        if args[:2] == ['docker', 'inspect']:
            service = args[-1].removeprefix('id-')
            bindings = {}
            for p in self.actual.get(service, []):
                bindings.setdefault(f"{p['target']}/{p.get('protocol', 'tcp')}", []).append(
                    {'HostIp': p.get('host_ip', ''), 'HostPort': str(p['published'])})
            env = [f'{k}={v}' for k, v in self.env.get(service, {}).items()]
            return done(0, json.dumps({'running': self.running, 'ports': bindings, 'env': env}))
        raise AssertionError(args)


class PortApplyTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        (self.root / 'config').mkdir()
        (self.root / 'update').mkdir()

    def request(self, services, rid='a' * 16):
        (self.root / 'config/port-apply.request.json').write_text(json.dumps({'id': rid, 'services': services}))

    def status(self):
        return json.loads((self.root / 'config/port-apply.status.json').read_text())

    def run_apply(self, fake, free=True):
        with patch.object(modules, 'compose', side_effect=fake.compose), \
             patch.object(modules.subprocess, 'run', side_effect=fake.run), \
             patch.object(modules, 'ports_free', return_value=free) as probe:
            modules.apply_ports(self.root)
        return probe

    def test_changed_port_recreates_only_named_service(self):
        wg = [{'target': 51820, 'published': '51820', 'protocol': 'udp'}]
        fake = FakeDocker({'wg': [{'target': 51820, 'published': '51999', 'protocol': 'udp'}], 'wg1': wg},
                          {'wg': wg, 'wg1': wg})
        self.request(['wg'])
        self.run_apply(fake)
        ups = [c for c in fake.calls if c[0][:1] == ['up']]
        self.assertEqual(ups, [(['up', '-d', '--no-deps', 'wg'], ())])
        state = self.status()
        self.assertEqual(state['request'], 'a' * 16)
        self.assertEqual(state['results']['wg']['state'], 'applied')
        self.assertEqual(state['results']['wg']['ports'], [['', '51999', 51820, 'udp']])

    def test_same_request_is_processed_once(self):
        fake = FakeDocker({'wg': [{'target': 51820, 'published': '51999', 'protocol': 'udp'}]},
                          {'wg': [{'target': 51820, 'published': '51820', 'protocol': 'udp'}]})
        self.request(['wg'])
        self.run_apply(fake)
        calls = len(fake.calls)
        self.run_apply(fake)
        self.assertEqual(len(fake.calls), calls, 'processed request must not touch Docker again')

    def test_unchanged_service_is_not_recreated(self):
        same = [{'target': 443, 'published': '9443', 'protocol': 'tcp'}]
        fake = FakeDocker({'telemt': same}, {'telemt': [dict(same[0], host_ip='0.0.0.0')]})
        self.request(['telemt'])
        self.run_apply(fake)
        self.assertFalse([c for c in fake.calls if c[0][:1] == ['up']])
        self.assertEqual(self.status()['results']['telemt']['state'], 'unchanged')

    def test_busy_port_keeps_previous_binding(self):
        fake = FakeDocker({'hy': [{'target': 443, 'published': '5999', 'protocol': 'udp'}]},
                          {'hy': [{'target': 443, 'published': '5443', 'protocol': 'udp'}]})
        self.request(['hy'])
        self.run_apply(fake, free=False)
        self.assertFalse([c for c in fake.calls if c[0][:1] == ['up']])
        result = self.status()['results']['hy']
        self.assertEqual(result['state'], 'port_unavailable')
        self.assertEqual(result['ports'], [['', '5443', 443, 'udp']])

    def test_failed_start_rolls_back_previous_ports(self):
        old = [{'target': 8443, 'published': '2443', 'protocol': 'tcp'}, {'target': 8443, 'published': '2443', 'protocol': 'udp'}]
        new = [{'target': 8443, 'published': '2999', 'protocol': 'tcp'}, {'target': 8443, 'published': '2999', 'protocol': 'udp'}]
        fake = FakeDocker({'tt': new}, {'tt': list(old)}, up_fails={'tt'})
        self.request(['tt'])
        self.run_apply(fake)
        ups = [c for c in fake.calls if c[0][:1] == ['up']]
        self.assertEqual(len(ups), 2)
        self.assertTrue(ups[1][1][0].endswith('port-rollback-tt.yml'))
        self.assertIn('ports: !override', fake.rollback_text)
        self.assertEqual(self.status()['results']['tt']['state'], 'rolled_back')
        self.assertFalse((self.root / 'update/port-rollback-tt.yml').exists(), 'overlay is removed')

    def test_rollback_that_compose_accepts_but_does_not_run_is_a_failure(self):
        old = [{'target': 8443, 'published': '2443', 'protocol': 'tcp'}]
        fake = FakeDocker({'tt': [{'target': 8443, 'published': '2999', 'protocol': 'tcp'}]}, {'tt': list(old)},
                          up_fails={'tt'}, rollback_dead=True)
        self.request(['tt'])
        self.run_apply(fake)
        self.assertEqual(self.status()['results']['tt']['state'], 'failed')

    def test_disabled_module_is_not_started(self):
        (self.root / 'config/protocol-services.json').write_text(json.dumps({'hy': False}))
        fake = FakeDocker({'hy': [{'target': 443, 'published': '5999', 'protocol': 'udp'}]}, {})
        self.request(['hy'])
        with patch.object(modules.Path, 'cwd', return_value=self.root):
            self.run_apply(fake)
        self.assertEqual(fake.calls, [], 'compose up with an explicit name would enable its profile')
        self.assertEqual(self.status()['results']['hy']['state'], 'inactive')

    def test_environment_port_change_recreates_ipsec(self):
        fake = FakeDocker({'ipsec': []}, {'ipsec': []})
        fake.env = {'ipsec': {'IPSECIKEPORT': '600', 'IPSECNATTPORT': '4500'}}
        original = fake.run

        def stale(args, **kwargs):
            result = original(args, **kwargs)
            if args[:2] == ['docker', 'inspect'] and not [c for c in fake.calls if c[0][:1] == ['up']]:
                value = json.loads(result.stdout); value['env'] = ['IPSECIKEPORT=500', 'IPSECNATTPORT=4500']
                result = done(0, json.dumps(value))
            return result
        fake.run = stale
        self.request(['ipsec'])
        self.run_apply(fake)
        self.assertEqual([c[0] for c in fake.calls if c[0][:1] == ['up']], [['up', '-d', '--no-deps', 'ipsec']])

    def test_unknown_services_and_bad_request_are_ignored(self):
        fake = FakeDocker({}, {})
        self.request(['php', 'xr'])
        self.run_apply(fake)
        self.assertEqual(self.status()['results'], {})
        (self.root / 'config/port-apply.request.json').write_text('{"id": "../x", "services": ["wg"]}')
        (self.root / 'config/port-apply.status.json').unlink()
        self.run_apply(fake)
        self.assertEqual(self.status(), {}, 'a bad request is not processed; only the heartbeat file appears')
        self.assertFalse([c for c in fake.calls if c[0][:1] == ['up']])

    def test_status_writes_never_follow_links_planted_by_the_bot_container(self):
        victim = self.root / 'victim'
        victim.write_text('host file')
        status = self.root / 'config/port-apply.status.json'
        (self.root / 'config/port-apply.status.tmp').symlink_to(victim)
        status.symlink_to(victim)
        self.run_apply(FakeDocker({}, {}))
        self.assertEqual('host file', victim.read_text())
        self.assertFalse(status.is_symlink())
        self.assertEqual({}, json.loads(status.read_text()))
        self.assertEqual([], [p.name for p in (self.root / 'config').iterdir() if p.name.endswith('.tmp') and not p.is_symlink()])

    def test_every_pass_refreshes_the_heartbeat_without_rewriting_results(self):
        fake = FakeDocker({}, {})
        self.request(['php'])
        self.run_apply(fake)
        path = self.root / 'config/port-apply.status.json'
        before = path.read_text()
        os.utime(path, (1, 1))
        self.run_apply(fake)
        self.assertGreater(path.stat().st_mtime, time.time() - 60)
        self.assertEqual(before, path.read_text())

    def test_ports_free_rejects_foreign_container_and_bound_socket(self):
        import socket
        with patch.object(modules.subprocess, 'run', return_value=done(0, 'abc123\n')):
            self.assertFalse(modules.ports_free({('', '40001', 1, 'tcp')}, ['ffff']))
            self.assertTrue(modules.ports_free({('', '40001', 1, 'tcp')}, ['abc123full']))
        holder = socket.socket(); holder.bind(('127.0.0.1', 0)); port = holder.getsockname()[1]; holder.listen()
        self.addCleanup(holder.close)
        with patch.object(modules.subprocess, 'run', return_value=done(0, '')):
            self.assertFalse(modules.ports_free({('127.0.0.1', str(port), 1, 'tcp')}))
            # Диапазон из ручной правки: короткий проверяется по каждому порту, длинный не роняет проверку.
            self.assertFalse(modules.ports_free({('127.0.0.1', f'{port - 1}-{port + 1}', 1, 'tcp')}))
            self.assertTrue(modules.ports_free({('127.0.0.1', '20000-29999', 1, 'udp')}))
        if socket.has_ipv6:
            try:
                holder6 = socket.socket(socket.AF_INET6); holder6.bind(('::1', 0))
            except OSError:
                holder6 = None
            if holder6:
                self.addCleanup(holder6.close)
                holder6.listen()
                port6 = holder6.getsockname()[1]
                with patch.object(modules.subprocess, 'run', return_value=done(0, '')):
                    # Адрес IPv6 в публикации проверяется сокетом IPv6, а не считается занятым.
                    self.assertFalse(modules.ports_free({('::1', str(port6), 1, 'tcp')}))
                    holder6.close()
                    self.assertTrue(modules.ports_free({('::1', str(port6), 1, 'tcp')}))
            try:
                wild6 = socket.socket(socket.AF_INET6); wild6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                wild6.bind(('::', 0)); wild6.listen()
            except OSError:
                wild6 = None
            if wild6:
                self.addCleanup(wild6.close)
                with patch.object(modules.subprocess, 'run', return_value=done(0, '')):
                    # Порт занят только на IPv6: Docker не опубликует [::]:порт.
                    self.assertFalse(modules.ports_free({('', str(wild6.getsockname()[1]), 1, 'tcp')}))

    def test_update_loop_runs_apply_without_module_settings(self):
        script = (ROOT / 'update/update.sh').read_text()
        self.assertIn('if [[ -f "$pwd/scripts/protocol_modules.py" ]]; then', script)
        self.assertIn('config/port-apply.request.json', script)


if __name__ == '__main__':
    unittest.main()
