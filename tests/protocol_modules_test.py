import importlib.util
import itertools
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('protocol_modules', ROOT / 'scripts/protocol_modules.py')
modules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(modules)


class InventoryTests(unittest.TestCase):
    php = 'php-fixture\trunning\tlab\tphp\tFalse'
    telemt = 'telemt-fixture\trunning\tlab\ttelemt\tFalse'

    def probe(self, lines, fallback, **env):
        values = {'VER': 'fixture', 'COMPOSE_PROJECT_NAME': 'lab'} | env
        with patch.dict(modules.os.environ, values, clear=True), \
             patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, '\n'.join(lines))) as ps, \
             patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0, '[]')) as full:
            result = modules.container_states(modules.FRESH, allow_fast=True)
            self.assertEqual(fallback, full.called)
            if fallback:
                self.assertEqual({}, result)
            else:
                self.assertEqual('running', result['telemt'])
                self.assertIn('label=com.docker.compose.project.working_dir=' + str(Path.cwd()), ps.call_args.args[0])

    def test_running_project_uses_only_labels(self):
        self.probe([self.php, self.telemt], False)
        default = Path.cwd().name.lower()
        self.probe([line.replace('\tlab\t', '\t' + default + '\t') for line in (self.php, self.telemt)],
                   False, COMPOSE_PROJECT_NAME='')

    def test_ambiguous_or_drifted_state_uses_compose(self):
        for rows in ([], [self.php], [self.telemt], ['broken'], [self.php, self.telemt, self.telemt],
                     [self.php, self.telemt.replace('running', 'exited')],
                     [self.php, self.telemt.replace('fixture', 'older')],
                     [self.php, self.telemt.replace('lab', 'other')],
                     [self.php, self.telemt.replace('False', 'True')],
                     [self.php, self.telemt, 'tuic-fixture\trunning\tlab\ttuic\tFalse']):
            with self.subTest(rows=rows):
                self.probe(rows, True)
        self.probe([self.php, self.telemt], True, COMPOSE_PROJECT_NAME='other')
        self.probe([self.php, self.telemt], True, VER='different')
        self.probe([self.php, self.telemt], True, VER='')

    def test_healthy_inventory_rejects_damaged_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'bundle.json'
            path.write_text('{')
            values = {'VER': 'fixture', 'COMPOSE_PROJECT_NAME': 'lab', 'VPNBOT_BUNDLE_FILE': str(path)}
            with patch.dict(modules.os.environ, values, clear=True), \
                    patch.object(subprocess, 'run', return_value=subprocess.CompletedProcess([], 0, self.php + '\n' + self.telemt)):
                with self.assertRaises(ValueError):
                    modules.container_states(modules.FRESH, allow_fast=True)

    def test_inventory_command_failure_falls_back(self):
        for problem in (OSError(), subprocess.TimeoutExpired('docker', 5), subprocess.CalledProcessError(1, 'docker')):
            with patch.dict(modules.os.environ, {'VER': 'fixture'}, clear=True), \
                 patch.object(subprocess, 'run', side_effect=problem), \
                 patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0, '[]')) as full:
                self.assertEqual({}, modules.container_states(modules.FRESH, allow_fast=True))
                full.assert_called_once()


class RetiredServiceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.addCleanup(modules.os.chdir, Path.cwd())
        modules.os.chdir(self.root)
        (self.root / 'update').mkdir()
        directory = self.root / 'config/protocols/snolc'
        directory.mkdir(parents=True)
        self.saved = directory / 'desired.json'
        self.saved.write_text('{"settings":{"port":24448}}')
        self.desired = self.root / 'config/protocol-services.json'
        self.desired.write_text(json.dumps(modules.FRESH | {'snolc': True}))
        self.status = self.root / 'config/protocol-services.status.json'
        self.status.write_text(json.dumps({'settings': modules.FRESH | {'snolc': True}, 'ok': True,
                              'bindings': {'snolc': 24448}, 'backoff': {'snolc': {}},
                              'checked_at': modules.time.time()}))
        env = patch.dict(modules.os.environ, {'COMPOSE_PROFILES': 'snolc', 'VER': 'test'}, clear=True)
        env.start(); self.addCleanup(env.stop)

    def test_settings_disable_retired_profile_without_rewriting_data(self):
        current = modules.settings(self.root)
        self.assertEqual(modules.FRESH, current)
        self.assertNotIn('snolc', current)
        self.assertNotIn('snolc', modules.SERVICES)
        self.assertNotIn('snolc', modules.bindings(self.root))
        self.assertEqual('telemt', modules.environment(current)['COMPOSE_PROFILES'])
        self.assertTrue(json.loads(self.desired.read_text())['snolc'])
        for bad in ({'invalid': False}, {'snolc': 'yes'}):
            self.desired.write_text(json.dumps(bad))
            with self.assertRaises(ValueError): modules.settings(self.root)

    def test_stale_status_retires_only_local_managed_container(self):
        local = str(self.root)
        rows = [['a' * 64, 'fixture', local, 'snolc', 'False'],
                ['b' * 64, 'other', local, 'snolc', 'False'],
                ['c' * 64, 'fixture', local + '-other', 'snolc', 'False'],
                ['d' * 64, 'fixture', local, 'snolc', 'True'],
                ['e' * 64, 'fixture', local, 'telemt', 'False']]
        docker = subprocess.CompletedProcess([], 0, '\n'.join(map(json.dumps, rows)))
        resolved = subprocess.CompletedProcess([], 0, '{"name":"fixture"}')
        with patch.object(modules, 'compose', return_value=resolved), \
             patch.object(modules.subprocess, 'run', return_value=docker) as run:
            modules.apply_modules(self.root)
            self.assertEqual(['docker', 'ps'], run.call_args_list[0].args[0][:2])
            self.assertEqual(['docker', 'stop', '--time', '20', 'a' * 64], run.call_args_list[1].args[0])
            self.assertEqual(['docker', 'rm', 'a' * 64], run.call_args_list[2].args[0])
            self.assertEqual(3, run.call_count)
            run.reset_mock()
            modules.apply_modules(self.root)
            run.assert_not_called()
        self.assertNotIn('snolc', self.status.read_text())
        self.assertTrue(json.loads(self.status.read_text())['ok'])
        self.assertEqual('{"settings":{"port":24448}}', self.saved.read_text())

    def test_failed_stop_preserves_status_for_retry(self):
        before = self.status.read_bytes()
        old = json.dumps(['a' * 64, 'fixture', str(self.root), 'snolc', 'False'])
        with patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0, '{"name":"fixture"}')), \
             patch.object(modules.subprocess, 'run', side_effect=[subprocess.CompletedProcess([], 0, old),
                     subprocess.CalledProcessError(1, 'docker stop')]) as run:
            with self.assertRaises(subprocess.CalledProcessError): modules.apply_modules(self.root)
            self.assertEqual(2, run.call_count)
        self.assertEqual(before, self.status.read_bytes())
        self.assertTrue(self.saved.is_file())

    def test_override_cannot_reintroduce_retired_service(self):
        resolved = subprocess.CompletedProcess([], 0, '{"name":"fixture","services":{"snolc":{}}}')
        for args in (['up', '-d'], ['start'], ['pull'], ['build'], ['run', 'snolc'], ['up', 'snolc'], ['--profile', '*', 'up']):
            with self.subTest(args=args), patch.object(modules.subprocess, 'run', return_value=resolved) as run:
                with self.assertRaises(ValueError):
                    modules.compose(modules.FRESH, args)
                for invocation in run.call_args_list:
                    self.assertIn('config', invocation.args[0])
                    self.assertIn('*', invocation.args[0])
        with patch.object(modules.subprocess, 'run', return_value=resolved) as run:
            modules.compose(modules.FRESH, ['stop', 'snolc'])
            run.assert_called_once()
            self.assertEqual(['stop', 'snolc'], run.call_args.args[0][-2:])

    def test_start_retires_an_old_container_even_without_saved_settings(self):
        self.desired.unlink()
        self.status.unlink()
        resolved = subprocess.CompletedProcess([], 0, '{"name":"fixture","services":{"telemt":{}}}')
        with patch.object(modules.subprocess, 'run', return_value=resolved), \
             patch.object(modules, 'host_addresses', return_value=''), patch.object(modules, 'prepare_mounts'), \
             patch.object(modules, 'retire_snolc') as retire:
            modules.compose(modules.FRESH, ['pull'])
            modules.compose(modules.FRESH, ['build'])
            retire.assert_not_called()
            modules.compose(modules.FRESH, ['up', '-d'])
            retire.assert_called_once_with(self.root, 'fixture')

    def test_legacy_dnat_is_reported_as_extra(self):
        chain = [{'rule': {'expr': [{'match': {'op': '==', 'left': {'payload': {'protocol': 'tcp', 'field': 'dport'}},
                                             'right': 24448}}, {'dnat': {'addr': '10.10.0.26', 'port': 24448}}]}}]
        stale = {'snolc': (['10.10.0.26'], {('', '24448', 24448, 'tcp')})}
        for actual in ({}, stale):
            self.assertEqual([['snolc', 'extra', 24448, 'tcp']], modules.dnat_differences(chain, actual))
            self.assertEqual([], modules.dnat_differences([], actual))


class ProtocolModulesTests(unittest.TestCase):
    def setUp(self):
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        (self.root / 'config').mkdir()
        (self.root / 'update').mkdir()
        self.desired = self.root / 'config/protocol-services.json'
        self.status = self.root / 'config/protocol-services.status.json'
        self.ports = {'mieru': 24445, 'tuic': 9443, 'shadowtls': 24447, 'masque': 24449}
        for name, options in [('bindings', {'return_value': self.ports}), ('sync_certificates', {}),
                              ('check_port', {}), ('prepare_upstream', {})]:
            stub = patch.object(modules, name, **options)
            stub.start(); self.addCleanup(stub.stop)
        delay = patch.object(modules.time, 'sleep')
        delay.start(); self.addCleanup(delay.stop)
        stub = patch.object(modules, 'container_states', side_effect=lambda current, **kwargs: {
            service: 'running' for service in modules.SERVICES if modules.enabled(current, service)})
        stub.start(); self.addCleanup(stub.stop)

    def test_missing_enabled_containers_are_recreated_after_external_deployment(self):
        current = modules.DEFAULTS.copy()
        self.state(current)
        observed = {'telemt': 'running'}
        def start(_current, args, **kwargs):
            if args[0] == 'up': observed[args[-1]] = 'running'
            return subprocess.CompletedProcess(args, 0)
        with patch.object(modules, 'container_states', return_value=observed), \
             patch.object(modules, 'compose', side_effect=start) as compose:
            modules.apply(self.root)
        restarted = [call.args[1][-1] for call in compose.call_args_list if call.args[1][:1] == ['up']]
        self.assertEqual(set(restarted), {s for s in modules.SERVICES if modules.enabled(current, s)} - {'telemt'})
        state = json.loads(self.status.read_text())
        self.assertTrue(state['ok'])
        self.assertEqual(current, state['settings'])
        self.assertGreater(state['checked_at'], 0)

    def test_a_failed_module_does_not_hide_other_stopped_or_unwanted_containers(self):
        current = modules.FRESH | {'tt': True, 'hy': True}
        self.state(current)
        retry = {'want': [True, None], 'attempts': 1, 'retry_at': modules.time.time() + 600}
        prev = json.loads(self.status.read_text())
        prev.update(ok=False, settings=current | {'tt': False}, errors={'tt': 'operation_failed'}, backoff={'tt': retry})
        self.status.write_text(json.dumps(prev))
        actual = {'oc': 'running', 'telemt': 'running'}
        def apply(_settings, args, **kwargs):
            if args[0] == 'up': actual[args[-1]] = 'running'
            if args[0] == 'rm': actual.pop(args[-1], None)
            return subprocess.CompletedProcess(args, 0)
        with patch.object(modules, 'container_states', return_value=actual) as inventory, \
                patch.object(modules, 'compose', side_effect=apply) as compose:
            modules.apply_modules(self.root)
            self.assertEqual({'hy': 'running', 'telemt': 'running'}, actual)
            self.assertEqual(['oc', 'oc', 'hy'], [c.args[1][-1] for c in compose.call_args_list])
            self.assertEqual({'tt': retry}, json.loads(self.status.read_text())['backoff'])
            inventory.reset_mock(); compose.reset_mock()
            modules.apply_modules(self.root)
            inventory.assert_not_called()
            compose.assert_not_called()

    def test_process_exiting_immediately_after_first_running_snapshot_is_not_applied(self):
        self.state(modules.FRESH)
        self.desired.write_text(json.dumps(modules.FRESH | {'ovpn': True}))
        states = [{'ovpn': phase, 'telemt': 'running'} for phase in ('running', 'exited')]
        with patch.object(modules, 'container_states', side_effect=states), \
                patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)):
            modules.apply_modules(self.root)
        result = json.loads(self.status.read_text())
        self.assertFalse(result['ok'])
        self.assertFalse(result['settings']['ovpn'])
        self.assertEqual('operation_failed', result['errors']['ovpn'])

    def test_cancelling_backoff_also_rechecks_recent_inventory(self):
        current = modules.FRESH | {'hy': True}
        self.state(current)
        previous = json.loads(self.status.read_text())
        previous.update(ok=False, checked_at=modules.time.time(), errors={'tt': 'operation_failed'},
                        backoff={'tt': {'want': [True, None], 'attempts': 1, 'retry_at': modules.time.time() + 600}})
        self.status.write_text(json.dumps(previous))
        actual = {'telemt': 'running', 'oc': 'running'}
        def apply(_settings, args, **kwargs):
            if args[0] == 'up': actual[args[-1]] = 'running'
            if args[0] == 'rm': actual.pop(args[-1], None)
            return subprocess.CompletedProcess(args, 0)
        with patch.object(modules, 'container_states', return_value=actual), \
                patch.object(modules, 'compose', side_effect=apply):
            modules.apply_modules(self.root)
        self.assertEqual({'telemt': 'running', 'hy': 'running'}, actual)
        self.assertTrue(json.loads(self.status.read_text())['ok'])

    def test_docker_success_without_requested_state_is_not_applied(self):
        for on, observed in [(True, {}), (True, {'oc': 'exited'}), (True, {'oc': 'paused'}),
                             (True, {'oc': 'restarting'}), (False, {'oc': 'running'}), (False, {'oc': 'exited'})]:
            with self.subTest(on=on, observed=observed):
                old = modules.FRESH | {'oc': not on}
                self.state(old)
                self.desired.write_text(json.dumps(old | {'oc': on}))
                with patch.object(modules, 'container_states', return_value={'telemt': 'running'} | observed), \
                        patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)):
                    modules.apply_modules(self.root)
                status = json.loads(self.status.read_text())
                self.assertFalse(status['ok'])
                self.assertEqual('operation_failed', status['errors']['oc'])
                self.assertEqual(old, status['settings'])
                self.assertEqual(on, 'oc' in status['backoff'])

    def test_failed_disable_never_rolls_back_to_a_running_service(self):
        old = modules.FRESH | {'tuic': True}
        self.state(old)
        state = json.loads(self.status.read_text())
        state['bindings']['tuic'] = 9998
        self.status.write_text(json.dumps(state))
        self.desired.write_text(json.dumps(modules.FRESH))
        with patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 1)) as compose:
            modules.apply_modules(self.root)
        self.assertEqual([['stop', '--timeout', '10', 'tuic']], [c.args[1] for c in compose.call_args_list])
        self.assertEqual('operation_failed', json.loads(self.status.read_text())['errors']['tuic'])

    def test_unconfirmed_rollback_is_not_reported_as_running(self):
        current = modules.FRESH | {'tuic': True}
        self.state(current)
        state = json.loads(self.status.read_text())
        state['bindings']['tuic'] = 9998
        self.status.write_text(json.dumps(state))
        with patch.object(modules, 'compose', side_effect=[subprocess.CompletedProcess([], n) for n in (1, 0)]), \
                patch.object(modules, 'container_states', return_value={'tuic': 'exited'}):
            modules.apply_modules(self.root)
        self.assertEqual('operation_failed', json.loads(self.status.read_text())['errors']['tuic'])

    def test_interrupt_during_state_confirmation_is_retried(self):
        self.state(modules.FRESH)
        wanted = modules.FRESH | {'hy': True}
        self.desired.write_text(json.dumps(wanted))
        with patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)) as compose:
            with patch.object(modules, 'container_states', side_effect=RuntimeError('unavailable')):
                with self.assertRaises(RuntimeError): modules.apply_modules(self.root)
            pending = json.loads(self.status.read_text())
            self.assertEqual('operation_pending', pending['errors']['hy'])
            self.assertFalse(pending['ok'])
            self.desired.write_text(json.dumps(modules.FRESH))
            modules.apply_modules(self.root)
        self.assertEqual(['up', 'stop', 'rm'], [c.args[1][0] for c in compose.call_args_list])
        self.assertTrue(json.loads(self.status.read_text())['ok'])

    def test_periodic_reconciliation_does_not_probe_docker_each_second(self):
        current = modules.DEFAULTS.copy()
        self.state(current)
        modules.apply(self.root)
        with patch.object(modules, 'container_states') as snapshot:
            modules.apply(self.root)
            snapshot.assert_not_called()

    def test_first_pass_changed_inputs_and_periodic_refresh_use_full_compose(self):
        self.state(modules.FRESH)
        now = 3000
        def check(fast):
            nonlocal now
            with patch.object(modules.time, 'time', return_value=now), \
                    patch.object(modules, 'container_states', return_value={'telemt': 'running'}) as snapshot:
                modules.apply_modules(self.root)
                self.assertEqual(snapshot.call_args.kwargs.get('allow_fast', False), fast)
            now += 35

        check(False)
        check(True)
        override = self.root / 'docker-compose.override.yml'
        override.write_text('services: {}')
        check(False)
        check(True)
        override.unlink()
        check(False)
        now += 300
        check(False)

    def test_disabled_but_externally_started_container_is_removed(self):
        current = dict.fromkeys(modules.DEFAULTS, False)
        self.state(current)
        with patch.object(modules, 'container_states', side_effect=[{'telemt': 'running'}, {}]), \
             patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)) as compose:
            modules.apply(self.root)
        self.assertEqual([['stop', '--timeout', '45', 'telemt'], ['rm', '--force', 'telemt']],
                         [call.args[1] for call in compose.call_args_list])

    def test_inventory_failure_does_not_recreate_or_stop_services(self):
        self.state(modules.DEFAULTS.copy())
        before = self.status.read_bytes()
        with patch.object(modules, 'container_states', side_effect=RuntimeError('Docker unavailable')), \
             patch.object(modules, 'compose') as compose:
            with self.assertRaises(RuntimeError): modules.apply(self.root)
            compose.assert_not_called()
        self.assertEqual(before, self.status.read_bytes())

    def state(self, settings):
        self.desired.write_text(json.dumps(settings))
        self.status.write_text(json.dumps({'ok': True, 'settings': settings, 'bindings': self.ports}))

    def test_fresh_install_starts_only_telemt_and_never_overwrites(self):
        self.assertTrue(modules.fresh_minimal(self.root))
        saved = json.loads(self.desired.read_text())
        self.assertEqual(saved, {name: name == 'telemt' for name in modules.DEFAULTS})
        self.assertEqual(self.desired.stat().st_mode & 0o777, 0o600)
        current = modules.settings(self.root)
        self.assertEqual([s for s in modules.SERVICES if modules.enabled(current, s)], ['telemt'])
        self.assertEqual(modules.environment(current)['COMPOSE_PROFILES'], 'telemt')
        # Повторный вызов и переустановка не меняют выбор администратора.
        self.desired.write_text(json.dumps({'oc': True}))
        self.assertFalse(modules.fresh_minimal(self.root))
        self.assertEqual(json.loads(self.desired.read_text()), {'oc': True})
        self.assertEqual(list(self.root.glob('config/*.tmp')), [])
        # Установка без файла (до модулей) по-прежнему работает со штатным набором.
        self.desired.unlink()
        self.assertEqual(modules.settings(self.root), modules.DEFAULTS)
        # Включённый позже модуль поднимается штатным apply.
        modules.fresh_minimal(self.root)
        self.state(modules.settings(self.root))
        enabled = modules.settings(self.root) | {'oc': True, 'hy': True}
        self.desired.write_text(json.dumps(enabled))
        with patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)) as compose:
            modules.apply(self.root)
        self.assertTrue(json.loads(self.status.read_text())['ok'])
        started = [call.args[1] for call in compose.call_args_list if call.args[1][:1] == ['up']]
        self.assertEqual(sorted(args[-1] for args in started), ['hy', 'oc'])

    def test_init_writes_minimal_modules_only_for_a_new_installation(self):
        source = (ROOT / 'scripts/init.sh').read_text()
        branch = source[source.index('if [ -s ./app/config.php ]; then'):source.index('make u\n')]
        kept, created = branch.split('else', 1)
        self.assertNotIn('fresh-minimal', kept)
        self.assertIn('python3 scripts/protocol_modules.py fresh-minimal', created)
        self.assertLess(created.index('cat > ./app/config.php'), created.index('fresh-minimal'))

    def test_php_and_host_agree_on_defaults_and_ipsec_dependencies(self):
        code = 'require $argv[1]; echo json_encode(ProtocolModules::DEFAULTS);'
        result = subprocess.run(['php', '-r', code, str(ROOT / 'app/ProtocolModules.php')],
                                capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(result.stdout), modules.DEFAULTS)
        for ipsec, ikev2, l2tp in itertools.product((False, True), repeat=3):
            settings = modules.DEFAULTS | {'ipsec': ipsec, 'ikev2': ikev2, 'l2tp': l2tp}
            with self.subTest(ipsec=ipsec, ikev2=ikev2, l2tp=l2tp), patch.dict('os.environ', {'VER': 'test'}):
                env = modules.environment(settings)
                self.assertEqual(ipsec and (ikev2 or l2tp), 'ipsec' in env['COMPOSE_PROFILES'].split(','))
                self.assertEqual(str(int(ipsec and ikev2)), env['IPSEC_IKEV2_ENABLED'])
                self.assertEqual(str(int(ipsec and l2tp)), env['IPSEC_L2TP_ENABLED'])

    def test_every_optional_container_stops_removes_and_restarts_without_touching_saved_data(self):
        saved = self.root / 'config/saved-data'
        saved.write_bytes(b'synthetic credentials and settings\x00')
        for service in modules.SERVICES:
            with self.subTest(service=service):
                enabled = modules.DEFAULTS | {service: True}
                self.state(enabled)
                with patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)) as compose:
                    self.desired.write_text(json.dumps(enabled | {service: False}))
                    modules.apply(self.root)
                    self.assertEqual([['stop', '--timeout', '45' if service == 'telemt' else '10', service], ['rm', '--force', service]],
                                     [call.args[1] for call in compose.call_args_list])
                    self.assertFalse(json.loads(self.status.read_text())['settings'][service])
                    compose.reset_mock(); modules.apply(self.root)
                    compose.assert_not_called()
                    self.desired.write_text(json.dumps(enabled)); modules.apply(self.root)
                    calls = [call.args[1] for call in compose.call_args_list]
                    self.assertEqual(['up', '-d', '--no-deps', service], calls[0])
                    self.assertEqual(2 if service == 'oc' else 1, len(calls))
                    self.assertTrue(json.loads(self.status.read_text())['ok'])
                    self.assertEqual(b'synthetic credentials and settings\x00', saved.read_bytes())

    def test_turn_and_call_directories_exist_before_their_containers_start(self):
        # Docker создал бы отсутствующие каталоги томов от root, и nobody в
        # контейнере не смог бы писать ссылки звонков.
        self.state(modules.DEFAULTS)
        import os
        previous = os.umask(0o077); self.addCleanup(os.umask, previous)
        with patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)) as compose:
            self.desired.write_text(json.dumps(modules.DEFAULTS | {'turn': True, 'call': True}))
            modules.apply(self.root)
        self.assertEqual([['up', '-d', '--no-deps', 'turn'], ['up', '-d', '--no-deps', 'call']],
                         [call.args[1] for call in compose.call_args_list])
        for path, mode in (('config/turn', 0o755), ('config/turn/runtime', 0o700), ('config/call', 0o750), ('config/call/state', 0o700)):
            self.assertTrue((self.root / path).is_dir(), path)
            self.assertEqual(mode, (self.root / path).stat().st_mode & 0o777, path)
        self.assertTrue(json.loads(self.status.read_text())['ok'])

    def test_a_symlink_instead_of_a_directory_fails_only_that_service(self):
        outside = self.root / 'outside'; outside.mkdir(mode=0o700)
        (self.root / 'config/call').symlink_to(outside)
        self.state(modules.DEFAULTS | {'oc': False})
        with patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)) as compose:
            self.desired.write_text(json.dumps(modules.DEFAULTS | {'call': True}))
            modules.apply(self.root)
        status = json.loads(self.status.read_text())
        self.assertEqual('operation_failed', status['errors']['call'])
        self.assertNotIn(['up', '-d', '--no-deps', 'call'], [call.args[1] for call in compose.call_args_list])
        self.assertEqual(['up', '-d', '--no-deps', 'oc'], compose.call_args_list[0].args[1])
        self.assertEqual([], list(outside.iterdir()))
        self.assertEqual(0o700, outside.stat().st_mode & 0o777)

    def test_addresses_for_encrypted_exits(self):
        links = [{'addr_info': [{'local': addr} for addr in ('10.0.0.1', '2001:4860:4860::8888', '1.1.1.1')] + [{}]}]
        with patch.object(modules.subprocess, 'check_output', return_value=json.dumps(links)):
            self.assertEqual('1.1.1.1 192.0.2.5 2001:4860:4860::8888', modules.host_addresses('192.0.2.5'))

    def test_single_service_up_also_waits_for_origin_guard(self):
        previous = modules.os.getcwd()
        modules.os.chdir(self.root)
        self.addCleanup(modules.os.chdir, previous)
        ok, failed = (subprocess.CompletedProcess([], rc) for rc in (0, 1))
        with patch.dict(modules.os.environ, {'VER':'test','VPNBOT_HOST_SERVICES':'on'}, clear=True), \
                patch.object(modules, 'host_addresses', return_value=''), \
                patch.object(modules.subprocess, 'run', side_effect=[ok,ok,failed]) as run, \
                patch.object(modules, 'check_compose_services'), \
                patch.object(modules, 'prepare_mounts'), patch.object(modules, 'prepare_dirs'):
            result = modules.compose(modules.DEFAULTS, ['up', '-d', '--no-deps', 'oc'])
        self.assertIn('sync_origin', run.call_args.args[0])
        self.assertEqual(1, result.returncode)

    def test_explicit_opt_out_can_start_without_iproute2(self):
        previous = modules.os.getcwd()
        modules.os.chdir(self.root)
        self.addCleanup(modules.os.chdir, previous)
        (self.root / 'override.env').write_text('VPNBOT_HOST_SERVICES=off\n')
        (self.root / 'override.env').chmod(0o600)
        done = subprocess.CompletedProcess([], 0)
        with patch.dict(modules.os.environ, {'VER': 'test', 'IP': '192.0.2.5'}, clear=True), \
                patch.object(modules.subprocess, 'check_output', side_effect=FileNotFoundError), \
                patch.object(modules.subprocess, 'run', return_value=done) as run, \
                patch.object(modules, 'check_compose_services'), \
                patch.object(modules, 'prepare_mounts'), patch.object(modules, 'prepare_dirs'):
            modules.compose(modules.DEFAULTS, ['up', '-d', '--no-deps', 'oc'])
            self.assertIn('prepare', run.call_args_list[0].args[0])
            compose_call = next(c for c in run.call_args_list if c.args[0][:2] == ['docker', 'compose'])
            self.assertEqual('192.0.2.5', compose_call.kwargs['env']['VPNBOT_HOST_ADDRS'])

    @patch.object(modules, 'host_addresses', return_value='192.0.2.5')
    def test_compose_prepares_directories_only_of_the_services_it_starts(self, _addresses):
        import os
        previous = os.getcwd(); os.chdir(self.root); self.addCleanup(os.chdir, previous)
        current = modules.DEFAULTS | {'turn': True, 'call': True}
        done = subprocess.CompletedProcess([], 0)
        with patch.object(modules.subprocess, 'run', return_value=done), patch.object(modules, 'prepare_dirs') as prepare, \
                patch.object(modules, 'check_compose_services'), \
                patch.object(modules, 'prepare_mounts') as mounts, patch.dict(os.environ, {'VER': 'test'}):
            modules.compose(current, ['up', '-d', '--no-deps', 'oc'])
            mounts.assert_called_once_with(self.root)
            self.assertEqual([], [c.args[1] for c in prepare.call_args_list if c.args[1] in ('turn', 'call')])
            prepare.reset_mock()
            modules.compose(current, ['up', '-d', '--no-deps', 'turn'])
            self.assertEqual(['turn'], [c.args[1] for c in prepare.call_args_list])
            prepare.reset_mock()
            modules.compose(current, ['up', '-d', '--force-recreate'])
            self.assertEqual({'turn', 'call'}, {c.args[1] for c in prepare.call_args_list} & {'turn', 'call'})
            prepare.reset_mock()
            modules.compose(current | {'call': False}, ['up', '-d'])
            self.assertNotIn('call', [c.args[1] for c in prepare.call_args_list])
            prepare.reset_mock()
            mounts.reset_mock()
            modules.compose(current, ['ps', '-q', 'call'])
            prepare.assert_not_called()
            mounts.assert_not_called()

    def test_failed_stop_or_remove_is_reported_and_retried(self):
        for failed_action in ('stop', 'rm'):
            with self.subTest(failed_action=failed_action):
                self.state(modules.DEFAULTS)
                self.desired.write_text(json.dumps(modules.DEFAULTS | {'ovpn': False}))
                with patch.object(modules, 'compose') as compose:
                    compose.side_effect = lambda _s, args, **_kw: subprocess.CompletedProcess(args, int(args[0] == failed_action))
                    modules.apply(self.root)
                    status = json.loads(self.status.read_text())
                    self.assertFalse(status['ok'])
                    self.assertTrue(status['settings']['ovpn'])
                    self.assertEqual({'ovpn': 'operation_failed'}, status['errors'])
                    if failed_action == 'stop': self.assertEqual(1, compose.call_count)
                    compose.reset_mock(); compose.side_effect = None
                    compose.return_value = subprocess.CompletedProcess([], 0)
                    modules.apply(self.root)
                    self.assertEqual([['stop', '--timeout', '10', 'ovpn'], ['rm', '--force', 'ovpn']],
                                     [call.args[1] for call in compose.call_args_list])
                    self.assertTrue(json.loads(self.status.read_text())['ok'])

    def test_interrupted_operation_is_reconciled_even_after_user_reverses_toggle(self):
        for initially_enabled in (False, True):
            with self.subTest(initially_enabled=initially_enabled):
                before = modules.DEFAULTS | {'ovpn': initially_enabled}
                self.state(before)
                self.desired.write_text(json.dumps(before | {'ovpn': not initially_enabled}))
                # Docker changed reality; the worker died before recording the result.
                with patch.object(modules, 'compose', side_effect=InterruptedError('worker interrupted')):
                    with self.assertRaises(InterruptedError): modules.apply(self.root)
                self.desired.write_text(json.dumps(before))
                with patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)) as compose:
                    modules.apply(self.root)
                    expected = ([['up', '-d', '--no-deps', 'ovpn']] if initially_enabled else
                                [['stop', '--timeout', '10', 'ovpn'], ['rm', '--force', 'ovpn']])
                    self.assertEqual(expected, [call.args[1] for call in compose.call_args_list])
                    self.assertTrue(json.loads(self.status.read_text())['ok'])

    def test_failed_final_status_write_does_not_leave_enabled_container_after_reversal(self):
        before = modules.DEFAULTS | {'ovpn': False}
        self.state(before)
        self.desired.write_text(json.dumps(before | {'ovpn': True}))
        write_status = modules.write_status

        def fail_final(path, value):
            if value['ok']: raise OSError('disk full')
            write_status(path, value)

        with patch.object(modules, 'write_status', side_effect=fail_final), \
                patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)):
            with self.assertRaises(OSError): modules.apply(self.root)
        self.desired.write_text(json.dumps(before))
        with patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)) as compose:
            modules.apply(self.root)
            self.assertEqual([['stop', '--timeout', '10', 'ovpn'], ['rm', '--force', 'ovpn']],
                             [call.args[1] for call in compose.call_args_list])

    def test_failed_intent_write_does_not_change_running_containers(self):
        self.state(modules.DEFAULTS)
        before = self.status.read_bytes()
        self.desired.write_text(json.dumps(modules.DEFAULTS | {'ovpn': False}))
        with patch.object(modules, 'write_status', side_effect=OSError('disk full')), \
                patch.object(modules, 'compose') as compose:
            with self.assertRaises(OSError): modules.apply(self.root)
            compose.assert_not_called()
        self.assertEqual(before, self.status.read_bytes())

    def test_another_interruption_does_not_forget_an_earlier_pending_service(self):
        before = modules.DEFAULTS | {'ovpn': False}
        self.state(before)
        self.desired.write_text(json.dumps(before | {'ovpn': True}))
        with patch.object(modules, 'compose', side_effect=InterruptedError('after enabling ovpn')):
            with self.assertRaises(InterruptedError): modules.apply(self.root)
        # Reverse OpenVPN and change an earlier service in the worker's order.
        current = before | {'oc': False}
        self.desired.write_text(json.dumps(current))
        with patch.object(modules, 'compose', side_effect=InterruptedError('before retrying ovpn')):
            with self.assertRaises(InterruptedError): modules.apply(self.root)
        with patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)) as compose:
            modules.apply(self.root)
            self.assertIn(['rm', '--force', 'ovpn'], [call.args[1] for call in compose.call_args_list])
            self.assertEqual(current, json.loads(self.status.read_text())['settings'])

    def test_ipsec_children_reconfigure_only_shared_container(self):
        before = modules.DEFAULTS.copy()
        self.state(before)
        for changes, running in [({'ikev2': False}, True), ({'l2tp': False}, False),
                                 ({'ikev2': True}, True), ({'ipsec': False}, False),
                                 ({'l2tp': True}, False), ({'ipsec': True}, True)]:
            before |= changes
            self.desired.write_text(json.dumps(before))
            with self.subTest(changes=changes), patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)) as compose:
                modules.apply(self.root)
                expected = ([['up', '-d', '--no-deps', 'ipsec']] if running else
                            [['stop', '--timeout', '10', 'ipsec'], ['rm', '--force', 'ipsec']])
                self.assertEqual(expected, [call.args[1] for call in compose.call_args_list])
                self.assertEqual(before, json.loads(self.status.read_text())['settings'])


class ModuleRetryBackoffTests(unittest.TestCase):
    """Отказ, который не лечится повтором, не должен пересоздавать службу каждые 10 с."""
    setUp = ProtocolModulesTests.setUp
    state = ProtocolModulesTests.state

    def failing_up(self, failed):
        def run(current, arguments, capture=False, input_data=None, port_overrides=None, extra_files=()):
            failed.append((list(arguments), dict(port_overrides or {})))
            if arguments[:1] == ['up'] and not port_overrides:
                return subprocess.CompletedProcess([], 1)
            return subprocess.CompletedProcess([], 0)
        return run

    def test_failed_port_change_is_retried_with_backoff_not_every_loop(self):
        current = modules.DEFAULTS | {'tuic': True}
        self.state(current)
        status = json.loads(self.status.read_text())
        status['bindings'] = dict(self.ports, tuic=9000)
        self.status.write_text(json.dumps(status))
        calls = []
        with patch.object(modules, 'compose', side_effect=self.failing_up(calls)):
            modules.apply(self.root)
            first = [c for c in calls if c[0][-1] == 'tuic']
            self.assertEqual(len(first), 2, 'new port tried once, then the previous one restored')
            self.assertEqual(json.loads(self.status.read_text())['errors']['tuic'], 'operation_failed_rolled_back')
            for _ in range(3):
                modules.apply(self.root)
            self.assertEqual(len([c for c in calls if c[0][-1] == 'tuic']), 2, 'no recreate loop while the backoff runs')
            state = json.loads(self.status.read_text())
            self.assertEqual(state['errors']['tuic'], 'operation_failed_rolled_back')
            self.assertGreater(state['backoff']['tuic']['retry_at'], 0)
            # Время вышло — одна новая попытка, пауза растёт.
            state['backoff']['tuic']['retry_at'] = 1
            self.status.write_text(json.dumps(state))
            modules.apply(self.root)
            self.assertEqual(len([c for c in calls if c[0][-1] == 'tuic']), 4)
            again = json.loads(self.status.read_text())['backoff']['tuic']
            self.assertEqual(again['attempts'], 2)
        # Новый порт от администратора — сразу, без ожидания.
        with patch.object(modules, 'bindings', return_value=dict(self.ports, tuic=9555)), \
             patch.object(modules, 'compose', return_value=subprocess.CompletedProcess([], 0)) as ok:
            modules.apply(self.root)
            self.assertTrue([c for c in ok.call_args_list if c.args[1][:1] == ['up'] and c.args[1][-1] == 'tuic'])
        state = json.loads(self.status.read_text())
        self.assertNotIn('tuic', state.get('backoff', {}))
        self.assertNotIn('tuic', state['errors'])


if __name__ == '__main__':
    unittest.main()
