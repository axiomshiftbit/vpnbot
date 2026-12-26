#!/usr/bin/env python3
"""The 15-second watch restores a missing node guard.

`systemctl restart nftables` with a broken /etc/nftables.conf flushes the
ruleset (ExecStop) and loads nothing: the running node was left without any
filtering until the next apply."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import node_manager as manager
import node_state as state
from node_runtime import Runtime
from node_state_test import VALUE
from node_config_test import HOST


class Backend:
    def __init__(self, running=True, loaded=True, rebuild=True, apply_fails=False):
        self.host, self.is_running, self.loaded = HOST, running, loaded
        self.applied, self.reloaded, self.restored = [], 0, 0
        self.rebuild, self.apply_fails = rebuild, apply_fails

    def running(self, value):
        return self.is_running

    def firewall_intact(self):
        return self.loaded

    def load_firewall(self, generation=None):
        if not self.rebuild:
            raise ValueError('route snapshot unavailable')
        self.reloaded += 1
        self.loaded = True

    def restore_guard(self):
        self.restored += 1
        self.loaded = True

    def apply(self, generation):
        self.applied.append(generation)
        if self.apply_fails:
            raise RuntimeError('docker unavailable')
        self.is_running = self.loaded = True


class WatchGuard(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='vpnbot-watch-')
        self.addCleanup(self.temp.cleanup)
        self.store = state.Store(Path(self.temp.name)/'state')
        self.first = self.store.create(VALUE)
        self.store.activate(self.first)

    def watch(self, backend):
        manager.Manager(self.store, backend).watch()
        return backend

    def test_watch_validates_current_generation_once_per_pass(self):
        runtime = Runtime(self.store, HOST)
        healthy = {'State': {'Running': True}}
        with patch.object(runtime, 'container', return_value=healthy), \
                patch.object(runtime, 'firewall_intact', return_value=True) as guard, \
                patch.object(self.store, 'load', wraps=self.store.load) as load, \
                patch('node_counters.sample', return_value={}) as sample:
            self.watch(runtime)
            self.watch(runtime)
            self.assertEqual((load.call_count, guard.call_count, sample.call_count), (2, 2, 2))

    def test_recent_counter_poll_never_skips_guard_and_expires(self):
        runtime = Backend(loaded=False)
        with patch.object(runtime, 'peer_counters', create=True) as poll, patch('node_manager.time.time', return_value=100):
            for last in [97, 61, 60, 101]:
                state.atomic(self.store.root/'node-traffic.json', state.encode({'time': last}))
                self.watch(runtime)
            self.assertEqual(poll.call_count, 2)
            self.assertEqual(runtime.reloaded, 1)

    def test_large_policy_memo_is_observation_only_and_content_bound(self):
        value = self.store.load()
        value['options']['policy'] = {'routes': {'block': {'ip': ['11.77.0.1/32'] * 6000}}}
        gen = self.store.create(value)
        self.store.activate(gen)
        with patch('node_policy.validate', wraps=manager.node_policy.validate) as validate:
            for _ in range(3):
                self.assertEqual(value, self.store.load(gen, observe=True))
            self.assertEqual(validate.call_count, 1)
            self.store.load(gen)
            self.assertEqual(validate.call_count, 2)
            path = self.store.path(gen)/'snapshot.json'
            state.atomic(path, path.read_bytes().replace(b'11.77.0.1/32', b'11.77.0.1/99', 1))
            with self.assertRaises(ValueError):
                self.store.load(gen, observe=True)
            self.assertEqual(validate.call_count, 3)

    def test_changed_generation_is_revalidated_before_accounting(self):
        runtime = Runtime(self.store, HOST)
        other = self.store.create(VALUE)
        def change():
            self.store.activate(other)
            load.reset_mock()  # activate проверяет снимок самостоятельно.
            return True

        with patch.object(runtime, 'container', return_value={'State': {'Running': True}}), \
                patch.object(runtime, 'firewall_intact', side_effect=change), \
                patch.object(self.store, 'load', wraps=self.store.load) as load, \
                patch('node_counters.sample', return_value={}) as sample:
            self.watch(runtime)
            self.assertEqual((load.call_count, sample.call_count), (1, 1))

    def test_warp_refreshes_destination_rules_only_when_local_addresses_change(self):
        value = self.store.load()
        value['options']['warp_mode'] = 'wireguard'
        value['identity']['warp_uuid'] = '22222222-2222-4222-8222-222222222222'
        value['images']['wg'] = value['images']['xr'].replace('-xr@', '-wg@')
        generation = self.store.create(value)
        self.store.activate(generation)
        runtime = Runtime(self.store, HOST)
        info = dict(Id='d'*64, State=dict(Running=True, StartedAt='a', Pid=123),
                    Mounts=[dict(Source=str(self.store.path(generation)/'runtime/core'), Destination='/node', RW=False)])
        with patch.object(runtime, 'routed_host', return_value=dict(HOST, onlink=[])) as routes, \
                patch.object(runtime, 'container', return_value=info), patch.object(runtime, 'firewall_intact', return_value=True), \
                patch.object(runtime, 'write_runtime'), patch('node_warp.outbound', return_value={'protocol':'wireguard'}), \
                patch.object(runtime, 'peer_counters') as counters, patch.object(runtime, 'apply') as apply, \
                patch.object(runtime, 'validate') as validate:
            runtime.prepare(generation)
            runtime.remember_core(generation, generation, info)
            self.watch(runtime)
            apply.assert_not_called()
            counters.reset_mock()
            routes.return_value = dict(HOST, onlink=['11.77.78.10/32'])
            self.watch(runtime)
            validate.assert_called_once_with(generation)
            apply.assert_called_once_with(generation)
            self.assertEqual(counters.call_count, 2)

    def test_manual_restart_saves_counters_before_the_core_loses_them(self):
        runtime = Runtime(self.store, HOST)
        calls = []
        with patch.object(runtime, 'peer_counters', side_effect=lambda **_: calls.append('counters')), \
                patch.object(runtime, 'apply', side_effect=lambda *_: calls.append('apply')):
            manager.Manager(self.store, runtime).execute({'operation': 'restart', 'value': None})
        self.assertEqual(calls, ['counters', 'apply'])

    def test_broken_snapshot_does_not_skip_firewall_or_reuse_previous_peers(self):
        runtime = Runtime(self.store, HOST)
        with patch.object(runtime, 'container', return_value={'State': {'Running': True}}), \
                patch.object(runtime, 'firewall_intact', side_effect=[True, False]), \
                patch.object(runtime, 'load_firewall') as reload_guard, \
                patch('node_counters.sample', return_value={}) as sample:
            self.watch(runtime)
            (self.store.path(self.first)/'snapshot.json').write_text('{')
            with self.assertRaises(ValueError):
                self.watch(runtime)
            reload_guard.assert_called_once()
            sample.assert_called_once()

    def test_job_recovery_failure_still_repairs_the_guard(self):
        backend = Backend(running=True, loaded=False)
        reconciler = manager.Manager(self.store, backend)
        with patch.object(reconciler, 'recover_job', side_effect=ValueError('route unavailable')):
            with self.assertRaisesRegex(ValueError, 'route unavailable'):
                reconciler.watch()
        self.assertEqual(backend.reloaded, 1)

    def test_missing_guard_is_restored_while_containers_run(self):
        backend = self.watch(Backend(running=True, loaded=False))
        self.assertEqual(backend.reloaded, 1)
        self.assertEqual(backend.applied, [])

    def test_present_guard_is_not_touched(self):
        backend = self.watch(Backend(running=True, loaded=True))
        self.assertEqual((backend.reloaded, backend.applied), (0, []))

    def test_stopped_node_is_reapplied_with_its_guard(self):
        backend = self.watch(Backend(running=False, loaded=False))
        self.assertEqual(backend.applied, [self.first])
        self.assertEqual(backend.reloaded, 0)

    def test_guard_is_checked_when_containers_cannot_restart(self):
        # Audit 26.11.2026 (C03): a failed restart used to skip the guard check.
        backend = Backend(running=False, loaded=False, apply_fails=True)
        with self.assertRaises(RuntimeError):
            self.watch(backend)
        self.assertEqual(backend.reloaded, 1)

    def test_persisted_guard_is_loaded_when_it_cannot_be_rebuilt(self):
        backend = Backend(running=True, loaded=False, rebuild=False)
        with self.assertRaises(ValueError):
            self.watch(backend)
        self.assertEqual((backend.restored, backend.loaded), (1, True))

    def test_changed_rule_behind_the_table_name_is_detected(self):
        # Audit 26.11.2026 (C03): only the table name was checked.
        loaded = {'nftables': [{'metainfo': {'version': '1'}}, {'table': {'family': 'inet', 'name': 'vpnbot_node', 'handle': 1}},
                               {'chain': {'family': 'inet', 'table': 'vpnbot_node', 'name': 'input', 'handle': 2, 'policy': 'drop'}},
                               {'set': {'family': 'inet', 'table': 'vpnbot_node', 'name': 'acme_http', 'flags': ['timeout'],
                                        'elem': [{'elem': {'val': 80, 'expires': 500}}], 'handle': 3}},
                               {'rule': {'family': 'inet', 'table': 'vpnbot_node', 'chain': 'input', 'handle': 4,
                                         'expr': [{'counter': {'packets': 5, 'bytes': 9}}, {'drop': None}]}}]}
        runtime = Runtime.__new__(Runtime)
        runtime.store = self.store
        listing = lambda document: subprocess.CompletedProcess([], 0, __import__('json').dumps(document).encode(), b'')
        with patch('node_runtime.command', return_value=listing(loaded)):
            runtime.remember_guard()
            self.assertTrue(runtime.firewall_intact())
        # Counters, handles and the ACME window element change all the time.
        moved = __import__('copy').deepcopy(loaded)
        moved['nftables'][4]['rule']['expr'][0]['counter']['packets'] = 99
        moved['nftables'][3]['set'].pop('elem')
        with patch('node_runtime.command', return_value=listing(moved)):
            self.assertTrue(runtime.firewall_intact())
        changed = __import__('copy').deepcopy(loaded)
        changed['nftables'][4]['rule']['expr'][-1] = {'accept': None}
        with patch('node_runtime.command', return_value=listing(changed)):
            self.assertFalse(runtime.firewall_intact())
        policy = __import__('copy').deepcopy(loaded)
        policy['nftables'][2]['chain']['policy'] = 'accept'
        with patch('node_runtime.command', return_value=listing(policy)):
            self.assertFalse(runtime.firewall_intact())
        with patch('node_runtime.command', return_value=subprocess.CompletedProcess([], 1, b'', b'')):
            self.assertFalse(runtime.firewall_intact())

    def test_runtime_detects_the_guard_table(self):
        runtime = Runtime.__new__(Runtime)
        for output, expected in ((b'table inet vpnbot_node\n', True), (b'table inet filter\n', False), (b'', False)):
            reply = subprocess.CompletedProcess([], 0, output, b'')
            with self.subTest(output=output), patch('node_runtime.command', return_value=reply) as call:
                self.assertIs(runtime.firewall_loaded(), expected)
                self.assertEqual(call.call_args.args[0], ['nft', 'list', 'tables', 'inet'])


if __name__ == '__main__':
    unittest.main()
