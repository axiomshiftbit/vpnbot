#!/usr/bin/env python3
"""Restricted RPC, transactional host failures and controller key separation."""
import base64
import copy
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import node_manager as manager
import node_state as state
from node_runtime import Runtime
from node_state_test import VALUE
from node_config_test import HOST


class Backend:
    def __init__(self):
        self.host = HOST
        self.fail_validate = False
        self.fail_apply = set()
        self.applied = []

    def validate(self, generation):
        if self.fail_validate:
            raise RuntimeError('synthetic validation failure')

    def apply(self, generation):
        if generation in self.fail_apply:
            raise RuntimeError('synthetic activation failure')
        self.applied.append(generation)

    def pull(self, image):
        pass

    def prune_images(self):
        self.pruned = getattr(self, 'pruned', 0) + 1
        return 0

    def prune_warp_accounts(self):
        self.accounts_pruned = getattr(self, 'accounts_pruned', 0) + 1

    def warp_register(self, value, account, key=None):
        self.registered = getattr(self, 'registered', []) + [(account, key)]

    def certificate_summary(self, tls):
        return {}

    def mask_address(self, options):
        return True

    def ensure_keys(self, value, rotate=None):
        pass

    def ensure_images(self, value):
        pass


class NodeManager(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='vpnbot-manager-')
        self.addCleanup(self.temp.cleanup)
        self.store = state.Store(Path(self.temp.name)/'state')
        self.first = self.store.create(VALUE)
        self.store.activate(self.first)
        self.backend = Backend()
        self.manager = manager.Manager(self.store, self.backend)

    def test_mask_site_without_an_address_of_the_egress_family_is_refused_before_the_change(self):
        import socket
        for family, expected in ((4, socket.AF_INET), (6, socket.AF_INET6)):
            for error, accepted in ((None, True), (socket.EAI_NODATA, False), (socket.EAI_NONAME, False), (socket.EAI_AGAIN, True)):
                with self.subTest(family=family, error=error), patch('socket.getaddrinfo', return_value=[()],
                                                                    side_effect=error and socket.gaierror(error, 'fixture')) as lookup:
                    self.assertIs(Runtime.mask_address({'mask': 'mask.example.test', 'family': family}), accepted)
                    self.assertEqual(lookup.call_args.args[:3], ('mask.example.test', 443, expected))
        reality = VALUE['options'] | {'transport': 'reality', 'domain': 'node.example.test'}
        with patch.object(self.backend, 'mask_address', return_value=False):
            with self.assertRaisesRegex(ValueError, 'egress family') as refusal:
                self.manager.execute({'operation': 'configure', 'value': reality})
            self.assertEqual(manager.failure_reason(refusal.exception, self.backend.stage), 'mask_address')
            self.assertEqual((self.store.current(), self.store.pending(), self.backend.applied), (self.first, None, []))
            # The site carries nothing over plain WireGuard: its address does not matter there.
            import node_wg
            pair = lambda: {key: base64.urlsafe_b64encode(bytes([number])*32).decode().rstrip('=') for number, key in enumerate(('private', 'public'), 1)}
            self.backend.ensure_keys = lambda value, rotate=None: value['identity'].update(wireguard=node_wg.generate(pair))
            self.manager.execute({'operation': 'configure', 'value': reality | {'wireguard': {'enabled': True, 'active': True}}})
        self.assertEqual(len(self.backend.applied), 1)

    def test_legacy_dns_filter_settings_are_dropped(self):
        # AdGuard Home was removed from nodes; an older controller may still send its switch.
        acquired = []
        self.backend.ensure_images = lambda value: acquired.append(sorted(value['images']))
        options = VALUE['options'] | {'adguard': {'enabled': True, 'controller': False, 'peers': []}}
        self.manager.execute({'operation': 'configure', 'value': options})
        self.store.confirm(self.store.pending()['nonce'])
        active = self.store.load()
        self.assertNotIn('adguard', active['options'])
        self.assertNotIn('ad', active['images'])
        self.assertFalse(any('ad' in images for images in acquired))

    def test_submit_fills_lists_named_by_digest_from_running_generation(self):
        import node_policy
        running = copy.deepcopy(VALUE)
        running['options']['policy'] = {'routes': {'block': {'domain': ['full:ads.test'], 'ip': ['192.0.2.0/24']}}}
        generation = self.store.create(running)
        self.store.activate(generation)
        named = VALUE['options'] | {'policy': {'routes_digest': node_policy.routes_digest(running['options']['policy']['routes']),
                                               'counts': {'block': {'domain': 1, 'ip': 1}}}}
        with patch('node_manager.command'):
            self.manager.submit({'operation': 'configure', 'value': named, 'generation': generation})
        self.assertEqual(self.store.read('request.json')['value']['policy'], running['options']['policy'])
        self.assertEqual(self.manager.rpc({'action': 'routes'}), {'routes': running['options']['policy']['routes']})
        state.atomic(self.store.root/'job.json', state.encode({'id': 'a' * 32, 'state': 'done', 'time': 0}))
        stale = VALUE['options'] | {'policy': {'routes_digest': 'f' * 64}}
        with patch('node_manager.command'), self.assertRaisesRegex(ValueError, 'lists_missing'):
            self.manager.submit({'operation': 'configure', 'value': stale, 'generation': generation})

    def test_new_warp_account_is_named_by_the_new_generation_only(self):
        warp = copy.deepcopy(VALUE)
        warp['options'] |= {'family': 4, 'warp_mode': 'wireguard'}
        warp['identity'] = dict(warp['identity'], warp_uuid='22222222-2222-4222-8222-222222222222')
        warp['images'] = dict(warp['images'], wg='ghcr.io/axiomshiftbit/vpnbot-wg@sha256:' + 'b' * 64)
        generation = self.store.create(warp)
        self.store.activate(generation)
        for wrong in ({'action': 'license'}, {'action': 'license', 'key': 'bad key'}, {'action': 'register', 'key': 'AAAA-BBBB'},
                      {'action': 'delete'}, 'register'):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                manager.operation({'operation': 'warp_account', 'value': wrong})
        self.manager.execute({'operation': 'warp_account', 'value': {'action': 'license', 'key': 'AAAA-BBBB-CCCC'}})
        account, key = self.backend.registered[-1]
        self.assertEqual(key, 'AAAA-BBBB-CCCC')
        pending = self.store.pending()
        self.assertEqual(self.store.load(pending['after'])['identity']['warp_account'], account)
        self.assertNotIn('warp_account', self.store.load(pending['before'])['identity'], 'rollback keeps the old account')
        self.assertNotIn('AAAA-BBBB-CCCC', (self.store.path(pending['after'])/'snapshot.json').read_text())
        self.manager.rpc({'action': 'confirm', 'nonce': pending['nonce']})
        self.assertEqual(self.backend.accounts_pruned, 1)
        off = copy.deepcopy(VALUE)
        generation = self.store.create(off)
        self.store.activate(generation)
        with self.assertRaisesRegex(ValueError, 'WARP is disabled'):
            self.manager.execute({'operation': 'warp_account', 'value': {'action': 'register'}})

    def test_unknown_rpc_fields_and_commands_rejected(self):
        for request in ({'action': 'shell', 'command': 'id'}, {'action': 'ping', 'args': []},
                        {'action': 'backup', 'path': '/etc/shadow'}, {}, [], {'action': []}):
            with self.subTest(request=request), self.assertRaises(ValueError):
                self.manager.rpc(request)
        self.assertEqual(self.manager.rpc({'action': 'ping'}), {'schema': 1})

    def test_backup_uses_last_confirmed_generation_during_apply(self):
        candidate = copy.deepcopy(VALUE)
        candidate['options']['family'] = 4
        candidate['options']['mask'] = 'changed.example.test'
        self.manager.apply(candidate)
        self.assertEqual(self.manager.rpc({'action': 'backup'}), VALUE)

    def test_restore_queue_allows_full_policy_snapshot_but_not_an_oversized_one(self):
        # Non-ASCII matchers occupy more bytes in the encoded RPC than in
        # the compiled routing list. Fill an otherwise valid snapshot.
        value = copy.deepcopy(VALUE)
        entries = ['full:example.test']
        value['options']['policy'] = {'routes': {'block': {'domain': entries}}}
        item = 'keyword:' + 'я' * 1000
        count, room = divmod(state.POLICY_BYTES - len(state.encode(value)), len(state.encode(item)) + 1)
        entries.extend([item] * count)
        if room >= 14:
            entries.append('full:' + 'я' * ((room - 8) // 6))
        self.store.activate(self.store.create(value))
        backup = self.manager.rpc({'action': 'backup'})
        self.assertGreater(len(state.encode(backup, state.POLICY_BYTES)), state.POLICY_BYTES - 16)
        request = {'operation': 'restore', 'value': backup, 'generation': self.store.current()}
        with patch('node_manager.command'):
            self.manager.submit(request)
        self.assertEqual(self.store.read('request.json'), request)
        backup['options']['policy']['routes']['block']['domain'].append(item)
        with self.assertRaises(ValueError):
            manager.operation(request)

    def test_unsafe_job_payloads_rejected_before_scheduling(self):
        for request in ({'operation': 'shell', 'value': 'id'}, {'operation': 'update', 'value': 'http://example.test'},
                        {'operation': 'restart', 'value': 'other-container'}, {'operation': 'restore', 'value': {}},
                        {'operation': 'configure', 'value': VALUE['options'] | {'command': 'id'}}):
            with self.subTest(request=request), self.assertRaises(ValueError):
                self.manager.submit(request)
        self.assertIsNone(self.store.read('job.json'))

    def test_failed_validation_never_changes_running_generation(self):
        self.backend.fail_validate = True
        with self.assertRaises(RuntimeError):
            self.manager.apply(VALUE)
        self.assertEqual(self.store.current(), self.first)
        self.assertIsNone(self.store.pending())
        self.assertEqual(self.backend.applied, [])

    def test_apply_error_restores_running_generation(self):
        original = self.backend.apply
        def apply(generation):
            if generation != self.first:
                raise RuntimeError('synthetic activation failure')
            return original(generation)
        self.backend.apply = apply
        with self.assertRaises(RuntimeError):
            self.manager.apply(VALUE)
        self.assertEqual(self.backend.applied, [self.first])
        self.assertEqual(self.store.current(), self.first)
        self.assertIsNone(self.store.pending())

    def test_failed_rollback_remains_pending_for_boot_recovery(self):
        with patch.object(self.backend, 'apply', side_effect=RuntimeError('fixture')), self.assertRaises(RuntimeError):
            self.manager.apply(VALUE)
        self.assertIsNotNone(self.store.pending())
        self.manager.recover()
        self.assertIsNone(self.store.pending())
        self.assertEqual(self.store.current(), self.first)

    def test_recover_broken_candidate_before_or_after_activation(self):
        for active in (False, True):
            for damage in ('missing', 'schema', 'field_type'):
                with self.subTest(active=active, damage=damage):
                    target = self.store.create(VALUE)
                    self.store.begin(target)
                    if active:
                        self.store.activate(target)
                    snapshot = self.store.path(target)/'snapshot.json'
                    if damage == 'missing':
                        snapshot.unlink()
                    elif damage == 'schema':
                        snapshot.write_bytes(b'{}')
                    else:
                        value = copy.deepcopy(VALUE)
                        value['options']['policy'] = {'routes': {}, 'revision': 0}
                        snapshot.write_bytes(state.encode(value))
                    self.assertEqual(self.manager.rpc({'action': 'backup'}), VALUE)
                    self.backend.applied.clear()
                    self.assertTrue(self.manager.recover())
                    self.assertEqual(self.backend.applied, [self.first])
                    self.assertEqual(self.store.current(), self.first)
                    self.assertIsNone(self.store.pending())

    def test_confirm_rejects_damaged_candidate_without_losing_rollback(self):
        pending = self.store.begin(self.store.create(VALUE))
        self.store.activate(pending['after'])
        (self.store.path(pending['after'])/'snapshot.json').unlink()
        with self.assertRaises(ValueError):
            self.manager.rpc({'action': 'confirm', 'nonce': pending['nonce']})
        self.assertEqual(self.store.pending(), pending)

    def test_rejected_trial_is_rolled_back_by_the_next_pass_not_after_two_minutes(self):
        after = self.store.create(VALUE)
        pending = self.store.begin(after)
        self.store.activate(after)
        self.backend.running = lambda value: True
        self.backend.firewall_intact = lambda: True
        with patch('node_manager.command') as run:
            for wrong in ('0'*64, '', None, 5):
                with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                    self.manager.rpc({'action': 'reject', 'nonce': wrong})
            run.assert_not_called()
            self.assertEqual(self.store.pending(), pending)
            self.manager.watch()
            self.assertEqual(self.store.current(), after, 'an undecided trial stays until its deadline')
            self.assertEqual(self.manager.rpc({'action': 'reject', 'nonce': pending['nonce']}), {'rejected': True})
        self.assertEqual(run.call_args.args[0], ['systemctl', 'start', '--no-block', 'vpnbot-node-watch.service'])
        with self.assertRaises(ValueError):
            self.manager.rpc({'action': 'confirm', 'nonce': pending['nonce']})
        self.assertEqual(self.backend.applied, [], 'the bounded call itself restarts nothing')
        self.manager.watch()
        self.assertEqual((self.backend.applied, self.store.current(), self.store.pending()), ([self.first], self.first, None))
        with self.assertRaises(ValueError):
            self.manager.rpc({'action': 'reject', 'nonce': pending['nonce']})

    def test_recover_never_applies_invalid_predecessor(self):
        pending = self.store.begin(self.store.create(VALUE))
        self.store.activate(pending['after'])
        (self.store.path(self.first)/'snapshot.json').unlink()
        with self.assertRaises(ValueError):
            self.manager.recover()
        self.assertEqual(self.backend.applied, [])
        self.assertEqual(self.store.pending(), pending)

    def test_recover_after_deadline_leaves_confirmed_generation_intact(self):
        pending = self.store.begin(self.store.create(VALUE))
        self.store.activate(pending['after'])
        self.manager.rpc({'action': 'confirm', 'nonce': pending['nonce']})
        with patch('node_state.time.time', return_value=pending['deadline']+1):
            self.assertFalse(self.manager.recover())
        self.assertEqual(self.backend.applied, [])
        self.assertEqual(self.store.current(), pending['after'])

    def test_controller_rotation_does_not_rotate_panel(self):
        value = copy.deepcopy(VALUE)
        peer = dict(id='22222222-2222-4222-8222-222222222222', name='panel', enabled=True)
        value['peers'] = [peer]
        self.store.activate(self.store.create(value))
        self.manager.execute({'operation': 'rotate', 'value': 'controller'})
        self.assertEqual(self.store.load()['peers'], [peer])
        self.assertNotEqual(self.store.load()['identity']['uuid'], VALUE['identity']['uuid'])

    def test_revoked_profile_cannot_be_exported(self):
        value = copy.deepcopy(VALUE)
        peer = dict(id='22222222-2222-4222-8222-222222222222', name='panel', enabled=False)
        value['peers'] = [peer]
        self.store.activate(self.store.create(value))
        with self.assertRaises(ValueError):
            self.manager.rpc({'action': 'profile', 'peer': peer['id']})

    def test_external_profile_requires_confirmed_node_state(self):
        value = copy.deepcopy(VALUE)
        peer = dict(id='22222222-2222-4222-8222-222222222222', name='panel', enabled=True)
        value['peers'] = [peer]
        pending = self.manager.apply(value)
        self.assertIn('link', self.manager.rpc({'action': 'profile', 'peer': None}))
        with self.assertRaises(ValueError):
            self.manager.rpc({'action': 'profile', 'peer': peer['id']})
        self.store.confirm(pending['pending']['nonce'])
        self.assertIn('link', self.manager.rpc({'action': 'profile', 'peer': peer['id']}))

    def test_rollback_without_previous_is_an_error(self):
        with self.assertRaises(ValueError):
            self.manager.execute({'operation': 'rollback', 'value': None})

    def test_busy_job_cannot_be_replaced(self):
        with patch('node_manager.command'):
            result = self.manager.submit({'operation': 'restart', 'value': None})
            with self.assertRaises(ValueError):
                self.manager.submit({'operation': 'rotate', 'value': 'controller'})
        self.assertEqual(self.manager.rpc({'action': 'job', 'id': result['job']})['state'], 'queued')
        self.assertEqual(self.manager.rpc({'action': 'job', 'id': '0'*32}), {'state': 'missing'})
        with self.assertRaises(ValueError):
            self.manager.rpc({'action': 'job', 'id': '../invalid'})

    def test_stale_controller_generation_cannot_overwrite_new_state(self):
        request = {'operation': 'configure', 'value': VALUE['options'], 'generation': self.first}
        with patch('node_manager.command'):
            self.manager.submit(request)
        newer = self.store.create(VALUE)
        self.store.activate(newer)
        self.manager.worker()
        self.assertEqual(self.store.current(), newer)
        self.assertEqual(self.store.read('job.json')['state'], 'failed')
        self.assertEqual(self.backend.applied, [])
        with self.assertRaises(ValueError):
            self.manager.submit(request)

    def test_failed_job_names_the_stage_without_the_error_text(self):
        for error, stage, reason in ((ValueError('snapshot exceeds size limit'), 'compile', 'config_too_large'),
                                     (RuntimeError('DO-NOT-LOG core'), 'core_test', 'core_test'),
                                     (RuntimeError('DO-NOT-LOG other'), 'bogus', 'unexpected')):
            with self.subTest(reason=reason):
                with patch('node_manager.command'):
                    self.manager.submit({'operation': 'restart', 'value': None})

                def execute(request, error=error, stage=stage):
                    self.backend.stage = stage
                    raise error
                with patch.object(self.manager, 'execute', side_effect=execute):
                    self.manager.worker()
                job = self.store.read('job.json')
                self.assertEqual((job['state'], job['error'], job['reason']), ('failed', 'operation_failed', reason))
                self.assertNotIn('DO-NOT-LOG', json.dumps(job))

    def test_worker_failure_is_private_and_recoverable(self):
        with patch('node_manager.command'):
            self.manager.submit({'operation': 'restart', 'value': None})
        with patch.object(self.manager, 'execute', side_effect=RuntimeError('DO-NOT-LOG-fixture')):
            self.manager.worker()
        job = self.store.read('job.json')
        self.assertEqual(job['state'], 'failed')
        self.assertNotIn('DO-NOT-LOG', str(job))
        self.assertFalse((self.store.root/'request.json').exists())

    def test_container_runtime_has_no_extra_privileges_or_secret_mounts(self):
        runtime = Runtime(self.store, HOST)
        args = runtime.docker_arguments(self.first)
        self.assertIn('GODEBUG=multipathtcp=0', args)
        self.assertEqual(args[args.index('--cap-drop')+1], 'ALL')
        self.assertNotIn('--privileged', args)
        self.assertNotIn('--restart', args)
        self.assertIn('995:995', args)
        self.assertEqual(args.count('--mount'), 1)
        self.assertNotIn('docker.sock', str(args))
        self.assertNotIn('/ssh', str(args))

    def test_amnezia_runtime_keeps_mptcp_disabled(self):
        runtime = Runtime(self.store, HOST | {'awg_uid': 994})
        args = runtime.amnezia_arguments(self.first)
        self.assertIn('GODEBUG=multipathtcp=0', args)
        self.assertEqual(args[args.index('--cap-drop')+1], 'ALL')
        self.assertEqual(args[args.index('--user')+1], '994:995')

    def test_dead_worker_clears_job_and_recovers_transaction(self):
        with patch('node_manager.command'):
            self.manager.submit({'operation': 'restart', 'value': None})
        self.manager.apply(VALUE)
        job = self.store.read('job.json')
        job.update(state='running', time=0)
        state.atomic(self.store.root/'job.json', state.encode(job))
        with patch('node_manager.command', return_value=SimpleNamespace(stdout=b'failed\n')):
            self.manager.recover_job()
        self.assertEqual(self.store.read('job.json')['state'], 'failed')
        self.assertEqual(self.store.current(), self.first)
        self.assertIsNone(self.store.pending())
        self.assertFalse((self.store.root/'request.json').exists())

    def test_scheduled_or_active_worker_is_not_cancelled(self):
        with patch('node_manager.command') as command:
            self.manager.submit({'operation': 'restart', 'value': None})
            command.reset_mock()
            self.manager.recover_job()
            command.assert_not_called()
        job = self.store.read('job.json')
        job.update(state='running', time=0)
        state.atomic(self.store.root/'job.json', state.encode(job))
        with patch('node_manager.command', return_value=SimpleNamespace(stdout=b'activating\n')):
            self.manager.recover_job()
        self.assertEqual(self.store.read('job.json')['state'], 'running')


if __name__ == '__main__':
    unittest.main()
