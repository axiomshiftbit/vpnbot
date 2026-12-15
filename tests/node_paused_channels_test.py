"""Changing VLESS peers must preserve manually paused external channels."""
import base64
import copy
from pathlib import Path
import tempfile
import unittest

from node_manager_test import Backend, HOST as BASE_HOST, VALUE, manager, state
import node_config
import node_wg
import node_awg

HOST = BASE_HOST | {'awg_uid': 994}


def paused_node(directory):
    store = state.Store(Path(directory)/'state')
    initial = copy.deepcopy(VALUE)
    peers = [
        {'name': 'wg', 'id': '44444444-4444-4444-8444-444444444444', 'channel': 'wireguard', 'enabled': False},
        {'name': 'awg', 'id': '22222222-2222-4222-8222-222222222222', 'channel': 'amnezia', 'enabled': False},
    ]
    initial['peers'] = peers
    initial['identity']['external'] = {
        peer['id']: {'slot':slot, 'channel':peer['channel'],
                     **{key:base64.b64encode(bytes([slot*4+i])*32).decode()
                        for i,key in enumerate(('private','public','psk'))}}
        for slot, peer in enumerate(peers,1)
    }
    def pair():
        return {key:base64.urlsafe_b64encode(bytes([i])*32).decode().rstrip('=')
                for i,key in enumerate(('private','public'),1)}
    initial['identity']['wireguard'] = node_wg.generate(pair)
    initial['identity']['amnezia'] = node_awg.generate(pair)
    for channel in ('wireguard', 'amnezia'):
        initial['options'][channel] = {'enabled': False}
    store.activate(store.create(initial))
    runtime = Backend()
    runtime.host = HOST
    runtime.ensure_external_keys = lambda snapshot: None
    service = manager.Manager(store, runtime)
    return store,service,peers


class PausedChannels(unittest.TestCase):
    def test_paused_parameters_checked_before_creating_configure_or_restore_generation(self):
        for patch in ({'S1': 20, 'S2': 20}, {'Jmin': 950, 'Jmax': 900}, {'H1': '1-7', 'H2': '7-9'}):
            with self.subTest(fields=list(patch)), tempfile.TemporaryDirectory() as directory:
                store, service, _ = paused_node(directory)
                before = store.current()
                saved = store.load()
                saved['options']['amnezia']['parameters'] = patch
                for operation, value in [('configure', saved['options']), ('restore', saved)]:
                    with self.assertRaises(ValueError):
                        service.execute({'operation': operation, 'value': value})
                    self.assertEqual(store.current(), before)
                    self.assertIsNone(store.pending())
                    self.assertEqual(service.runtime.applied, [])

    def test_rotation_of_individually_enabled_peer_keeps_channel_paused(self):
        with tempfile.TemporaryDirectory() as directory:
            store, service, _ = paused_node(directory)
            value = store.load()
            for peer in value['peers']:
                peer['enabled'] = True
            store.activate(store.create(value))
            def renew_keys(snapshot):
                for old, new in zip(store.load()['peers'], snapshot['peers']):
                    if old['id'] != new['id']:
                        table = snapshot['identity']['external']
                        table[new['id']] = table.pop(old['id'])
            service.runtime.ensure_external_keys = renew_keys
            for index in (0, 1):
                old = store.load()['peers']
                service.execute({'operation':'rotate', 'value':old[index]['id'], 'generation':store.current()})
                current = store.load()
                self.assertNotEqual(current['peers'][index]['id'], old[index]['id'])
                self.assertEqual(current['peers'][1-index], old[1-index])
                self.assertTrue(all(p['enabled'] for p in current['peers']))
                rules = node_config.firewall(current['options'], HOST)
                for name, port in [('wireguard', node_wg.PORT), ('amnezia', node_awg.PORT)]:
                    self.assertFalse(current['options'][name]['enabled'])
                    self.assertNotIn(f'udp dport {port} dnat', rules)
                store.confirm(store.pending()['nonce'])

    def test_other_edits_and_explicit_activation(self):
        with tempfile.TemporaryDirectory() as directory:
            store,service,peers=paused_node(directory)
            vless = {'name': 'vless', 'id': '33333333-3333-4333-8333-333333333333', 'enabled': True}
            edits = [(peers + [vless], False), (peers + [vless | {'name': 'renamed'}], False),
                     (peers, False), ([peers[0] | {'enabled': True}, peers[1]], True)]
            for desired, enable_wg in edits:
                service.execute({'operation':'peers', 'value':desired})
                store.confirm(store.pending()['nonce'])
                current = store.load()
                self.assertEqual(current['options']['wireguard']['enabled'], enable_wg)
                self.assertFalse(current['options']['amnezia']['enabled'])
                rules = node_config.firewall(current['options'], HOST)
                self.assertEqual(f'udp dport {node_wg.PORT} dnat' in rules, enable_wg)
                self.assertNotIn(f'udp dport {node_awg.PORT} dnat', rules)


if __name__ == '__main__':
    unittest.main()
