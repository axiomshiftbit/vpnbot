#!/usr/bin/env python3
"""Advanced VLESS options must remain paired, bounded and core-compatible."""
import base64
import copy
import hashlib
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import node_config as config
import node_xray as xray
from node_config_test import HOST, KEYS, OPTIONS


def raw(length):
    return base64.urlsafe_b64encode(b'x'*length).decode().rstrip('=')


def b64(data):
    return base64.urlsafe_b64encode(data).decode().rstrip('=')


def encryption(auth):
    # Согласованная пара, как у xray vlessenc: нода сверяет половины.
    if auth == 'x25519':
        secret = b'x' * 32
        public = xray.x25519_public(secret)
    else:
        secret = b'x' * 64
        public = xray.mlkem768_public(secret)
    return dict(auth=auth, decryption='mlkem768x25519plus.native.600s.'+b64(secret),
                encryption='mlkem768x25519plus.native.0rtt.'+b64(public))


class NodeXray(unittest.TestCase):
    def test_all_bundled_core_choices(self):
        for core in ('origin', 'origin3', 'fork'):
            self.assertEqual(config.settings(OPTIONS | {'core': core})['core'], core)
        # The removed second slot: snapshots, backups and older controllers still send it.
        old = OPTIONS | {'core': 'origin2'}
        self.assertEqual(config.settings(old), config.settings(OPTIONS | {'core': 'origin'}))
        self.assertEqual(old['core'], 'origin2')
        with self.assertRaises(ValueError):
            config.settings(OPTIONS | {'core': 'origin4'})

    def test_every_encryption_mode_paired_on_server_link_and_json(self):
        from urllib.parse import parse_qs, urlsplit
        for auth in ('x25519', 'mlkem768'):
            for mode in ('native', 'xorpub', 'random'):
                options = OPTIONS | {'xray': {'encryption': {'auth': auth, 'mode': mode}}}
                keys = KEYS | {'encryption': encryption(auth)}
                server = config.core_config(options, HOST, keys)
                exported = config.export_profile(options, HOST, keys)
                expected = encryption(auth)['encryption'].replace('.native.', '.'+mode+'.')
                self.assertEqual(exported['outbound']['settings']['encryption'], expected)
                self.assertEqual(parse_qs(urlsplit(exported['link']).query)['encryption'], [expected])
                self.assertEqual(server['inbounds'][0]['settings']['decryption'],
                                 encryption(auth)['decryption'].replace('.native.', '.'+mode+'.'))
                self.assertNotIn(keys['encryption']['decryption'], str(exported))

    def test_missing_or_wrong_encryption_keys_fail_closed(self):
        options = OPTIONS | {'xray': {'encryption': {'auth': 'mlkem768'}}}
        for keys in (KEYS, KEYS | {'encryption': encryption('x25519')}):
            with self.assertRaises(ValueError):
                config.core_config(options, HOST, keys)
            with self.assertRaises(ValueError):
                config.export_profile(options, HOST, keys)

    def test_mldsa_seed_server_only_verify_exported(self):
        options = OPTIONS | {'xray': {'reality': {'mldsa': True}}}
        keys = KEYS | {'mldsa': {'seed': raw(32), 'verify': raw(1952)}}
        server = config.core_config(options, HOST, keys)
        exported = config.export_profile(options, HOST, keys)
        self.assertEqual(server['inbounds'][0]['streamSettings']['realitySettings']['mldsa65Seed'], raw(32))
        self.assertEqual(exported['outbound']['streamSettings']['realitySettings']['mldsa65Verify'], raw(1952))
        self.assertNotIn('mldsa65Seed', str(exported))
        self.assertNotIn('privateKey', str(exported))

    def test_smux_and_halfclose_core_protocol_compatibility(self):
        for options in (OPTIONS | {'xray': {'smux': {'enabled': True}}},
                        OPTIONS | {'core': 'fork', 'xray': {'smux': {'enabled': True, 'protocol': 'h2mux', 'half_close': 'require'}}}):
            with self.assertRaises(ValueError):
                config.settings(options)
        options = OPTIONS | {'core': 'fork', 'xray': {'smux': {'enabled': True, 'half_close': 'require'}}}
        outbound = config.client_outbound(options, HOST, KEYS)
        self.assertEqual(outbound['smux']['logicalHalfClose'], 'require')
        self.assertEqual(outbound['smux']['maxConnections'], 3)

    def test_smux_capacity_modes_are_mutually_exclusive(self):
        options = OPTIONS | {'core': 'fork', 'xray': {'smux': {'enabled': True, 'max_streams': 16}}}
        smux = config.client_outbound(options, HOST, KEYS)['smux']
        self.assertEqual((smux['maxConnections'], smux['minStreams'], smux['maxStreams']), (0, 0, 16))

    def test_h2mux_frame_and_brutal_on_server(self):
        options = OPTIONS | {'core': 'fork', 'xray': {'smux': {'enabled': True, 'protocol': 'h2mux',
                  'h2mux_frame': 32768, 'brutal': {'enabled': True, 'up': '20 Mbps', 'down': '30 Mbps'}}}}
        server = config.core_config(options, HOST, KEYS)['inbounds'][0]['smux']
        self.assertEqual(server['h2muxMaxReadFrameSize'], 32768)
        self.assertEqual(server['brutal-opts']['up'], '20 Mbps')

    def test_arbitrary_config_and_unsafe_values_rejected(self):
        for value in ({'outbounds': []}, {'smux': {'h2mux_frame': 10}}, {'smux': {'max_streams': -1}},
                      {'smux': {'brutal': {'up': '999999999999 Gbps'}}}, {'reality': {'dest': '127.0.0.1:22'}},
                      {'tls': {'allowInsecure': True}}, {'fingerprint': 'invalid'}, {'encryption': {'auth': 'unknown'}}):
            with self.subTest(value=value), self.assertRaises(ValueError):
                config.settings(OPTIONS | {'xray': value})

    def test_xhttp_mux_requires_fork_and_emits_keepalive(self):
        options = OPTIONS | {'transport': 'xhttp', 'domain': 'node.example.test', 'core': 'fork',
                             'xray': {'xhttp': {'mux': True}}}
        client = config.client_outbound(options, HOST, KEYS)
        self.assertEqual(client['mux']['xudpProxyUDP443'], 'allow')
        server = config.core_config(options, HOST, KEYS)
        self.assertIn('muxKeepAliveSecs', server['inbounds'][0]['streamSettings']['xhttpSettings']['extra'])
        with self.assertRaises(ValueError):
            config.settings(options | {'core': 'origin'})

    def test_dpi_client_and_server_are_independent(self):
        options = OPTIONS | {'xray': {'dpi': {'fragment': {'enabled': True, 'length': '40-60'}}}}
        server = config.core_config(options, HOST, KEYS)
        client = config.client_outbound(options, HOST, KEYS)
        self.assertNotIn('finalmask', server['inbounds'][0]['streamSettings'])
        self.assertEqual(client['streamSettings']['finalmask']['tcp'][0]['settings']['length'], '40-60')
        options['xray']['finalmask'] = {'fragment': {'enabled': True, 'length': '100-200'}}
        # Серверный fragment на REALITY действует только на форке (D01).
        server = config.core_config(options | {'core': 'fork'}, HOST, KEYS)
        self.assertEqual(server['inbounds'][0]['streamSettings']['finalmask']['tcp'][0]['settings']['length'], '100-200')

    def test_torrent_requires_sniffing_and_preserves_private_guard(self):
        options = OPTIONS | {'xray': {'block_torrent': True}}
        server = config.core_config(options, HOST, KEYS)
        self.assertEqual(server['routing']['rules'][0]['protocol'], ['bittorrent'])
        self.assertIn('127.0.0.0/8', server['outbounds'][0]['settings']['finalRules'][0]['ip'])
        for sniffing in ({'enabled': False}, {'metadataOnly': True}):
            with self.assertRaises(ValueError):
                config.settings(OPTIONS | {'xray': {'block_torrent': True, 'sniffing': sniffing}})

    def test_link_budget_preserves_noise_bytes_and_rejects_oversize(self):
        import json
        from urllib.parse import parse_qs, urlsplit
        packets = [{'type': 'hex', 'packet': '01'*900, 'delay':'2'}]
        options = OPTIONS | {'xray': {'encryption': {'auth':'mlkem768'}, 'reality': {'mldsa':True},
                                      'dpi': {'noise': {'enabled':True, 'list':packets}}}}
        keys = KEYS | {'encryption': encryption('mlkem768'), 'mldsa': {'seed': raw(32), 'verify': raw(1952)}}
        profile = config.export_profile(options, HOST, keys)
        self.assertLessEqual(len(profile['link']), 6000)
        fm = json.loads(parse_qs(urlsplit(profile['link']).query)['fm'][0])
        item = fm['udp'][0]['settings']['noise'][0]
        self.assertEqual(item['type'], 'base64')
        self.assertEqual(base64.b64decode(item['packet'], validate=True), bytes.fromhex('01'*900))
        self.assertEqual(profile['outbound']['streamSettings']['finalmask']['udp'][0]['settings']['noise'], packets)
        packets.extend([{'type':'str', 'packet':'z'*1400, 'delay':'3'}]*3)
        with self.assertRaisesRegex(ValueError, 'profile too long'):
            config.export_profile(options, HOST, keys)

    def test_link_budget_includes_longest_enabled_peer_before_prepare(self):
        from unittest.mock import Mock
        from node_runtime import Runtime
        from node_manager import failure_reason
        packets = [{'type': 'str', 'packet': 'a'*1400, 'delay': '1'} for _ in range(4)]
        options = OPTIONS | {'xray': {'dpi': {'noise': {'enabled': True, 'list': packets}}}}
        packets[-1]['packet'] = 'a'*500
        delta = config.LINK_BYTES - len(config.client_link(options, HOST, KEYS, remark='node'))
        packets[-1]['packet'] += 'a'*delta
        self.assertEqual(len(config.export_profile(options, HOST, KEYS)['link']), config.LINK_BYTES)
        store = Mock()
        store.load.return_value = {'options': options, 'identity': KEYS, 'peers': [{'name': 'a'*40, 'enabled': True}]}
        runtime = Runtime(store, HOST)
        runtime.prepare = Mock()
        with self.assertRaises(config.ProfileTooLong) as error:
            runtime.validate('candidate')
        runtime.prepare.assert_not_called()
        self.assertEqual(failure_reason(error.exception, 'compile'), 'profile_too_long')

    def test_own_server_name_requires_cover(self):
        from node_manager import operation
        options = OPTIONS | {'domain': 'node.example.test', 'domain_aliases': ['alias.example.test']}
        for name in ['NODE.example.test', 'alias.example.test']:
            value = options | {'mask': name}
            with self.assertRaises(ValueError):
                operation({'operation': 'configure', 'value': value})
            operation({'operation': 'configure', 'value': value | {'cover': True}})

    def test_noise_base64_has_one_wire_encoding(self):
        from node_manager import operation
        for group in ['dpi', 'finalmask']:
            packet = {'type':'base64', 'packet':'YR==', 'delay':'2'}
            options = OPTIONS | {'xray': {group: {'noise': {'enabled':True, 'list':[packet]}}}}
            with self.assertRaises(ValueError):
                operation({'operation':'configure', 'value':options})
            packet['packet'] = 'YQ=='
            operation({'operation':'configure', 'value':options})

    def test_bounded_noise_expressions_and_packet_sizes(self):
        options = OPTIONS | {'xray': {'finalmask': {'noise': {'enabled': True, 'list': [
            {'type': 'exp', 'packet': '<b 0d0a><t><c><n><rc 20-40><rd 4-8>', 'delay': '1-3'}]}}}}
        config.core_config(options, HOST, KEYS)
        with self.assertRaises(ValueError):
            config.settings(options | {'core': 'origin3'})
        # Only the controller consumes client-side masks.
        client = options | {'core': 'origin3', 'xray': {'dpi': options['xray']['finalmask']}}
        self.assertNotIn('finalmask', config.core_config(client, HOST, KEYS)['inbounds'][0]['streamSettings'])
        self.assertIn('udp', config.client_outbound(client, HOST, KEYS)['streamSettings']['finalmask'])
        for packet in ('<exec id>', '<r 1400><r 1>', 'text<t>', '<b a>', '<r 20-1>'):
            options['xray']['finalmask']['noise']['list'][0]['packet'] = packet
            with self.subTest(packet=packet), self.assertRaises(ValueError):
                config.settings(options)
            with self.assertRaises(ValueError):
                config.settings(client)

    def test_snapshot_preserves_advanced_options_and_crypto(self):
        import node_state
        from node_state_test import VALUE
        value = copy.deepcopy(VALUE)
        value['options']['xray'] = {'smux': {'enabled': True}, 'encryption': {'auth': 'mlkem768'}}
        value['options']['core'] = 'fork'
        value['identity']['encryption'] = encryption('mlkem768')
        saved = node_state.snapshot(value)
        self.assertEqual(node_state.snapshot(node_state.decode(node_state.encode(saved))), saved)
        self.assertTrue(saved['options']['xray']['smux']['enabled'])


if __name__ == '__main__':
    unittest.main()
