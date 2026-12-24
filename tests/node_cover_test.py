#!/usr/bin/env python3
"""Own-domain password cover, transport separation and exact egress exceptions."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import node_config as config
import node_cover as cover
from node_config_test import HOST, KEYS, OPTIONS


class CoverAdmission(unittest.TestCase):
    """Audit 09.12 No. 30: a foreign listener on the cover port is not a ready cover."""

    def test_stopped_cover_container_fails_admission_even_if_the_port_answers(self):
        from types import SimpleNamespace
        from unittest.mock import MagicMock, patch
        import node_runtime
        from node_state_test import VALUE
        value = dict(VALUE, options=dict(VALUE['options'], cover=True))
        store = MagicMock()
        store.load.return_value = value
        runtime = node_runtime.Runtime(store, HOST)
        runtime.prepared = 'a' * 32
        runtime.prepared_rules = None
        states = {None: True, node_runtime.COVER_CONTAINER: False}

        def container(name=None, strict=False):
            if strict:
                return None
            return {'State': {'Running': states[name]}} if name in states else None
        connection = MagicMock()
        connection.__enter__ = MagicMock(return_value=connection)
        connection.__exit__ = MagicMock(return_value=False)
        with patch.object(runtime, 'container', side_effect=container), patch.object(runtime, 'load_firewall'), \
                patch.object(runtime, 'stop'), patch.object(runtime, 'docker_arguments', return_value=[]), \
                patch.object(runtime, 'cover_arguments', return_value=[]), \
                patch.object(node_runtime, 'command', return_value=SimpleNamespace(returncode=0, stdout=b'', stderr=b'')), \
                patch.object(node_runtime.socket, 'create_connection', return_value=connection), \
                patch.object(node_runtime.time, 'sleep'):
            with self.assertRaisesRegex(RuntimeError, 'cover'):
                runtime.apply('a' * 32)
            states[node_runtime.COVER_CONTAINER] = True
            runtime.prepared = 'a' * 32
            runtime.apply('a' * 32)


class NodeCover(unittest.TestCase):
    def test_password_hash_cost_is_bounded(self):
        for cost in ('00', '03', '13', '31', '99'):
            with self.subTest(cost=cost), self.assertRaises(ValueError):
                cover.password_hash('$2y$'+cost+'$'+'a'*53)
        for cost in ('04', '10', '12'):
            self.assertEqual(cover.password_hash('$2y$'+cost+'$'+'a'*53), '$2y$'+cost+'$'+'a'*53)

    def setUp(self):
        self.host = HOST | {'cover_uid': 997}
        self.options = OPTIONS | {'cover': True, 'domain': 'node.example.test'}

    def test_connection_limits_match_the_full_bot(self):
        # Through ws/gRPC/XHTTP every tunnel stream passes nginx: 1024 connections and the
        # container's soft limit of 1024 files capped the node at about 500 streams.
        conf = cover.nginx(self.options | {'transport': 'ws'}, {'path': 'p'*32}, False)
        self.assertIn('worker_rlimit_nofile 32768;', conf)
        self.assertIn('events { worker_connections 16384; }', conf)
        self.assertIn('worker_processes 1;', conf)

    def test_own_domain_reality_and_clients_agree(self):
        options = config.settings(self.options)
        server = config.core_config(options, self.host, KEYS)['inbounds'][0]
        client = config.client_outbound(options, self.host, KEYS)
        self.assertEqual(server['streamSettings']['realitySettings']['dest'], '127.0.0.1:9443')
        for family in (4, 6):
            local = config.core_config(options | {'family': family}, self.host, KEYS)['inbounds'][0]['streamSettings']['realitySettings']
            self.assertEqual((local['type'], local['dest']), ('tcp4', '127.0.0.1:9443'))
        self.assertEqual(server['streamSettings']['realitySettings']['serverNames'], ['node.example.test'])
        self.assertEqual(client['streamSettings']['realitySettings']['serverName'], 'node.example.test')

    def test_tls_core_private_and_client_still_tls(self):
        for transport in ('ws', 'grpc', 'xhttp'):
            options = self.options | {'transport': transport}
            server = config.core_config(options, self.host, KEYS)['inbounds'][0]
            client = config.client_outbound(options, self.host, KEYS)
            self.assertEqual((server['listen'], server['port']), ('127.0.0.1', 9444))
            self.assertEqual(server['streamSettings']['security'], 'none')
            self.assertNotIn('tlsSettings', server['streamSettings'])
            self.assertEqual(client['streamSettings']['security'], 'tls')

    def test_cover_requires_domain_and_separate_uid(self):
        with self.assertRaises(ValueError):
            config.settings(self.options | {'domain': ''})
        with self.assertRaises(ValueError):
            config.core_config(self.options, HOST, KEYS)
        with self.assertRaises(ValueError):
            config.deployment(HOST | {'cover_uid': HOST['uid']})

    def test_core_private_acl_is_not_disabled_for_cover(self):
        server = config.core_config(self.options, self.host, KEYS)
        self.assertIn('127.0.0.0/8', server['outbounds'][0]['settings']['finalRules'][0]['ip'])
        for transport in config.TRANSPORTS:
            rules = config.firewall(self.options | {'transport': transport}, self.host)
            self.assertEqual('ip daddr 127.0.0.1 tcp dport 9443 accept' in rules, transport == 'reality')
            self.assertEqual('meta skuid 997 oifname "lo" ip daddr 127.0.0.1 tcp dport 9444 accept' in rules, transport != 'reality')
            self.assertIn('meta skuid 997 counter drop', rules)
        disabled = config.firewall(OPTIONS, self.host)
        self.assertNotIn('tcp dport 9443 accept', disabled)

    def test_basic_auth_and_private_files_are_guarded(self):
        for transport in config.TRANSPORTS:
            text = cover.nginx(config.settings(self.options | {'transport': transport}), KEYS, True)
            self.assertIn('auth_basic "Restricted Content"', text)
            self.assertIn('auth_basic_user_file /node/htpasswd', text)
            self.assertIn('location ~ /\\.', text)
            self.assertNotIn('proxy_pass http://php', text)
            self.assertNotIn('/ssh', text)
            self.assertNotIn('privateKey', text)
            if transport == 'reality':
                self.assertIn('listen 127.0.0.1:9443 ssl;', text)
                self.assertNotIn('listen 0.0.0.0:', text)
            else:
                self.assertIn('listen [::]:8443 ssl ipv6only=on;', text)


if __name__ == '__main__':
    unittest.main()
