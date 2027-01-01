"""Hot changes only against a verified private node runtime."""
import http.client
import http.server
import os
import socket
import threading
import time
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import node_runtime as rt
import node_state as state
import node_counters
import node_manager
from node_state_test import VALUE
from node_config_test import HOST


real_command = rt.command


class NodeHotApply(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root = Path(directory.name)
        self.store = state.Store(root/'state')
        self.runtime = rt.Runtime(self.store, HOST, root/'guard')
        self.first = self.store.create(VALUE)
        self.store.activate(self.first)
        self.peer = dict(id='22222222-2222-4222-8222-222222222222', name='fixture', enabled=True)
        self.info = dict(Id='f'*64, State=dict(Running=True, StartedAt='first', Pid=123),
                         Mounts=[dict(Source=str(self.store.path(self.first)/'runtime/core'), Destination='/node', RW=False)])
        self.calls = []
        self.version = b'26.11.9'
        self.count = 1
        self.rules = ['peer-stats', 'block', 'probe-direct', 'block']
        for name, value in [('routed_host', HOST), ('firewall_intact', True), ('container', self.info)]:
            obj = patch.object(self.runtime, name, return_value=value)
            obj.start()
            self.addCleanup(obj.stop)
        for mock in [patch.object(rt.os, 'chown'), patch.object(rt, 'command', side_effect=self.command)]:
            mock.start()
            self.addCleanup(mock.stop)
        self.runtime.prepare(self.first)
        self.runtime.guard.write_text(self.runtime.prepared_rules)
        self.runtime.remember_core(self.first, self.first, self.info)

    def command(self, args, **kwargs):
        out = b'{}'
        if 'exec' in args:
            self.assertIn(self.info['Id'], args)
            self.assertNotIn(self.peer['id'], ' '.join(args))
            if 'version' in args:
                out = b'Xray '+self.version+b' (Xray)'
            else:
                self.assertIn('--server=unix://'+node_counters.SOCKET, args)
                kind = args[args.index('api')+1]
                self.calls.append(kind)
                if kind == 'adu':
                    self.assertEqual(state.decode(kwargs['data'])['inbounds'][0]['settings']['clients'][0]['id'], self.peer['id'])
                    out = f'Added {self.count} user(s) in total.\n'.encode()
                if kind == 'statsquery':
                    out = state.encode({'stat': [{'name':'user>>>fixture>>>traffic>>>uplink', 'value':27}]})
                if kind == 'lsrules':
                    out = state.encode({'rules': [{'tag': tag} for tag in self.rules]})
        return subprocess.CompletedProcess(args, 0, stdout=out, stderr=b'')

    def candidate(self, peers=None, options=None):
        value = self.store.load()
        if peers is not None:
            value['peers'] = peers
        if options:
            value['options'].update(options)
        generation = self.store.create(value)
        self.runtime.validate(generation)
        self.store.begin(generation)
        return generation

    def confirm(self, generation):
        self.assertTrue(self.runtime.try_hot_apply(generation))
        self.store.activate(generation)
        self.store.confirm(self.store.pending()['nonce'])

    def test_add_route_change_and_counters_survive_pruning(self):
        self.confirm(self.candidate([self.peer]))
        self.assertIn('adu', self.calls)
        self.assertEqual(self.runtime.peer_counters()[node_counters.key(self.peer)]['uplink'], 27)
        self.confirm(self.candidate(options={'xray':{'block_torrent':True}}))
        self.assertIn('adrules', self.calls)
        self.assertEqual(self.runtime.peer_counters()[node_counters.key(self.peer)]['uplink'], 27)
        for _ in range(17):
            self.confirm(self.candidate())
        live = self.store.path(self.first)/'runtime/core/xray.json'
        self.assertEqual(live.read_bytes(), (self.store.path(self.store.current())/'runtime/core/xray.json').read_bytes())
        self.assertFalse(self.runtime.try_hot_apply(self.candidate([])))

    def test_api_failure_invalidates_marker(self):
        self.count = 0
        self.assertFalse(self.runtime.try_hot_apply(self.candidate([self.peer])))
        self.assertIsNone(self.store.read('live-core.json'))

    def test_missing_route_in_live_core_forces_cold_start(self):
        self.rules = ['peer-stats']
        self.assertFalse(self.runtime.try_hot_apply(self.candidate(options={'xray':{'block_torrent':True}})))
        self.assertEqual(self.calls, ['adrules', 'lsrules'])
        self.assertIsNone(self.store.read('live-core.json'))

    def test_unknown_core_and_replaced_process_require_full_start(self):
        g = self.candidate([self.peer])
        self.version = b'26.7.28'
        self.assertFalse(self.runtime.try_hot_apply(g))
        self.version = b'26.11.9'
        self.info['State']['StartedAt'] = 'second'
        self.assertFalse(self.runtime.try_hot_apply(g))
        self.info['State']['StartedAt'] = 'first'
        self.info['Mounts'][0]['RW'] = True
        self.assertFalse(self.runtime.try_hot_apply(g))
        self.assertNotIn('adu', self.calls)

    def test_fork_adds_users_without_restart_but_restarts_for_rules(self):
        self.version = b'26.12.23-1733'
        self.confirm(self.candidate([self.peer]))
        self.assertIn('adu', self.calls)
        self.assertFalse(self.runtime.try_hot_apply(self.candidate(options={'xray':{'block_torrent':True}})))
        self.assertNotIn('adrules', self.calls)

    def test_reject_mismatched_runtime_and_guards(self):
        g = self.candidate([self.peer])
        self.runtime.firewall_intact.return_value = False
        self.assertFalse(self.runtime.try_hot_apply(g))
        self.runtime.firewall_intact.return_value = True
        (self.store.path(self.first)/'runtime/core/xray.json').write_text('{}')
        self.assertFalse(self.runtime.try_hot_apply(g))
        self.assertNotIn('adu', self.calls)

    def test_inbound_change_requires_full_start(self):
        g = self.candidate(options={'mask':'other.example.test'})
        self.assertFalse(self.runtime.try_hot_apply(g))
        self.assertNotIn('adu', self.calls)


    def test_worker_activation_recovery_and_restarted_epoch(self):
        manager = node_manager.Manager(self.store, self.runtime)
        with patch.object(self.runtime, 'pull'), patch.object(self.runtime, 'apply') as cold:
            manager.execute({'operation': 'peers', 'value': [self.peer]})
            cold.assert_not_called()
            self.assertTrue(self.runtime.running())
            self.info['State']['Pid'] += 1
            self.assertFalse(self.runtime.running())
            with self.assertRaises(ValueError):
                self.runtime.peer_counters()
            self.assertTrue(manager.recover())
            cold.assert_called_once_with(self.first)
            self.assertEqual(self.store.current(), self.first)

    def test_worker_performs_cold_start_on_partial_user_add(self):
        manager = node_manager.Manager(self.store, self.runtime)
        self.count = 0
        with patch.object(self.runtime, 'pull'), patch.object(self.runtime, 'apply') as cold:
            manager.execute({'operation': 'peers', 'value': [self.peer]})
            cold.assert_called_once_with(self.store.current())
            self.assertIsNone(self.store.read('live-core.json'))

    @unittest.skipUnless(os.environ.get('VLESS_TEST_XRAY'), 'requires Xray')
    def test_live_socket_api_and_existing_stream(self):
        binary = os.environ['VLESS_TEST_XRAY']
        version = real_command([binary, 'version']).stdout.split()[1]

        class Marker(http.server.BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'
            def do_GET(self):
                self.send_response(200)
                self.send_header('Content-Length', '2')
                self.end_headers()
                self.wfile.write(b'ok')

            def log_message(self, *args):
                pass

        marker = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Marker)
        threading.Thread(target=marker.serve_forever, daemon=True).start()
        self.addCleanup(marker.server_close)
        self.addCleanup(marker.shutdown)

        def port():
            with socket.socket() as s:
                s.bind(('127.0.0.1', 0))
                return s.getsockname()[1]

        server_port = port()
        generate = rt.config.core_config
        def loopback(*args):
            body = generate(*args)
            inbound = body['inbounds'][0]
            inbound.update(port=server_port, listen='127.0.0.1', streamSettings={'network':'tcp'})
            for user in inbound['settings']['clients']:
                user.pop('flow', None)
            body['outbounds'][0] = dict(protocol='freedom', tag='direct', settings={
                'finalRules': [dict(action='allow',ip=['127.0.0.1/32'],port=str(marker.server_port))]})
            return body

        def docker(args, **kwargs):
            if 'exec' in args:
                return real_command([binary, *args[args.index(self.info['Id'])+2:]], **kwargs)
            return self.command(args, **kwargs)

        def stop(process):
            process.terminate()
            process.wait(timeout=3)

        def start(path, ready):
            process = subprocess.Popen([binary, 'run', '-c', str(path)], stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL)
            self.addCleanup(stop, process)
            for _ in range(100):
                self.assertIsNone(process.poll())
                try:
                    with socket.create_connection(('127.0.0.1', ready), .1):
                        return process
                except OSError:
                    time.sleep(.025)
            self.fail('synthetic Xray startup timed out')

        def client(user):
            listener = port()
            path = self.store.root/f'client-{listener}.json'
            path.write_bytes(state.encode({'inbounds': [dict(port=listener, listen='127.0.0.1',
                protocol='dokodemo-door', settings=dict(address='127.0.0.1', port=marker.server_port))],
                'outbounds': [dict(protocol='vless', settings=dict(address='127.0.0.1',
                    port=server_port, id=user, encryption='none'))]}))
            start(path, listener)
            connection = http.client.HTTPConnection('127.0.0.1', listener, timeout=3)
            self.addCleanup(connection.close)
            return connection

        def receive(conn):
            conn.request('GET', '/')
            self.assertEqual(conn.getresponse().read(), b'ok')

        with patch.object(rt.config, 'core_config', side_effect=loopback), \
                patch.object(node_counters, 'SOCKET', str(self.store.root/'api.sock')), \
                patch.object(rt, 'command', side_effect=docker):
            directory = self.runtime.prepare(self.first)
            core = start(directory/'xray.json', server_port)
            self.info['State']['Pid'] = core.pid
            self.runtime.remember_core(self.first, self.first, self.info)
            conn = client(VALUE['identity']['uuid'])
            receive(conn)
            live = conn.sock
            g = self.candidate([self.peer])
            if version not in (b'26.10.29', b'26.10.31', b'26.11.9', b'26.12.22', b'26.12.31'):
                self.assertFalse(self.runtime.try_hot_apply(g))
            else:
                self.confirm(g)
                receive(client(self.peer['id']))
                self.confirm(self.candidate(options={'xray':{'block_torrent':True}}))
                self.confirm(self.candidate(options={'xray':{'block_torrent':False}}))
                self.assertGreater(self.runtime.peer_counters()[node_counters.key(self.peer)]['uplink'], 0)
            receive(conn)
            self.assertIs(conn.sock, live)
            self.assertIsNone(core.poll())


if __name__ == '__main__':
    unittest.main()
