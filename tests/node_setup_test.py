#!/usr/bin/env python3
import base64
import copy
from pathlib import Path
import sys
import unittest
import contextlib
import io
import json
import os
import stat
import socket
import subprocess
import tempfile
from types import SimpleNamespace
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]/'scripts'))
import node_setup as setup
import node_runtime
from node_config_test import HOST, OPTIONS


class NodeSetup(unittest.TestCase):
    def test_install_code_writes_nothing_when_a_module_is_missing(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root/'src'
            source.mkdir()
            for name in ('node_manager.py', 'node_runtime.py', 'node_config.py'):
                (source/name).write_text('# new\n')
            written = []
            with patch.object(setup.install, 'LIB', root/'lib'), patch.object(setup.install, 'ETC', root/'etc'), \
                    patch.object(setup.install, 'Path', side_effect=lambda value: root/'var' if value == '/var/lib/vpnbot-node' else Path(value)), \
                    patch.object(setup.install.state, 'trusted'), \
                    patch.object(setup.install.state, 'atomic', side_effect=lambda path, *args: written.append(path)), \
                    patch.object(setup.install, 'command') as command:
                with self.assertRaises(FileNotFoundError):
                    setup.install.install_code(source)
            # Old and new modules are never mixed on the node.
            self.assertEqual(written, [])
            command.assert_not_called()

    def setUp(self):
        key = base64.b64encode(b'\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20'+b'k'*32).decode()
        self.value = dict(schema=1, controller_key='ssh-ed25519 '+key,
                          deployment={k: v for k, v in HOST.items() if k not in ('uid', 'gid', 'cover_uid')}, options=OPTIONS)

    def test_public_enrollment(self):
        result = setup.enrollment(self.value)
        self.assertNotIn('uid', result['deployment'])
        self.assertNotIn('private', result)
        self.assertEqual(result['options']['transport'], 'reality')

    def test_prompt_answers_reach_both_firewall_layers(self):
        import nft_host_setup
        from nft_host_setup_test import NODE
        key = self.value['controller_key']
        answers = [key, '11.77.0.2 2606:4700:4700::2', '11.77.0.3 2606:4700:4700::3',
                   '11.77.0.4', '2606:4700:4700::1111', 'eth0.100', '2222 7384', 'fe80::1',
                   'reality', 'нет', 'www.example.test', 'origin', '6', '4']
        defaults = dict(interface='eth0', public4='', public6='', ssh_ports=[22], routers=[], sources=[], admins=[], ssh_networks=[])
        with patch.object(setup.node_host, 'defaults', return_value=defaults), \
                patch('builtins.input', side_effect=answers), contextlib.redirect_stdout(io.StringIO()):
            value = setup.prompt()
        host = value['deployment'] | {'uid':995, 'gid':995}
        self.assertEqual(host['interface'], 'eth0.100')
        self.assertEqual(host['ssh_ports'], [2222,7384])
        self.assertEqual(host['routers'], ['fe80::1'])
        self.assertEqual(value['options']['family'], 6)
        self.assertEqual(value['options']['connect_family'], 4)
        guard = setup.config.firewall(value['options'], host)
        self.assertIn('iifname "eth0.100"', guard)
        self.assertIn('tcp dport { 2222, 7384 }', guard)
        base = nft_host_setup.render(NODE, host, 'node')
        self.assertIn('iifname "eth0.100"', base)
        self.assertIn('define NODE_SSH_PORTS = { 2222, 7384 }', base)
        self.assertEqual(base, nft_host_setup.render(base, host, 'node'))
        for family in (4,6):
            for suffix, expected in [('sources', host['sources']), ('admins', host['sources']+host['admins'])]:
                a,b = nft_host_setup.block(base, r'\bset\s+node'+str(family)+'_'+suffix+r'\s*\{')
                for address in expected:
                    if (':' in address) == (family == 6): self.assertIn(address, base[a:b])

    def test_prompt_enter_preserves_discovered_and_explicit_settings(self):
        defaults = dict(interface='eth0.100', public4='11.77.0.4', public6='2606:4700::4', ssh_ports=[7384],
                        routers=['fe80::1'], sources=['11.77.0.2'], admins=['11.77.0.3'], ssh_networks=['11.77.0.128/25'])
        answers = [self.value['controller_key']]+['']*14
        with patch.object(setup.node_host, 'defaults', return_value=defaults), patch('builtins.input', side_effect=answers) as ask, contextlib.redirect_stdout(io.StringIO()):
            value = setup.prompt()
        for name in defaults:
            self.assertEqual(value['deployment'][name], defaults[name])
        prompts = '\n'.join(call.args[0] for call in ask.call_args_list)
        for shown in ('[11.77.0.4]', '[7384]', '[eth0.100]', '[11.77.0.128/25]'):
            self.assertIn(shown, prompts)

    def test_prompt_manual_changes_and_explicit_optional_clear(self):
        defaults = dict(interface='eth0', public4='11.77.0.4', public6='2606:4700::4', ssh_ports=[7384],
                        routers=['fe80::1'], sources=['11.77.0.2'], admins=['11.77.0.3'], ssh_networks=['11.77.0.128/25'])
        answers = [self.value['controller_key'], '11.77.0.5', '11.77.0.6', '11.77.0.7', '-', 'eth0.100', '2222 7384', '-', '-', '', '', '', '', '', '']
        with patch.object(setup.node_host, 'defaults', return_value=defaults), patch('builtins.input', side_effect=answers), contextlib.redirect_stdout(io.StringIO()):
            value = setup.prompt()['deployment']
        self.assertEqual(value['public4'], '11.77.0.7')
        self.assertEqual(value['public6'], '')
        self.assertEqual(value['routers'], [])
        self.assertEqual(value['ssh_networks'], [])
        self.assertEqual(value['ssh_ports'], [2222,7384])
        self.assertEqual(value['sources'], ['11.77.0.5'])
        self.assertEqual(value['admins'], ['11.77.0.6'])

    def test_failure_message_only_exposes_reviewed_validation(self):
        result = setup.failure_message(ValueError('a public node address is required'))
        self.assertIn('Не задан публичный адрес', result)
        self.assertIn('sshd', setup.failure_message(ValueError('Порты SSH должны совпадать с действующей конфигурацией sshd')))
        self.assertIn('noda.conf', setup.failure_message(ValueError('Firewall profile does not match installation mode')))
        self.assertIn('Нода уже установлена', setup.failure_message(ValueError('Нода уже установлена. Изменяйте настройки через основной бот')))
        self.assertIn('8443', setup.failure_message(ValueError('Необходимый порт уже занят: 8443')))
        self.assertNotIn('1234', setup.failure_message(ValueError('Необходимый порт уже занят: 1234')))
        for error in (ValueError('synthetic-sensitive-input'), RuntimeError('synthetic-sensitive-output')):
            self.assertNotIn('synthetic-sensitive', setup.failure_message(error))

    def test_forwarding_with_and_without_kernel_ipv6(self):
        for ipv6 in (False, True):
            with self.subTest(ipv6=ipv6), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                ipv4_path = root/'proc/net/ipv4/ip_forward'
                ipv6_path = root/'proc/net/ipv6/conf/all/forwarding'
                paths = [ipv4_path, ipv6_path] if ipv6 else [ipv4_path]
                for path in paths:
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text('1\n')
                def sysctl(args):
                    self.assertEqual(args[:3], ['sysctl', '-q', '-w'])
                    for value in args[3:]:
                        name, number = value.split('=')
                        target = root/'proc'/name.replace('.', '/')
                        self.assertTrue(target.exists())
                        target.write_text(number+'\n')
                with patch.object(setup, 'FORWARDING', root/'forwarding.conf'), patch.object(setup, 'command', side_effect=sysctl):
                    setup.disable_forwarding(root/'proc')
                self.assertTrue(all(path.read_text().strip() == '0' for path in paths))
                # The boot policy protects a later boot with IPv6 enabled too.
                self.assertIn('net.ipv6.conf.all.forwarding = 0', (root/'forwarding.conf').read_text())

    def test_forwarding_never_ignores_write_failure_or_enabled_readback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ipv4 = root/'net/ipv4/ip_forward'
            ipv4.parent.mkdir(parents=True)
            ipv4.write_text('1\n')
            with patch.object(setup, 'FORWARDING', root/'forwarding.conf'), patch.object(setup, 'command') as command:
                with self.assertRaisesRegex(ValueError, 'IP forwarding remains enabled'):
                    setup.disable_forwarding(root)
                command.side_effect = node_runtime.HostOperationError('sysctl', 1, b'Operation not permitted')
                with self.assertRaises(node_runtime.HostOperationError):
                    setup.disable_forwarding(root)
                ipv4.unlink()
                command.side_effect = None
                with self.assertRaises(FileNotFoundError):
                    setup.disable_forwarding(root)

    def test_command_diagnostics_discard_sensitive_output_and_arguments(self):
        marker = 'synthetic-sensitive-credential'
        result = SimpleNamespace(returncode=23, stdout=marker.encode(), stderr=b'TLS handshake timeout '+marker.encode())
        with patch.object(node_runtime.subprocess, 'run', return_value=result):
            with self.assertRaises(node_runtime.HostOperationError) as failed:
                node_runtime.command(['docker', 'pull', marker], data=marker.encode())
            error = failed.exception
            self.assertEqual(error.category, 'timeout')
            self.assertEqual(str(error), 'node host operation failed')
            self.assertNotIn(marker, repr(vars(error)))
            message = setup.failure_message(error)
            self.assertIn('docker', message)
            self.assertIn('23', message)
            self.assertNotIn(marker, message)
            self.assertIs(node_runtime.command(['docker', marker], required=False), result)

    def test_safe_error_categories(self):
        cases = [('sysctl', b'cannot stat /proc/sys/net/ipv6/conf/all/forwarding', 'missing_sysctl'),
                 ('docker', b'pull access denied', 'registry_auth'),
                 ('certbot', b'Some challenges have failed', 'acme_validation'),
                 ('docker', b'no space left on device', 'disk_full'),
                 ('nft', b'Operation not permitted', 'permission'),
                 ('docker', b'no such host', 'dns'),
                 ('openssl', b'certificate verify failed', 'tls'),
                 ('certbot', b'Address already in use', 'port_busy')]
        for program, stderr, category in cases:
            with self.subTest(category=category):
                error = node_runtime.HostOperationError(program, 1, stderr)
                self.assertEqual(error.category, category)
                self.assertNotIn('Неожиданный сбой', setup.failure_message(error))
        for error in [RuntimeError('synthetic-sensitive'), ValueError('synthetic-sensitive'),
                      socket.gaierror(-2, 'synthetic-sensitive'), TimeoutError('synthetic-sensitive'),
                      FileNotFoundError(2, 'synthetic-sensitive', '/synthetic-sensitive'),
                      subprocess.TimeoutExpired(['docker', 'synthetic-sensitive'], 30, output=b'synthetic-sensitive'),
                      node_runtime.HostOperationError('synthetic-sensitive', 1, b'synthetic-sensitive')]:
            self.assertNotIn('synthetic-sensitive', setup.failure_message(error))

    def test_cli_log_contains_stage_and_safe_reason_only(self):
        def fail():
            setup.progress('forwarding')
            raise node_runtime.HostOperationError('sysctl', 1, b'cannot stat synthetic-sensitive')
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp)/'log/setup.log'
            # Exercise real log creation as its owner, including unprivileged CI.
            reporter = setup.SetupLog(log)
            with patch.object(setup, 'SetupLog', return_value=reporter), patch.object(setup, 'main', side_effect=fail), \
                    patch.object(setup.os, 'geteuid', return_value=0), contextlib.redirect_stderr(io.StringIO()) as terminal:
                self.assertEqual(setup.run(), 1)
            for output in (terminal.getvalue(), log.read_text()):
                self.assertIn('[forwarding]', output)
                self.assertIn('параметр sysctl отсутствует', output)
                self.assertIn('код завершения 1', output)
                self.assertNotIn('synthetic-sensitive', output)
            self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(log.parent.stat().st_mode), 0o700)

    def test_failure_names_the_requested_operation(self):
        for argument, text in (('--access', 'Доступ к ноде не изменён.'), ('--upgrade-code', 'Обновление кода ноды не завершено.'),
                               ('--controller-key=/nonexistent/key.pub', 'Ключ управления не заменён.'), ('--config=/nonexistent/node.json', 'Установка ноды не завершена.')):
            with self.subTest(argument=argument), tempfile.TemporaryDirectory() as tmp, patch.object(setup, 'ROOT', Path(tmp)), \
                    patch.object(setup.install, 'ETC', Path(tmp)), patch.object(setup, 'SetupLog'), patch.object(setup.os, 'geteuid', return_value=0), \
                    patch.object(setup.os, 'umask'), patch.object(sys, 'argv', ['node_setup.py', argument]), patch.object(setup, 'terminal') as terminal, \
                    patch.object(setup, 'SetupLog', side_effect=lambda path: SimpleNamespace(write=terminal, close=lambda: None)):
                self.assertEqual(setup.run(), 1)
                self.assertIn(text, terminal.call_args.args[0])

    def test_log_rejects_symlinks_hardlinks_and_writable_parents(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root/'target'
            target.write_text('unchanged')
            link = root/'log'
            link.symlink_to(target)
            with self.assertRaises(ValueError): setup.SetupLog(link)
            link.unlink()
            os.link(target, link)
            with self.assertRaises(ValueError): setup.SetupLog(link)
            link.unlink()
            root.chmod(0o777)
            with self.assertRaises(ValueError): setup.SetupLog(link)
            root.chmod(0o700)
            directory = root/'redirected'
            directory.symlink_to(root)
            with self.assertRaises(ValueError): setup.SetupLog(directory/'setup.log')
            self.assertEqual(target.read_text(), 'unchanged')

    def test_log_works_under_group_writable_var_log(self):
        # Ubuntu, tmpfiles.d/00rsyslog.conf: z /var/log 0775 root syslog
        with tempfile.TemporaryDirectory() as tmp:
            var_log = Path(tmp)/'log'
            var_log.mkdir()
            var_log.chmod(0o775)
            path = var_log/'vpnbot-node/setup.log'
            for message in ('Первый запуск.', 'Повторный запуск.'):
                log = setup.SetupLog(path)
                with contextlib.redirect_stderr(io.StringIO()): log.write(message)
                log.close()
            self.assertIn('Первый запуск.', path.read_text())
            self.assertIn('Повторный запуск.', path.read_text())
            self.assertEqual(stat.S_IMODE(path.parent.stat().st_mode), 0o700)
            path.parent.chmod(0o770)
            with self.assertRaises(ValueError): setup.SetupLog(path)

    def test_log_write_failure_does_not_hide_original_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            log = setup.SetupLog(Path(tmp)/'setup.log')
            log.stream.close()
            with patch.object(log, 'stream') as stream, contextlib.redirect_stderr(io.StringIO()) as terminal:
                stream.write.side_effect = OSError(28, 'synthetic-sensitive')
                log.write('Безопасная причина отказа.')
                self.assertIn('Безопасная причина отказа.', terminal.getvalue())
                self.assertIn('Не удалось записать журнал', terminal.getvalue())
                self.assertNotIn('synthetic-sensitive', terminal.getvalue())

    def test_disconnected_terminal_keeps_file_diagnostics(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'setup.log'
            log = setup.SetupLog(path)
            with patch.object(setup.sys, 'stderr') as terminal:
                terminal.write.side_effect = BrokenPipeError()
                log.write('Безопасная причина отказа.')
            log.close()
            self.assertIn('Безопасная причина отказа.', path.read_text())

    def test_preflight_rejects_wrong_interface_address_ports_and_ssh_source(self):
        value = setup.enrollment(self.value)
        def command(args, **kwargs):
            if args[0] == 'ip':
                body = json.dumps([{'addr_info':[{'local':address} for address in (HOST['public4'],HOST['public6'])]}]).encode()
            elif args[0] == 'sshd': body = b'port 22\n'
            elif args[-1] == 'sport = :22': body = b'LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n'
            else: body = b''
            return SimpleNamespace(stdout=body, returncode=0)
        with tempfile.TemporaryDirectory() as tmp, patch.object(setup, 'ROOT', Path(tmp)), \
                patch.object(setup, 'command', side_effect=command), patch.dict(setup.os.environ, {'SSH_CONNECTION':'11.77.0.3 12345 11.77.0.4 22'}), \
                patch.object(setup, 'docker_firewall_disabled') as docker:
            setup.preflight(value)
            docker.assert_called_once_with()
            for field, changed in [('public4','11.77.0.200'), ('ssh_ports',[2222]), ('admins',['11.77.0.200'])]:
                bad = copy.deepcopy(value); bad['deployment'][field] = changed
                with self.subTest(field=field), self.assertRaises(ValueError): setup.preflight(bad)
            with patch.object(setup, 'command', side_effect=lambda args, **kw: SimpleNamespace(stdout=b'[]', returncode=0) if args[0]=='ip' else command(args, **kw)), self.assertRaises(ValueError):
                setup.preflight(value)

    def test_no_remote_uid_command_or_private_key(self):
        for field, value in [('uid', 0), ('command', 'id'), ('private_key', 'fixture')]:
            change = copy.deepcopy(self.value)
            change['deployment'][field] = value
            with self.assertRaises(ValueError):
                setup.enrollment(change)
        change = self.value | {'controller_key': '-----BEGIN OPENSSH PRIVATE KEY-----'}
        with self.assertRaises(ValueError):
            setup.enrollment(change)

    def test_missing_selected_family_rejected(self):
        change = copy.deepcopy(self.value)
        change['deployment']['public6'] = ''
        change['options'] = change['options'] | {'connect_family': 6}
        with self.assertRaises(ValueError):
            setup.enrollment(change)

    def large_asn(self):
        self.value['deployment']['ssh_networks'] = [f'11.{n//256}.{n%256}.0/24' for n in range(6000)]
        return self.value

    def test_public_enrollment_file_accepts_large_asn(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'public.json'
            path.write_text(json.dumps(self.large_asn()))
            public = dict(ssh_user='fixture', host_fingerprint='fixture', host_key=self.value['controller_key'])
            with patch.object(sys, 'argv', ['node_setup.py', '--config', str(path)]), \
                    patch.object(setup.os, 'geteuid', return_value=0), \
                    patch.object(setup, 'setup', return_value=public) as install, contextlib.redirect_stdout(io.StringIO()):
                setup.main()
            self.assertEqual(len(install.call_args.args[0]['deployment']['ssh_networks']), 6000)

    def test_large_asn_is_persisted_before_release_fetch(self):
        class ManifestReached(Exception): pass
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            account = SimpleNamespace(pw_uid=59999, pw_gid=59999)
            with patch.object(setup, 'ROOT', root/'state'), patch.object(setup.install, 'ETC', root), \
                    patch.object(setup, 'preflight'), patch.object(setup.install, 'accounts', return_value=account), \
                    patch.object(setup, 'prepare_docker', return_value=False), patch.object(setup, 'disable_forwarding'), \
                    patch.object(setup.pwd, 'getpwnam', side_effect=lambda name: SimpleNamespace(pw_uid=59998 if name == setup.install.COVER else 59997)), \
                    patch.object(setup.install, 'install_code'), \
                    patch.object(setup.image_bundle, 'read', side_effect=ManifestReached):
                with self.assertRaises(ManifestReached):
                    setup.setup(self.large_asn(), root, bundle=root/'bundle.json')
            self.assertEqual(len(json.loads((root/'deployment.json').read_bytes())['ssh_networks']), 6000)

    def test_final_firewall_failure_rolls_back_installation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            account = SimpleNamespace(pw_uid=59999, pw_gid=59999)
            calls = []
            def command(args, **kwargs):
                calls.append(args)
                return SimpleNamespace(stdout=b'', returncode=1 if args[:3] == ['nft', 'list', 'table'] else 0)
            with patch.object(setup, 'ROOT', root), patch.object(setup.install, 'ETC', root), \
                    patch.object(setup, 'preflight'), patch.object(setup.install, 'accounts', return_value=account), \
                    patch.object(setup, 'prepare_docker', return_value=False), patch.object(setup, 'disable_forwarding'), \
                    patch.object(setup.pwd, 'getpwnam', side_effect=lambda name: SimpleNamespace(pw_uid=59998 if name == setup.install.COVER else 59997)), \
                    patch.object(setup.install, 'install_code'), patch.object(setup.install, 'install_ssh', return_value={'fixture': 'authorization'}), \
                    patch.object(setup.install, 'restore_ssh') as restore, \
                    patch.object(setup.image_bundle, 'read', return_value={'images': {'xr': 'fixture'}}), \
                    patch.object(setup, 'command', side_effect=command), patch.object(setup.nft_host_setup, 'configure'), \
                    patch.object(setup, 'Runtime') as runtime, patch.object(setup.state, 'Store') as store, \
                    patch.object(setup, 'drop_stale_docker_rules'), \
                    patch.object(setup, 'verify_firewall', side_effect=ValueError('nftables service is not active and enabled')):
                store.return_value.current.return_value = None
                store.return_value.root = root
                store.return_value.activate.side_effect = lambda generation: (root/'current.json').write_text('fixture')
                backend = runtime.return_value
                backend.identity.return_value = {}
                backend.routed_host.return_value = setup.config.deployment(HOST)
                backend.guard = root/'guard.nft'
                with self.assertRaisesRegex(ValueError, 'nftables service'):
                    setup.setup(self.value, root, bundle=root/'bundle.json')
                backend.stop.assert_called_once_with()
                restore.assert_called_once_with({'fixture': 'authorization'})
                self.assertFalse((root/'current.json').exists())
                self.assertFalse(backend.guard.exists())
                self.assertTrue(any(args[:3] == ['systemctl', 'disable', '--now'] for args in calls))

    def test_repeat_setup_never_restarts_docker_of_installed_node(self):
        class Store:
            def __init__(self, root): self.root = root
            def current(self): return 'a'*32
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with patch.object(setup, 'ROOT', root), patch.object(setup.state, 'Store', Store), \
                    patch.object(setup, 'preflight'), patch.object(setup, 'prepare_docker') as docker, \
                    patch.object(setup, 'disable_forwarding') as forwarding:
                with self.assertRaisesRegex(ValueError, 'уже установлена'):
                    setup.setup(self.value, root, bundle=root/'bundle.json')
                docker.assert_not_called()
                forwarding.assert_not_called()

    def access_fixture(self, root):
        host = setup.config.deployment(HOST | {'admins': HOST['sources']+['11.77.0.6']})
        (root/'deployment.json').write_bytes(setup.state.encode(host, setup.state.MAX_DEPLOYMENT_BYTES))
        (root/'controller.pub').write_text('restrict,from="'+','.join(host['sources'])+'" '+self.value['controller_key']+'\n')
        for name in ('deployment.json', 'controller.pub'): (root/name).chmod(0o600)
        class Store:
            pending_value, job, installed = None, {}, 'a'*32
            def __init__(self, path): pass
            def current(self): return self.installed
            def pending(self): return self.pending_value
            def read(self, name): return self.job if name == 'job.json' else None
        return host, Store

    @contextlib.contextmanager
    def access_run(self, root, store, answers, ports=(22,), session='', listening=None, **failure):
        settings = ''.join(f'port {port}\n' for port in ports).encode()
        bound = {f'sport = :{port}' for port in (ports if listening is None else listening)}
        reply = lambda args, **kw: SimpleNamespace(stdout=settings if args[0] == 'sshd' else b'LISTEN\n' if args[-1] in bound else b'', returncode=0)
        with patch.object(setup, 'ROOT', root), patch.object(setup.install, 'ETC', root), patch.object(setup.state, 'Store', store), \
                patch.object(setup, 'command', side_effect=reply), \
                patch.object(setup.node_host, 'ssh_ports', return_value=sorted(ports)), patch('builtins.input', side_effect=answers) as asked, \
                patch.dict(setup.os.environ, {'SSH_CONNECTION': session}), patch.object(setup, 'Runtime') as runtime, \
                patch.object(setup.nft_host_setup, 'configure', side_effect=failure.get('configure')) as profile, \
                patch.object(setup.install, 'install_ssh', return_value={'before': 'ssh'}, side_effect=failure.get('ssh')) as ssh_access, \
                patch.object(setup.install, 'restore_ssh') as restore, \
                patch.object(setup, 'verify_firewall', side_effect=failure.get('verify')) as verify, contextlib.redirect_stdout(io.StringIO()):
            yield SimpleNamespace(asked=asked, runtime=runtime, profile=profile, ssh=ssh_access, restore=restore, verify=verify)

    def test_access_changes_only_who_may_reach_the_installed_node(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); before, store = self.access_fixture(root)
            # The bot moved: its previous address leaves the VPN and the SSH lists together.
            with self.access_run(root, store, ['11.77.0.5', '', ''], (22, 7384), '11.77.0.6 5000 11.77.0.4 22') as run:
                host = setup.change_access()
            saved = setup.state.decode((root/'deployment.json').read_bytes())
            self.assertEqual(saved, before | {'sources': ['11.77.0.5'], 'admins': ['11.77.0.6'], 'ssh_ports': [22, 7384]})
            self.assertEqual(host, saved)
            self.assertIn('[11.77.0.6]', run.asked.call_args_list[1].args[0], 'the withdrawn bot address is not offered as an administrator')
            self.assertEqual([c.args[1] for c in run.runtime.call_args_list], [saved, saved])
            run.runtime.return_value.load_firewall.assert_called_once_with()
            run.profile.assert_called_once_with(host=saved, mode='node')
            run.ssh.assert_called_once_with(self.value['controller_key'], ['11.77.0.5'])
            run.verify.assert_called_once_with(run.runtime.return_value)
            run.restore.assert_not_called()
            # Enter three times keeps everything.
            with self.access_run(root, store, ['', '', ''], (22, 7384)) as run:
                self.assertEqual(setup.change_access(), saved)

    def test_access_is_refused_before_any_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); before, store = self.access_fixture(root); saved = (root/'deployment.json').read_bytes()
            cases = [(['11.77.0.5', '11.77.0.7', ''], {'session': '11.77.0.6 5000 11.77.0.4 22'}, {}, 'Текущий адрес администратора'),
                     (['192.168.0.5', '', ''], {}, {}, 'публичные IPv4/IPv6-адреса'), (['bot.example.org', '', ''], {}, {}, 'публичные IPv4/IPv6-адреса'),
                     (['11.77.0.5/24', '', ''], {}, {}, 'публичные IPv4/IPv6-адреса'), (['', '', '11.77.0.7'], {}, {}, 'link-local'),
                     # sshd_config already names the new port, the running sshd still serves the old one.
                     (['', '', ''], {'ports': (2222,), 'listening': (22,)}, {}, 'ещё не слушает порт'),
                     (['', '', ''], {'ports': (22, 2222), 'listening': (22,)}, {}, 'ещё не слушает порт'),
                     (['', '', ''], {}, {'pending_value': {'before': 'b'}}, 'изменение ещё не завершено'),
                     (['', '', ''], {}, {'job': {'state': 'running'}}, 'изменение ещё не завершено'),
                     (['', '', ''], {}, {'installed': None}, 'Нода не установлена')]
            for answers, options, state, message in cases:
                with self.subTest(answers=answers, state=state), self.access_run(root, type('S', (store,), state), answers, **options) as run:
                    with self.assertRaises(ValueError) as error:
                        setup.change_access()
                    self.assertIn(message, setup.failure_message(error.exception))
                    self.assertNotIn('bot.example.org', setup.failure_message(error.exception))
                    self.assertEqual((root/'deployment.json').read_bytes(), saved)
                    for call in (run.runtime, run.profile, run.ssh): call.assert_not_called()

    def test_failed_access_change_returns_the_previous_access(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp); before, store = self.access_fixture(root); saved = (root/'deployment.json').read_bytes()
            for failure, restored in (({'configure': ValueError('profile')}, 0), ({'ssh': ValueError('policy')}, 0), ({'verify': ValueError('nftables')}, 1)):
                with self.subTest(failure=failure), self.access_run(root, store, ['11.77.0.5', '', ''], **failure) as run:
                    with self.assertRaisesRegex(ValueError, str(next(iter(failure.values())))):
                        setup.change_access()
                    self.assertEqual((root/'deployment.json').read_bytes(), saved)
                    self.assertEqual(run.runtime.call_args.args[1], before, 'the node guard is rebuilt from the previous lists')
                    self.assertEqual(run.runtime.return_value.load_firewall.call_count, 2)
                    self.assertEqual(run.restore.call_count, restored)

    def test_upgrade_code_only_on_settled_installed_node(self):
        class Store:
            current_value, pending_value, job = 'a'*32, None, {}
            def __init__(self, root): pass
            def current(self): return self.current_value
            def pending(self): return self.pending_value
            def read(self, name): return self.job if name == 'job.json' else None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'deployment.json').write_bytes(setup.state.encode(HOST, setup.state.MAX_DEPLOYMENT_BYTES))
            with patch.object(setup, 'ROOT', root), patch.object(setup.state, 'Store', Store), \
                    patch.object(setup.install, 'ETC', root), patch.object(setup, 'Runtime') as runtime, \
                    patch.object(setup.nft_host_setup, 'configure') as firewall, \
                    patch.object(setup, 'verify_firewall') as health, \
                    patch.object(setup, 'docker_firewall_disabled') as docker, \
                    patch.object(setup, 'disable_forwarding') as forwarding, \
                    patch.object(setup.install, 'install_code') as install_code:
                setup.upgrade_code(root/'src')
                install_code.assert_called_once_with(root/'src')
                # The new code's guard is loaded at once, not at the next restart.
                runtime.return_value.load_firewall.assert_called_once_with()
                firewall.assert_called_once_with(host=setup.config.deployment(HOST), mode='node')
                health.assert_called_once_with(runtime.return_value)
                docker.assert_called_once_with()
                forwarding.assert_called_once_with()
                # A rejected preflight must retain the verified identity of unchanged code.
                (root/'code.json').write_text('{"source":"unchanged"}')
                with patch.object(setup, 'docker_firewall_disabled', side_effect=ValueError('preflight')):
                    with self.assertRaisesRegex(ValueError, 'preflight'):
                        setup.upgrade_code(root/'src')
                self.assertTrue((root/'code.json').is_file())

                # Docker managing the firewall stops the upgrade before any change.
                docker.side_effect = ValueError('Docker firewall management is enabled')
                install_code.reset_mock()
                with self.assertRaisesRegex(ValueError, 'Docker firewall'):
                    setup.upgrade_code(root/'src')
                install_code.assert_not_called()
                docker.side_effect = None
                self.assertEqual(runtime.call_args.args[1]['sources'], HOST['sources'])
                for field, value in (('current_value', None), ('pending_value', {'before': 'b'*32}), ('job', {'state': 'running'})):
                    with self.subTest(blocked=field), patch.object(Store, field, value):
                        install_code.reset_mock(); runtime.reset_mock(); firewall.reset_mock()
                        with self.assertRaises(ValueError):
                            setup.upgrade_code(root/'src')
                        install_code.assert_not_called()
                        runtime.return_value.load_firewall.assert_not_called()
                        firewall.assert_not_called()
                # The bot's full update owns its running code-phase job only.
                (root/'code.json').write_text('{}')
                owned = {'id': 'e'*32, 'state': 'running', 'phase': 'code'}
                with patch.object(Store, 'job', owned):
                    install_code.reset_mock()
                    setup.upgrade_code(root/'src', 'e'*32)
                    install_code.assert_called_once_with(root/'src')
                    # Audit 26.11.2026 (C11): the previous commit no longer describes the
                    # changed files; the full update records the new one only on success.
                    self.assertFalse((root/'code.json').exists())
                    for job_id in ('f'*32,):
                        with self.subTest(job=job_id), self.assertRaises(ValueError):
                            setup.upgrade_code(root/'src', job_id)
                with patch.object(Store, 'job', owned | {'phase': 'images'}), self.assertRaises(ValueError):
                    setup.upgrade_code(root/'src', 'e'*32)
                with self.assertRaises(ValueError):
                    setup.upgrade_code(root/'src', 'e'*32)  # no job at all
                # A manual upgrade drops the commit recorded by the bot.
                setup.upgrade_code(root/'src')
                self.assertFalse((root/'code.json').exists())
                # A short poll/watch lock delays the button's code phase only;
                # a manual run still reports the busy node at once.
                import fcntl, os, threading
                holder = os.open(root/'lock', os.O_RDWR)
                fcntl.flock(holder, fcntl.LOCK_EX)
                with self.assertRaises(BlockingIOError):
                    setup.upgrade_code(root/'src')
                release = threading.Timer(.8, lambda: fcntl.flock(holder, fcntl.LOCK_UN))
                release.start()
                with patch.object(Store, 'job', owned):
                    install_code.reset_mock()
                    setup.upgrade_code(root/'src', 'e'*32)
                    install_code.assert_called_once_with(root/'src')
                release.join()
                os.close(holder)


if __name__ == '__main__':
    unittest.main()
