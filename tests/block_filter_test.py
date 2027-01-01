"""Список блокировки отдельных протоколов: фильтр в контейнере xr и переход служб на него."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
BLOCK = {'type': 'field', 'outboundTag': 'block', 'domain': ['domain:blocked.test', 'ext:ads.dat:ads'], 'ip': ['203.0.113.0/24']}


def load(name):
    sys.path.insert(0, str(ROOT / 'scripts'))
    spec = importlib.util.spec_from_file_location(name, ROOT / f'scripts/{name}.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@unittest.skipUnless(shutil.which('jq'), 'jq is required')
class BlockFilterTest(unittest.TestCase):
    """Функции block_filter.sh исполняет настоящая оболочка; ядро и su подменены."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.dir = Path(temporary.name)
        (self.dir / 'run').mkdir()
        (self.dir / 'geodata').mkdir()
        (self.dir / 'geodata/ads.dat').write_text('1')
        self.ready = self.dir / 'run/active'
        self.config = self.dir / 'run/block-filter.json'

    def rules(self, *rules):
        (self.dir / 'xray.json').write_text(json.dumps({'routing': {'rules': rules}}))

    def shell(self, body, **env):
        stubs = ('BLOCK_FILTER_TEST=1; . "$SCRIPT"\n'
                 'su() { case "$FAIL:$4" in dat:*-test*) ! grep -q ext: "$NEW" ;; all:*-test*) return 1 ;; esac; }\n'
                 'core() { su -s /bin/sh -c "run $1" nobody; }\n'
                 'sleep() { :; }\nlistening() { [ -e "$D/listening" ]; }\nPID=""\nDATS=$(stat -c "%n %Y %s" "$GEODATA"/*.dat)\n')
        result = subprocess.run(['sh', '-c', stubs + body], capture_output=True, text=True, timeout=20, env=dict(
            os.environ, SCRIPT=str(ROOT / 'scripts/block_filter.sh'), BLOCK_LIB=str(ROOT / 'scripts/block_rules.sh'), D=str(self.dir),
            XRAY_CONFIG=str(self.dir / 'xray.json'), GEODATA=str(self.dir / 'geodata'), BLOCK_RUN=str(self.dir / 'run'),
            BLOCK_READY=str(self.ready), VPNBOT_HOST_ADDRS='198.51.100.7 2001:db8::7', FAIL='') | env)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout, result.stderr

    def built(self, **env):
        _, err = self.shell('block_changed; apply', **env)
        return (json.loads(self.config.read_text()) if self.config.exists() else None), err

    def test_rules_of_the_main_core_apply_only_to_separate_protocols(self):
        self.rules({'type': 'field', 'outboundTag': 'direct', 'domain': ['full:ok.blocked.test']}, BLOCK,
                   {'type': 'field', 'outboundTag': 'block', 'user': ['one'], 'ip': ['0.0.0.0/0']})
        conf, _ = self.built()
        clients = ['10.10.0.17', '10.10.0.6', '10.10.0.22', '10.10.0.23', '10.10.0.24', '10.10.0.25']
        self.assertEqual([(rule.get('domain'), rule.get('ip'), rule.get('source'), rule['outboundTag']) for rule in conf['routing']['rules']], [
            (None, None, None, 'dns'),
            (['full:ok.blocked.test'], None, clients, 'pass'),
            (BLOCK['domain'], BLOCK['ip'], clients, 'block'),
            # Условие по адресу: без него имя сразу подошло бы сюда, минуя запреты по IP.
            (None, ['0.0.0.0/0'], clients, 'pass')])
        self.assertEqual(conf['routing']['domainStrategy'], 'IPIfNonMatch')
        self.assertEqual(conf['outbounds'][0]['protocol'], 'blackhole', 'чужим адресам выхода нет')
        denied = next(out for out in conf['outbounds'] if out['tag'] == 'pass')['settings']['finalRules']
        self.assertEqual([rule['action'] for rule in denied], ['block'])
        for net in ('10.0.0.0/8', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12', '192.168.0.0/16', '::/0', '198.51.100.7', '2001:db8::7'):
            self.assertIn(net, denied[0]['ip'])
        self.assertEqual((conf['inbounds'][0]['listen'], conf['api']['listen']), ('10.10.0.9', '127.0.0.1:1083'))

    def test_unreadable_dat_entry_keeps_the_rest_of_the_list(self):
        self.rules(BLOCK)
        conf, err = self.built(FAIL='dat')
        self.assertEqual(conf['routing']['rules'][1]['domain'], ['domain:blocked.test'])
        self.assertIn('.dat entries: true', err)

    def test_rejected_list_keeps_the_running_filter_and_its_rules(self):
        self.rules(BLOCK)
        self.config.write_text('{"old": 1}')
        self.ready.write_text('')
        self.shell('running() { true; }\nblock_changed; apply', FAIL='all')
        self.assertEqual((self.config.read_text(), self.ready.exists()), ('{"old": 1}', True))
        self.shell('block_changed; apply', FAIL='all')
        self.assertEqual((self.config.exists(), self.ready.exists()), (False, False), 'без работающего фильтра службы выходят сами')

    def test_new_rules_replace_the_old_ones_without_a_restart(self):
        self.rules(BLOCK)
        script = ('exec 3>&1; running() { true; }\nstop() { echo stop; }\nCORE=core_api\n'
                  'core_api() { echo "$1 $2" >&3; return $RC; }\nblock_changed; apply')
        self.assertEqual(self.shell(script, RC='0')[0].splitlines(), ['api adrules'])
        self.assertEqual(self.shell(script, RC='1')[0].splitlines(), ['api adrules', 'stop'], 'ядро не приняло замену — перезапуск')
        # Прочитанный .dat ядро само не перечитывает (проверено на 26.12.31): только перезапуск.
        self.assertEqual(self.shell(script + '; echo 22 > "$GEODATA/ads.dat"; block_changed; apply', RC='0')[0].splitlines(), ['api adrules', 'stop'])

    def test_empty_list_removes_the_mark_first(self):
        self.rules({'type': 'field', 'outboundTag': 'warp', 'domain': ['domain:warp.test']})
        self.config.write_text('{}')
        self.ready.write_text('')
        self.shell('running() { true; }\nstop() { echo stop; }\nblock_changed; apply')
        self.assertEqual((self.config.exists(), self.ready.exists()), (False, False))

    def test_mark_appears_only_after_the_port_is_open_and_survives_a_crash(self):
        self.rules(BLOCK)
        # Тики main: ядро не открыло порт; открыло; упало и не поднялось.
        out, _ = self.shell('pkill() { :; }\nln() { :; }\nN=0\n'
                            'start() { [ "$N" = 1 ] && { PID=$$; return 0; }; return 1; }\n'
                            'sleep() { N=$((N + 1)); [ -e "$READY" ] && echo mark || echo none; [ "$N" -lt 3 ] || exit 0; [ "$N" -lt 2 ] || PID=""; }\nmain')
        self.assertEqual(out.split(), ['none', 'mark', 'mark'], 'отметка при падении остаётся: запрет не снимается')

    def test_process_name_does_not_match_the_main_core(self):
        # Бот останавливает основное ядро через pkill xray и ищет его по «xray run».
        out, _ = self.shell('echo "$CORE run $CONFIG"')
        self.assertNotIn('xray', out.replace(str(self.dir), ''))


class ServicesUseTheFilterTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.mark = Path(temporary.name) / 'active'
        self.dir = Path(temporary.name)

    def singbox(self, protocol='anytls', final='direct'):
        service = load('protocol_service')
        supervisor = service.Supervisor(self.dir / 'state', binary='/bin/true')
        supervisor.protocol = protocol
        config = {'outbounds': [{'type': 'direct', 'tag': 'direct'}, {'type': 'socks', 'tag': 'warp'}], 'route': {'final': final, 'rules': [
            {'action': 'sniff'}, {'ip_is_private': True, 'action': 'reject'}, {'action': 'resolve'}, {'ip_is_private': True, 'action': 'reject'}]}}
        supervisor.use_block_filter(config)
        return config

    def test_singbox_sends_names_to_the_filter_and_keeps_its_own_guards(self):
        config = self.singbox()
        self.assertEqual(config['route']['final'], 'filter')
        self.assertEqual(config['outbounds'][-1], {'type': 'socks', 'tag': 'filter', 'server': '10.10.0.9', 'server_port': 1082})
        self.assertEqual(config['route']['rules'][2], {'network': 'tcp', 'domain_regex': ['.'], 'outbound': 'filter'}, 'имя уходит до разрешения адреса')
        self.assertEqual([rule.get('action') for rule in config['route']['rules']], ['sniff', 'reject', None, 'resolve', 'reject'])

    def test_egress_through_warp_is_not_changed(self):
        config = self.singbox(final='warp')
        self.assertEqual((config['route']['final'], len(config['outbounds']), len(config['route']['rules'])), ('warp', 2, 4))

    def test_mieru_goes_through_the_filter_only_with_direct_egress(self):
        service = load('protocol_service')
        supervisor = service.Supervisor(self.dir / 'state', binary='/bin/true')
        supervisor.protocol = 'mieru'
        reject = {'ipRanges': ['10.0.0.0/8'], 'action': 'REJECT'}
        config = {'egress': {'proxies': [], 'rules': [reject]}}
        supervisor.use_block_filter(config)
        self.assertEqual(config['egress']['rules'], [reject, {'ipRanges': ['*'], 'domainNames': ['*'], 'action': 'PROXY', 'proxyNames': ['filter']}])
        self.assertEqual(config['egress']['proxies'], [{'name': 'filter', 'protocol': 'SOCKS5_PROXY_PROTOCOL', 'host': '10.10.0.9', 'port': 1082}])
        warp = {'egress': {'proxies': [{'name': 'warp'}], 'rules': [{'action': 'PROXY', 'proxyNames': ['warp']}]}}
        supervisor.use_block_filter(warp)
        self.assertEqual(len(warp['egress']['proxies']), 1)

    def test_hysteria_uses_the_filter_unless_it_has_its_own_outbounds(self):
        service = load('hysteria_service')
        supervisor = service.Supervisor(self.dir / 'config.yaml', self.dir / 'users.json', self.dir / 'runtime')
        with patch.object(service, 'BLOCK_ACTIVE', self.mark):
            self.assertNotIn('outbounds', supervisor.native_config({'acl': {}}))
            self.mark.write_text('')
            self.assertEqual(supervisor.native_config({'acl': {}})['outbounds'], [{'name': 'filter', 'type': 'socks5', 'socks5': {'addr': '10.10.0.9:1082'}}])
            own = [{'name': 'own', 'type': 'direct'}]
            self.assertEqual(supervisor.native_config({'outbounds': own})['outbounds'], own)

    @unittest.skipUnless(shutil.which('jq'), 'jq is required')
    def test_shadowsocks_picks_its_egress_at_start(self):
        text = (ROOT / 'scripts/service_daemon.sh').read_text()
        body = text[text.index('        config=/config.json\n'):text.index('        exec "$executable" -v -c "$config";;')]
        config = self.dir / 'config.json'
        body = body.replace('/block/active', str(self.mark)).replace('/config.json', str(config), 1).replace("' /config.json", f"' {config}")
        directory = self.dir / 'state'
        directory.mkdir()
        run = lambda: subprocess.run(['sh', '-euc', f'directory={directory}\n{body}cat "$config"'], capture_output=True, text=True, check=True).stdout
        config.write_text('{"server_port": 8388}')
        self.assertEqual((json.loads(run()), (directory / 'filter').exists()), ({'server_port': 8388}, False))
        self.mark.write_text('10.10.0.9:1082\n')
        self.assertEqual((json.loads(run())['outbound_proxy'], (directory / 'filter').exists()), ('socks5://' + self.mark.read_text().strip(), True))
        config.write_text('{"outbound_proxy": "socks5://wp:1080"}')
        self.assertEqual(json.loads(run())['outbound_proxy'], 'socks5://wp:1080', 'при выходе через WARP список применяет его прокси')
        supervisor = (ROOT / 'scripts/service_supervisor.sh').read_text()
        check = supervisor[supervisor.index('filter_changed() {'):]
        check = check[:check.index('\n}\n') + 3].replace('/block/active', str(self.mark))
        service = self.dir / 'ssserver'
        directory.rename(service)
        changed = lambda path: subprocess.run(['sh', '-c', f'DIR={path}\n{check}filter_changed']).returncode == 0
        self.assertFalse(changed(service))
        self.mark.unlink()
        self.assertTrue(changed(service), 'список опустел — выход меняется')
        other = self.dir / 'sslocal'
        service.rename(other)
        self.assertFalse(changed(other), 'остальных служб это не касается')


if __name__ == '__main__':
    unittest.main()
