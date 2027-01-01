import base64
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]


class WarpServiceTest(unittest.TestCase):
    def test_proc_udp_range_is_read_by_production_shell(self):
        source = (ROOT / 'scripts/start_wp.sh').read_text()
        guard = source[source.index('udp_range=$('):source.index('cat > /run/warp-socks.json')]
        expected = ':'.join(Path('/proc/sys/net/ipv4/ip_local_port_range').read_text().split())
        for shell in ('sh', 'bash'):
            with self.subTest(shell=shell):
                result = subprocess.run([shell, '-c', 'set -e\n' + guard],
                                        env=dict(os.environ, SOCKS_UDP_PORTS=expected), capture_output=True)
                self.assertEqual(result.returncode, 0, result.stderr.decode())

    fixture_key = base64.b64encode(b'F'*32).decode()
    profile = (f'[Interface]\nPrivateKey = {fixture_key}\nAddress = 192.0.2.2/32\n[Peer]\n'
               f'PublicKey = {fixture_key}\nEndpoint = engage.example.test:2408\nAllowedIPs = 0.0.0.0/0\n')

    def run_fixup_up(self, tmp, answering_port, selected=None, profile=None, fault='', account=False):
        """Execute the production helper with controlled wgcf, interface and route state."""
        root = Path(tmp)
        pac = root / 'pac.json'
        pac.write_text(json.dumps({'warp_port': selected} if selected else {}))
        conf = root / 'wgcf-profile.conf'
        if profile != 'absent':
            conf.write_text(self.profile if profile is None else profile)
            conf.chmod(0o600)
        if account:
            (root / 'wgcf-account.toml').write_text('original')
        generated = self.profile
        if fault == 'different':
            generated = generated.replace(self.fixture_key, base64.b64encode(b'D'*32).decode(), 1)
        (root / 'generated').write_text(generated)
        bin_dir = root / 'bin'
        bin_dir.mkdir()
        stubs = {
            'wg': r"""[ -e "$T/interface" ] || exit 1
case "$3" in
  fwmark) if [ "$FAIL" = mark ]; then echo off; else echo 0xca6c; fi ;;
  latest-handshakes)
    if [ "$FAIL" = stale ]; then echo "peer 1"
    elif grep -q ":$ANSWER$" "$T/interface"; then echo "peer $(($(date +%s) + 1))"
    else echo "peer 0"; fi ;;
esac""",
            'ip': r"""case "$*" in
  '-4 -o addr show dev wgcf-profile scope global') [ "$FAIL" != address ] && echo '1: wgcf-profile inet 192.0.2.2/32 scope global wgcf-profile' ;;
  '-4 route show table 0xca6c default dev wgcf-profile') [ "$FAIL" != table ] && echo 'default dev wgcf-profile scope link' ;;
  '-4 route get 1.1.1.1') if [ "$FAIL" = policy ]; then echo '1.1.1.1 via 10.0.0.1 dev eth0'; else echo '1.1.1.1 dev wgcf-profile src 192.0.2.2'; fi ;;
esac""",
            'wg-quick': r"""echo "$1 $(sed -n "s/^Endpoint = //p" "$2")" >> "$T/log"
if [ "$1" = up ]; then
    cp "$2" "$T/interface"
    if [ "$FAIL" = race ]; then echo concurrent >"$WGCF_CONF"; fi
else rm -f "$T/interface"; fi""",
            'wgcf': r"""echo "$1" >>"$T/log"
[ "$1" = generate ] && [ "$2" = --config ] && [ "$3" = "$T/wgcf-account.toml" ] && [ "$4" = --profile ] || exit 1
case "$FAIL" in
    generator) exit 2 ;;
    incomplete) sed '/^Address/d' "$T/generated" > "$5" ;;
    *) cp "$T/generated" "$5" ;;
esac""",
            'sleep': 'exit 0',
        }
        for name, body in stubs.items():
            (bin_dir / name).write_text('#!/bin/sh\n' + body + '\n')
            (bin_dir / name).chmod(0o755)
        (root / 'log').touch()
        self.env = dict(os.environ, T=tmp, ANSWER=answering_port, WGCF_CONF=str(conf), FAIL=fault,
                        WARP_PAC=str(pac), PATH=f"{bin_dir}:{os.environ['PATH']}")
        result = subprocess.run(['sh', str(ROOT/'scripts/warp_fixup.sh'), 'up'], env=self.env, capture_output=True)
        ups = [line for line in (root / 'log').read_text().splitlines() if line.startswith('up ')]
        self.assertFalse(list(root.glob('.wgcf.*')))
        return result, conf, ups

    def test_repair_requires_matching_account_and_keeps_selected_port(self):
        for missing in ('Address', 'AllowedIPs', 'both', 'absent', 'empty', 'v6'):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as tmp:
                original = self.profile.replace('2408', '1701')
                if missing == 'v6':
                    original = original.replace('192.0.2.2/32', '2001:db8::2/128').replace('0.0.0.0/0', '::/0')
                elif missing in ('empty', 'absent'):
                    original = 'absent' if missing == 'absent' else ''
                else:
                    fields = ('Address', 'AllowedIPs') if missing == 'both' else (missing,)
                    original = ''.join(line for line in original.splitlines(True) if not line.startswith(fields))
                port = '2408' if missing in ('empty','absent') else '1701'
                result, conf, ups = self.run_fixup_up(tmp, port, profile=original, account=True)
                self.assertEqual((result.returncode, ups), (0, ['up engage.example.test:' + port]))
                self.assertEqual((Path(tmp)/'wgcf-account.toml').read_text(), 'original')
                self.assertIn('Address = 192.0.2.2/32', conf.read_text())
                self.assertIn('AllowedIPs = 0.0.0.0/0', conf.read_text())
                self.assertEqual(conf.stat().st_mode & 0o777, 0o600)
                self.assertEqual((Path(tmp)/'log').read_text().splitlines()[0], 'generate')

    def test_bad_or_unavailable_replacement_preserves_original(self):
        original = self.profile.replace('Address = 192.0.2.2/32', '')
        for fault in ('no-account','generator','different','incomplete','offline','race'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                result, conf, ups = self.run_fixup_up(tmp, 'none' if fault=='offline' else '2408', 2408,
                                                       original, fault, fault!='no-account')
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(conf.read_text(), 'concurrent\n' if fault=='race' else original)
                self.assertFalse((Path(tmp)/'interface').exists())
                self.assertNotIn('register', (Path(tmp)/'log').read_text())
                if fault not in ('offline','race'):
                    self.assertFalse(ups)

    def test_reject_invalid_manual_profile_before_bringup(self):
        for original in (self.profile.replace(self.fixture_key, 'invalid'),
                         self.profile.replace('0.0.0.0/0', '10.0.0.0/8'),
                         self.profile.replace('192.0.2.2/32','999.0.0.1/32'),
                         self.profile.replace('192.0.2.2/32','192.0.2.2/33'),
                         self.profile.replace('2408','65536'), self.profile + 'SaveConfig = true\n',
                         self.profile.replace('[Peer]', 'PostUp = ignored\n[Peer]')):
            with tempfile.TemporaryDirectory() as tmp:
                result, conf, ups = self.run_fixup_up(tmp, '2408', profile=original, account=True)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual((conf.read_text(), ups, (Path(tmp)/'log').read_text()), (original, [], ''))

    def test_routes_and_recent_handshake_required_at_start_and_while_running(self):
        for fault in ('address', 'table', 'policy', 'mark', 'stale'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as tmp:
                result, conf, ups = self.run_fixup_up(tmp, '2408', 2408, fault=fault)
                self.assertEqual((result.returncode, len(ups)), (1, 1))
                self.assertFalse((Path(tmp)/'interface').exists())
                self.assertEqual(conf.read_text(), self.profile)
                (Path(tmp)/'interface').write_text(self.profile)
                for fail, expected in [('', 0), (fault, 1)]:
                    probe = subprocess.run(['sh', str(ROOT/'scripts/warp_fixup.sh'), 'ready'],
                                           env=dict(self.env, FAIL=fail), capture_output=True)
                    self.assertEqual(probe.returncode, expected)
                self.assertEqual(conf.read_text(), self.profile)

    def test_watchdog_leaves_a_pending_or_just_completed_bringup_alone(self):
        import fcntl
        with tempfile.TemporaryDirectory() as tmp:
            result, conf, _ = self.run_fixup_up(tmp, '2408')
            self.assertEqual(result.returncode, 0)
            command = ['sh', str(ROOT/'scripts/warp_fixup.sh'), 'down']
            def stop(*args):
                return subprocess.run(command + list(args), env=self.env, capture_output=True).returncode
            fd = os.open(tmp, os.O_RDONLY)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX)
                self.assertEqual(stop(), 2)
            finally:
                os.close(fd)
            self.assertEqual(stop('stale'), 2)
            self.assertTrue((Path(tmp)/'interface').exists())
            self.assertEqual(stop(), 0)
            self.assertFalse((Path(tmp)/'interface').exists())
            self.assertTrue(conf.exists())

    def test_failed_handshake_does_not_leave_ready_interface(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, conf, ups = self.run_fixup_up(tmp, 'none')
            self.assertEqual(result.returncode, 1, result.stderr.decode())
            self.assertFalse((Path(tmp) / 'interface').exists())
            self.assertEqual(len(ups), 4)
            self.assertEqual(conf.stat().st_mode & 0o777, 0o600)

    def test_blocked_endpoint_port_moves_the_profile_to_an_answering_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, conf, ups = self.run_fixup_up(tmp, '1701')
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertTrue((Path(tmp) / 'interface').exists())
            self.assertIn('Endpoint = engage.example.test:1701\n', conf.read_text())
            self.assertIn('PrivateKey = ' + self.fixture_key, conf.read_text())
            self.assertEqual(conf.stat().st_mode & 0o777, 0o600)
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()), ['bin', 'generated', 'interface', 'log', 'pac.json', 'wgcf-profile.conf'])
            self.assertEqual(ups, ['up engage.example.test:2408', 'up engage.example.test:500', 'up engage.example.test:1701'])

    def test_each_port_is_tried_once_when_the_profile_starts_elsewhere(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, _, ups = self.run_fixup_up(tmp, 'none', profile=self.profile.replace(':2408', ':500'))
            self.assertEqual(ups, ['up engage.example.test:%d' % port for port in (500, 2408, 1701, 4500)])

    def test_stop_button_interrupts_the_watchdog_port_search(self):
        import threading, time
        with tempfile.TemporaryDirectory() as tmp:
            self.run_fixup_up(tmp, '2408')
            root = Path(tmp)
            (root/'interface').unlink()
            (root/'log').write_text('')
            (root/'bin/sleep').write_text('#!/bin/sh\nexec /bin/sleep 0.2\n')
            env = dict(self.env, ANSWER='none', WARP_CANCEL=str(root/'cancel'))
            script = str(ROOT/'scripts/warp_fixup.sh')
            search = subprocess.Popen(['sh', script, 'up'], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(100):
                if 'up ' in (root/'log').read_text(): break
                time.sleep(0.02)
            stop = subprocess.run(['sh', script, 'down', 'wait'], env=env, capture_output=True, timeout=20)
            self.assertEqual((stop.returncode, search.wait(5)), (0, 1))
            self.assertEqual((root/'log').read_text().count('up '), 1)
            self.assertFalse((root/'interface').exists())
            self.assertFalse((root/'cancel').exists())
            # Отмена относится к прошлому перебору: следующее включение работает.
            again = subprocess.run(['sh', script, 'up'], env=dict(env, ANSWER='2408'), capture_output=True)
            self.assertEqual(again.returncode, 0)

    def test_selected_port_is_used_alone(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, conf, ups = self.run_fixup_up(tmp, '4500', 4500)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(ups, ['up engage.example.test:4500'])
            self.assertIn('Endpoint = engage.example.test:4500\n', conf.read_text())
        with tempfile.TemporaryDirectory() as tmp:
            # No fallback past the admin's choice: the bot restores the previous port.
            result, conf, ups = self.run_fixup_up(tmp, '2408', 500)
            self.assertEqual(result.returncode, 1)
            self.assertEqual(ups, ['up engage.example.test:500'])
            self.assertFalse((Path(tmp) / 'interface').exists())
        with tempfile.TemporaryDirectory() as tmp:
            # Not an official port: ignored, the automatic choice runs.
            result, conf, ups = self.run_fixup_up(tmp, '2408', 9999)
            self.assertEqual((result.returncode, ups), (0, ['up engage.example.test:2408']))

    def test_answering_endpoint_keeps_its_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            result, conf, ups = self.run_fixup_up(tmp, '2408')
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual(ups, ['up engage.example.test:2408'])

    def test_watchdog_uses_the_shared_bring_up(self):
        source = (ROOT / 'scripts/start_wp.sh').read_text()
        self.assertIn('warp_up() {\n    WGCF_CONF="$WGCF_CONF" sh "${WARP_FIXUP:-/warp_fixup.sh}" up\n}', source)
        bot = (ROOT / 'app/bot.php').read_text()
        self.assertIn("private const WARP_UP = '{ sh /warp_fixup.sh up wait || sh /warp_fixup.sh ready || exit 1; }';", bot)

if __name__ == '__main__':
    unittest.main()


class WarpModeTest(unittest.TestCase):
    """Режимы WireGuard и MASQUE в start_wp.sh: функции исполняются настоящей оболочкой."""

    def setUp(self):
        self.source = (ROOT / 'scripts/start_wp.sh').read_text()
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        (self.dir / 'run').mkdir()
        (self.dir / 'warp').mkdir()
        self.log = self.dir / 'log'
        # Имена с дефисом нельзя объявить функцией оболочки: подменяются файлами в PATH.
        (self.dir / 'bin').mkdir()
        for name, body in (('warp-socks', 'echo "core $*" >> "$LOG"; case "$4" in *.json) ;; *) exit 9 ;; esac; [ "$FAIL" != core ]'),
                           ('wg-quick', 'echo "wg-quick $*" >> "$LOG"')):
            path = self.dir / 'bin' / name
            path.write_text('#!/bin/sh\n' + body + '\n')
            path.chmod(0o700)

    def tearDown(self):
        self.tmp.cleanup()

    def piece(self, start, end):
        text = self.source[self.source.index(start):self.source.index(end)]
        return text.replace('/run/', str(self.dir / 'run') + '/').replace('/warp_masque.sh', str(self.dir / 'masque.sh')) \
            .replace('/config/pac.json', str(self.dir / 'pac.json'))

    def shell(self, script, **env):
        prelude = '''
SOCKS_PORT=1080; SOCKS_UDP_PORTS=20000:29999; WGCF_IF=wgcf-profile; WGCF_CONF=/nonexistent/wgcf-profile.conf; PROXY_UID=30000
iptables() { echo "iptables $*" >> "$LOG"; }
ip6tables() { echo "ip6tables $*" >> "$LOG"; }
'''
        environ = dict(os.environ, LOG=str(self.log), PATH=str(self.dir / 'bin') + ':' + os.environ['PATH'], FAIL='',
                       WGCF_DIR=str(self.dir / 'warp'))
        environ.update(env)
        return subprocess.run(['sh', '-c', prelude + script], env=environ, capture_output=True, text=True, timeout=30)

    def rules(self, family):
        return [line.split(' ', 1)[1] for line in (self.log.read_text().splitlines() if self.log.exists() else []) if line.startswith(family + ' ')]

    def firewall(self, **settings):
        self.log.write_text('')
        chain = self.piece('MASQUE_ENDPOINT=""\nMASQUE_PROTO=udp', 'proxy_firewall\n\n# Конфиг не содержит')
        assign = ''.join('%s=%s\n' % item for item in settings.items())
        result = self.shell(chain + assign + 'proxy_firewall\necho "exit=$?"\n')
        return result.stdout.strip()

    def test_host_addresses_precede_the_warp_tunnel(self):
        self.assertEqual(self.firewall(MODE='wireguard', VPNBOT_HOST_ADDRS="'192.0.2.7 2001:db8::7'"), 'exit=0')
        for fw, addr in [('iptables', '192.0.2.7'), ('ip6tables', '2001:db8::7')]:
            self.assertIn('-A WARP_PROXY_OUT -d '+addr+' -j REJECT', self.rules(fw)[:-2])

    def test_wireguard_mode_lets_the_proxy_out_only_through_the_tunnel_interface(self):
        self.assertEqual(self.firewall(MODE='wireguard'), 'exit=0')
        for family in ('iptables', 'ip6tables'):
            rules = self.rules(family)
            self.assertIn(rules[0], ('-N WARP_PROXY_OUT',), 'цепочка создаётся или очищается первой')
            self.assertEqual(rules[-2:], ['-A WARP_PROXY_OUT -o wgcf-profile -j RETURN', '-A WARP_PROXY_OUT -j REJECT'])
            self.assertFalse([rule for rule in rules if '--dport 443' in rule])

    def test_masque_mode_lets_the_proxy_out_only_to_the_endpoint(self):
        for proto in ('udp', 'tcp'):
            with self.subTest(proto=proto):
                self.assertEqual(self.firewall(MODE='masque', MASQUE_ENDPOINT='162.159.198.2', MASQUE_PROTO=proto), 'exit=0')
                rules = self.rules('iptables')
                self.assertEqual(rules[-2:], ['-A WARP_PROXY_OUT -d 162.159.198.2 -p %s --dport 443 -j RETURN' % proto, '-A WARP_PROXY_OUT -j REJECT'])
                self.assertFalse([rule for rule in rules if '-o wgcf-profile' in rule], 'интерфейса туннеля в этом режиме нет')
                rejects = [index for index, rule in enumerate(rules) if rule.endswith('-j REJECT') and ' -d ' in rule]
                self.assertEqual(len(rejects), 10, 'частные и служебные сети запрещены')
                self.assertLess(max(rejects), len(rules) - 2, 'запрет частных сетей стоит раньше разрешения узла')
                returns = [rule for rule in rules if rule.endswith('-j RETURN')]
                self.assertEqual(len(returns), 3, 'кроме узла разрешены только ответы клиентам SOCKS')
                six = self.rules('ip6tables')
                self.assertEqual(six[-1], '-A WARP_PROXY_OUT -j REJECT')
                self.assertEqual(len([rule for rule in six if rule.endswith('-j RETURN')]), 2, 'по IPv6 узел не разрешён: всё прикладное запрещено')

    def test_masque_mode_without_a_known_endpoint_lets_nothing_out(self):
        self.assertEqual(self.firewall(MODE='masque'), 'exit=0')
        self.assertEqual([rule for rule in self.rules('iptables') if '--dport 443' in rule or '-o wgcf' in rule], [])
        self.assertEqual(self.rules('iptables')[-1], '-A WARP_PROXY_OUT -j REJECT')

    def test_chain_is_never_rebuilt_under_a_running_proxy(self):
        self.assertEqual(self.firewall(MODE='masque', MASQUE_ENDPOINT='162.159.198.2', MS_PID='$$'), 'exit=1')
        self.assertEqual(self.rules('iptables') + self.rules('ip6tables'), [], 'пока цепочка пуста, она пропускает всё')

    def masque_up(self, account=True, alpn='h3', **fail):
        self.log.write_text('')
        fake = self.dir / 'masque.sh'
        fake.write_text('''#!/bin/sh
echo "masque $*" >> "$LOG"
case "$1" in
  exists) [ -e "$STATE/account" ] ;;
  register) [ "$FAIL" != register ] || exit 1; touch "$STATE/account"; echo VPNBOT_MASQUE_REGISTERED ;;
  commit) : ;;
  endpoint) [ "$FAIL" != endpoint ] || exit 1; echo 162.159.198.2 ;;
  config) [ "$FAIL" != config ] || exit 1; echo '{"private":"key"}' ;;
esac
''')
        if account:
            (self.dir / 'account').write_text('')
        functions = self.piece('MASQUE_READY=0\nMASQUE_ACCOUNT=""', 'socks_running() {')
        script = '''
MODE=masque; ALPN=%s; MASQUE_ENDPOINT=""; MASQUE_PROTO=udp
proxy_firewall() { echo "firewall $MODE $MASQUE_ENDPOINT $MASQUE_PROTO" >> "$LOG"; }
chown() { echo "chown $*" >> "$LOG"; }
tunnel_up() { return 1; }
date() { echo "$NOW"; }
''' % alpn + functions + '''
link_up; echo "up=$? ready=$MASQUE_READY"
link_ready && echo link-ready || echo link-not-ready
mode_mark; cat "%s/run/warp-mode"
link_down; echo "after-down ready=$MASQUE_READY"
''' % self.dir
        result = self.shell(script, STATE=str(self.dir), FAIL=fail.get('fail', ''), NOW=str(fail.get('now', 1000000)))
        return result.stdout.splitlines(), self.log.read_text().splitlines()

    def test_masque_link_validates_the_config_with_the_core_and_protects_the_key(self):
        out, log = self.masque_up()
        self.assertEqual(out[:3] + out[-1:], ['[warp] MASQUE: endpoint 162.159.198.2 udp/443 (h3)', 'up=0 ready=1', 'link-ready', 'after-down ready=0'])
        self.assertIn('masque h3', out)
        self.assertNotIn('masque register', log, 'готовое устройство заново не регистрируется')
        config = str(self.dir / 'run/warp-socks-masque.new.json')
        self.assertIn('core run -test -config ' + config, log, 'имя кончается на .json: ядро узнаёт формат по расширению')
        self.assertIn('chown root:warp-proxy ' + config, log)
        self.assertEqual(log.index('firewall masque 162.159.198.2 udp') > log.index('core run -test -config ' + config), True, 'фильтр ставится после проверки конфига')
        self.assertFalse((self.dir / 'run/warp-socks-masque.json').exists(), 'после выхода из режима конфиг с ключом убран')
        self.assertIn('sh "${WARP_FIXUP:-/warp_fixup.sh}" down', self.piece('link_down() {', 'mode_name() {'))

    def test_masque_link_writes_a_config_only_the_proxy_can_read(self):
        functions = self.piece('MASQUE_READY=0\nMASQUE_ACCOUNT=""', '# Общие для обоих режимов')
        fake = self.dir / 'masque.sh'
        fake.write_text('#!/bin/sh\ncase "$1" in exists) exit 0 ;; endpoint) echo 162.159.198.2 ;; config) echo "{}" ;; esac\n')
        script = 'MODE=masque; ALPN=h2\nproxy_firewall() { :; }\nchown() { :; }\n' + functions + 'masque_up; echo "up=$? proto=$MASQUE_PROTO"\n'
        result = self.shell(script)
        self.assertEqual(result.stdout.splitlines()[-1], 'up=0 proto=tcp', 'HTTP/2 — это TCP 443')
        config = self.dir / 'run/warp-socks-masque.json'
        self.assertEqual(oct(config.stat().st_mode & 0o777), '0o640')

    def test_first_start_in_masque_mode_registers_the_device(self):
        out, log = self.masque_up(account=False)
        self.assertIn('up=0 ready=1', out)
        self.assertEqual([line for line in log if line.startswith('masque ')][:3], ['masque exists', 'masque register', 'masque commit'])

    def test_masque_link_fails_closed(self):
        for fail, registered in (('register', False), ('endpoint', True), ('config', True), ('core', True)):
            with self.subTest(fail=fail):
                for name in ('account',):
                    (self.dir / name).unlink(missing_ok=True)
                out, log = self.masque_up(account=registered, fail=fail)
                self.assertIn('up=1 ready=0', out)
                self.assertIn('link-not-ready', out)
                self.assertFalse([line for line in log if line.startswith('firewall ')], 'узел не разрешается, пока режим не готов')
                self.assertFalse((self.dir / 'run/warp-socks-masque.new.json').exists() and fail == 'core')

    def test_failed_device_registration_is_retried_with_a_growing_pause(self):
        retry = self.dir / 'warp/masque.retry'

        def attempt(now, fail='register'):
            out, log = self.masque_up(account=False, fail=fail, now=now)
            return out, log.count('masque register')

        out, tried = attempt(1000000)
        self.assertEqual((tried, retry.read_text()), (1, '1 1000000\n'))
        self.assertIn('[warp] MASQUE: registration failed, next attempt in 2 min', out)
        self.assertIn('up=1 ready=0', out)
        out, tried = attempt(1000119)
        self.assertEqual((tried, retry.read_text()), (0, '1 1000000\n'), 'до конца паузы Cloudflare не трогаем')
        self.assertIn('[warp] MASQUE: no device, next registration attempt in 1 min', out)
        self.assertIn('up=1 ready=0', out)
        self.assertEqual((attempt(1000120)[1], retry.read_text()), (1, '2 1000120\n'), 'пауза вышла — вторая попытка')
        self.assertEqual(attempt(1000120 + 239)[1], 0, 'после второго отказа пауза вдвое длиннее')
        self.assertEqual((attempt(1000120 + 240)[1], retry.read_text()), (1, '3 1000360\n'))
        retry.write_text('40 1000000\n')
        self.assertEqual(attempt(1000000 + 21599)[1], 0, 'пауза растёт не дальше шести часов')
        self.assertEqual(attempt(1000000 + 21600)[1], 1)
        for mark, label in (('3 2000000\n', 'часы ушли назад'), ('x y\n', 'повреждённая отметка'), ('', 'пустая отметка'),
                            ('08 0999990\n', 'числа с ведущим нулём')):
            with self.subTest(label):
                retry.write_text(mark)
                self.assertEqual(attempt(1000000)[1], 1)
        retry.write_text('5 999999\n')
        (self.dir / 'account').write_text('')
        out, tried = attempt(1000000, fail='')
        self.assertEqual((tried, retry.exists()), (0, False), 'устройство уже есть (его завёл бот): отметка снята, пауза не действует')
        (self.dir / 'account').unlink()
        retry.write_text('1 1\n')
        out, tried = attempt(1000000, fail='')
        self.assertIn('up=0 ready=1', out)
        self.assertEqual((tried, retry.exists()), (1, False), 'удачная регистрация снимает отметку')

    def test_watchdog_does_not_restart_the_container_while_waiting_to_register(self):
        loop = self.source[self.source.index('while true; do\n    wait_tick'):]
        failed = loop[loop.index('if ! link_ready; then'):loop.index('if ! socks_running; then')]
        self.assertLess(failed.index('[ "$MASQUE_WAITING" = 1 ]; then\n                continue'), failed.index('BOUNCES=$((BOUNCES + 1))'))

    def blocking(self):
        return ('BLOCK_SOURCES="10.10.0.9 10.10.1.9"; XRAY_CONFIG=%s/xray.json; GEODATA=%s/geodata; BLOCK_LIB=%s\n'
                % (self.dir, self.dir, ROOT / 'scripts/block_rules.sh')
                + self.piece('XRAY_CONFIG="${XRAY_CONFIG', '\ntunnel_up() {'))

    def blocked(self, rules, base, fail=''):
        """Конфиг прокси, собранный start_wp.sh из правил xray.json; None — осталась основа без правил."""
        self.log.write_text('')
        (self.dir / 'xray.json').write_text(json.dumps({'routing': {'rules': rules}}))
        path = self.dir / 'run/base.json'
        path.write_text(json.dumps(base))
        result = self.shell('chown() { :; }\nsu() { case "$FAIL:$(cat "${4##* }")" in dat:*ext:*|all:*) return 1;; esac; }\n' + self.blocking()
                            + 'block_changed; block_config %s\n' % path, FAIL=fail)
        name = result.stdout.strip()
        return (None if name == str(path) else json.loads(Path(name).read_text())), result.stderr

    def test_block_list_reaches_the_proxy_of_full_warp_clients(self):
        plain = {'inbounds': [{'protocol': 'socks', 'port': 1080}], 'outbounds': [{'protocol': 'freedom'}]}
        domain = {'type': 'field', 'outboundTag': 'block', 'ruleTag': 'vpnbot:routes:block:domain', 'domain': ['domain:blocked.test', 'ext:ads.dat:ads']}
        rules = [
            {'type': 'field', 'outboundTag': 'block', 'inboundTag': ['vless'], 'ip': ['10.10.0.0/16']},
            {'type': 'field', 'outboundTag': 'block', 'inboundTag': ['vless'], 'protocol': ['bittorrent']},
            {'type': 'field', 'outboundTag': 'direct', 'domain': ['full:ok.blocked.test']},
            domain,
            {'type': 'field', 'outboundTag': 'block', 'user': ['one'], 'ip': ['0.0.0.0/0']},
            {'type': 'field', 'outboundTag': 'block', 'ip': ['203.0.113.0/24']},
            {'type': 'field', 'outboundTag': 'warp', 'domain': ['domain:warp.test']},
        ]
        conf, _ = self.blocked(rules, plain)
        common = {'type': 'field', 'source': ['10.10.0.9', '10.10.1.9'], 'inboundTag': ['clients']}
        self.assertEqual(conf['routing'], {'domainStrategy': 'IPIfNonMatch', 'rules': [
            common | {'protocol': ['bittorrent'], 'outboundTag': 'block'},
            common | {'domain': ['full:ok.blocked.test'], 'outboundTag': 'warp'},
            common | {'domain': domain['domain'], 'outboundTag': 'block'},
            common | {'ip': ['203.0.113.0/24'], 'outboundTag': 'block'},
        ]}, 'порядок прежний, правила с условиями и хвост после последнего block не нужны')
        self.assertEqual([(out['tag'], out['protocol']) for out in conf['outbounds']], [('warp', 'freedom'), ('block', 'blackhole')])
        self.assertEqual(conf['inbounds'][0]['tag'], 'clients')
        self.assertTrue(conf['inbounds'][0]['sniffing']['routeOnly'], 'имя сайта нужно только правилам, адрес назначения не меняется')
        self.assertIsNone(self.blocked(rules[6:], plain)[0], 'без правил block конфиг прокси прежний')
        (self.dir / 'geodata').mkdir(mode=0o700)
        for name in ('ads.dat', 'other.dat'):
            (self.dir / 'geodata' / name).write_text(name)
        self.assertEqual(self.blocked([domain], plain)[0]['routing']['rules'][0]['domain'], domain['domain'])
        self.assertEqual([(path.name, path.stat().st_mode & 0o777) for path in (self.dir / 'run/warp-geodata').iterdir()], [('ads.dat', 0o644)],
                         'прокси без root получает копию только нужного .dat')
        conf, err = self.blocked([domain], plain, fail='dat')
        self.assertEqual(conf['routing']['rules'][0]['domain'], ['domain:blocked.test'], 'без .dat действуют остальные записи')
        self.assertIn('WARNING', err)
        conf, err = self.blocked([domain], plain, fail='all')
        self.assertIsNone(conf)
        self.assertIn('NOT applied', err)

    def test_block_list_keeps_the_masque_guards(self):
        guards = [{'type': 'field', 'inboundTag': ['resolved'], 'ip': ['10.0.0.0/8'], 'outboundTag': 'deny'},
                  {'type': 'field', 'inboundTag': ['resolved'], 'ip': ['0.0.0.0/0'], 'outboundTag': 'warp'},
                  {'type': 'field', 'inboundTag': ['resolved'], 'outboundTag': 'deny'}]
        masque = {'inbounds': [{'protocol': 'socks'}],
                  'outbounds': [{'tag': 'warp', 'protocol': 'masque'}, {'tag': 'deny', 'protocol': 'blackhole'}, {'tag': 'resolve', 'protocol': 'loopback'}],
                  'routing': {'rules': guards + [{'type': 'field', 'network': 'tcp,udp', 'outboundTag': 'resolve'}]}}
        conf, _ = self.blocked([{'type': 'field', 'outboundTag': 'block', 'ip': ['203.0.113.0/24']}], masque)
        self.assertEqual(conf['outbounds'][0]['tag'], 'resolve', 'без совпадений трафик идёт через разрешение имени и запреты адресов')
        self.assertEqual(conf['routing']['rules'][1:], guards)
        self.assertEqual(conf['routing']['rules'][0]['inboundTag'], ['clients'])

    def test_block_list_is_reread_only_when_it_changes(self):
        self.log.write_text('')
        conf = self.dir / 'xray.json'
        rule = {'type': 'field', 'outboundTag': 'block', 'domain': ['domain:one.test']}
        conf.write_text(json.dumps({'inbounds': [], 'routing': {'rules': [rule]}}))
        two = self.dir / 'two.json'
        two.write_text(json.dumps({'inbounds': [1], 'routing': {'rules': [rule]}}))
        three = self.dir / 'three.json'
        three.write_text(json.dumps({'routing': {'rules': [rule | {'domain': ['domain:another.test']}]}}))
        script = '''
socks_running() { return 0; }
socks_stop() { echo "stop $1"; }
socks_start() { echo start; }
''' + self.blocking() + '''
step() { echo "== $1"; block_sync; }
step first; step same
cat "%s/two.json" > "$XRAY_CONFIG"; step users-changed
printf '{"routing":{"rules":[' > "$XRAY_CONFIG"; step half-written
cat "%s/three.json" > "$XRAY_CONFIG"; step block-changed
''' % (self.dir, self.dir)
        result = self.shell(script)
        self.assertEqual(result.stdout.splitlines(), ['== first', 'stop block list changed', 'start', '== same', '== users-changed',
                                                      '== half-written', '== block-changed', 'stop block list changed', 'start'], result.stderr)

    def socks_start(self, mode, ready, listening=0):
        """listening: сколько проверок порта ядро ещё грузит списки; None — завершилось, не открыв порт"""
        self.log.write_text('')
        (self.dir / 'checks').write_text('')
        (self.dir / 'run/warp-mode').unlink(missing_ok=True)
        functions = self.blocking() + self.piece('mode_name() {', '# Отпечаток аккаунта MASQUE') + self.piece('socks_running() {', 'socks_stop() {')
        script = '''
MODE=%s; ALPN=h3; MASQUE_READY=%s; MS_PID=""; PROXY_FIREWALL_READY=1
warp_disabled() { return 1; }
wg() { echo "wg $*" >> "$LOG"; echo 0xca6c; }
su() { echo "su $*" >> "$LOG"; %s; }
sleep() { [ "$1" = 0.5 ] || command sleep "$1"; }
ss() {
    [ "$2" = 'sport = :1080' ] || return 1
    [ ! -e "$PWD_DIR/run/warp-mode" ] || echo "mark before the port" >> "$LOG"
    echo >> "$PWD_DIR/checks"
    [ "$(wc -l < "$PWD_DIR/checks")" -le %d ] || echo 'LISTEN 0 4096 *:1080 *:*'
}
# Правила с меткой ещё нет: проверка -C отвечает «нет», и скрипт обязан его вставить.
iptables() { echo "iptables $*" >> "$LOG"; case "$*" in '-C WARP_PROXY_OUT -p udp -m mark '*) return 1;; esac; }
ip6tables() { echo "ip6tables $*" >> "$LOG"; case "$*" in '-C WARP_PROXY_OUT -p udp -m mark '*) return 1;; esac; }
''' % (mode, ready, 'return 1' if listening is None else 'exec sleep 3', 9999 if listening is None else listening) + functions + 'socks_start; echo "start=$?"; cat "%s/run/warp-mode" 2>/dev/null; kill $MS_PID 2>/dev/null\n' % self.dir
        return self.shell(script, PWD_DIR=str(self.dir)).stdout.splitlines(), self.log.read_text()

    def test_ready_mark_appears_only_after_the_proxy_opens_its_port(self):
        out, log = self.socks_start('wireguard', 0, listening=5)
        self.assertEqual(out[-2:], ['start=0', 'wireguard'])
        self.assertEqual(len((self.dir / 'checks').read_text()), 6)
        self.assertNotIn('mark before the port', log, 'бот проверяет WARP сразу после отметки')
        out, log = self.socks_start('wireguard', 0, listening=None)
        self.assertEqual(out[-1], 'start=1', 'ядро завершилось: ждать порт незачем, отметки нет')
        out, log = self.socks_start('wireguard', 0, listening=1000)
        self.assertEqual(out[-1], 'start=1', 'порт так и не открыт: ожидание конечно')
        self.assertEqual(len((self.dir / 'checks').read_text()), 61)

    def test_proxy_start_depends_on_the_mode(self):
        out, log = self.socks_start('masque', 1)
        self.assertEqual(out[-2:], ['start=0', 'masque h3'])
        self.assertIn('exec warp-socks run -config %s/run/warp-socks-masque.json warp-proxy' % self.dir, log)
        self.assertNotIn('wg show', log, 'метка WireGuard в режиме MASQUE не нужна')
        self.assertNotIn('--mark', log)
        out, log = self.socks_start('masque', 0)
        self.assertEqual(out[-1], 'start=1', 'без готового режима прокси не запускается')
        self.assertNotIn('su ', log)
        out, log = self.socks_start('wireguard', 0)
        self.assertEqual(out[-2:], ['start=0', 'wireguard'])
        self.assertIn('-I WARP_PROXY_OUT 1 -p udp -m mark --mark 0xca6c -j RETURN', log)
        self.assertIn('exec warp-socks run -config %s/run/warp-socks.json warp-proxy' % self.dir, log)

    def mode(self, pac, script=True):
        (self.dir / 'pac.json').write_text(pac)
        if script:
            (self.dir / 'masque.sh').write_text('')
        else:
            (self.dir / 'masque.sh').unlink(missing_ok=True)
        functions = self.piece('warp_mode() {', 'MODE=$(warp_mode)')
        return self.shell(functions + 'echo "$(warp_mode) $(masque_alpn)"\n').stdout.strip()

    @unittest.skipUnless(shutil.which('jq'), 'нужен jq: им скрипт читает pac.json')
    def test_mode_comes_from_pac_json_and_needs_the_mode_script(self):
        self.assertEqual(self.mode('{}'), 'wireguard h3')
        self.assertEqual(self.mode('{"warp_mode":"masque"}'), 'masque h3')
        self.assertEqual(self.mode('{"warp_mode":"masque","warp_masque_h2":1}'), 'masque h2')
        self.assertEqual(self.mode('{"warp_mode":"something"}'), 'wireguard h3')
        self.assertEqual(self.mode('{broken'), 'wireguard h3', 'повреждённый pac.json — прежний режим WireGuard')
        self.assertEqual(self.mode('{"warp_mode":"masque"}', script=False), 'wireguard h3', 'контейнер без скрипта режима остаётся на WireGuard')

    def test_watchdog_switches_modes_with_the_proxy_down_first(self):
        loop = self.source[self.source.index('while true; do\n    wait_tick'):]
        switch = loop[loop.index('want_mode=$(warp_mode)'):loop.index('# Выключен намеренно')]
        order = [switch.index(step) for step in ('socks_stop', 'link_down', 'MODE=$want_mode', 'proxy_firewall')]
        self.assertEqual(order, sorted(order), 'прокси гасится до снятия туннеля и перестройки фильтра')
        self.assertLess(loop.index('want_mode=$(warp_mode)'), loop.index('if warp_disabled; then'))
        self.assertIn('[ "$(masque_account)" != "$MASQUE_ACCOUNT" ]', switch, 'смена устройства MASQUE тоже пересобирает прокси')
        lost = loop[loop.index('if ! link_ready; then'):]
        self.assertLess(lost.index('socks_stop'), lost.index('link_down'))
        self.assertLess(lost.index('link_down'), lost.index('if link_up; then'))
        self.assertNotIn('warp_up; then', loop, 'сторож пользуется общими функциями режима')

    def test_license_is_applied_after_a_partly_failed_registration(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'wgcf').write_text('#!/bin/sh\necho "$1" >> "$T/log"\n'
                                     'if [ "$1" = register ]; then echo \'license_key = "free"\' > "$T/account"; exit 1; fi\n')
            (root/'wgcf').chmod(0o755)
            body = self.source[self.source.index('retry() {'):self.source.index('# Кнопка «warp on/off» в боте пишет')]
            script = f'set -eu\nsleep() {{ :; }}\nWGCF_DIR={tmp}; WGCF_TOML={tmp}/account; WGCF_CONF={tmp}/profile; WARP_LICENSE_KEY=PLUS-KEY\ncd {tmp}\n{body}\nwg_bootstrap'
            result = subprocess.run(['bash', '-c', script], env=dict(os.environ, T=tmp, PATH=f"{tmp}:{os.environ['PATH']}"), capture_output=True)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertEqual((root/'log').read_text().split(), ['register', 'update'])
            self.assertIn('PLUS-KEY', (root/'account').read_text())

    def test_wireguard_account_is_not_required_to_start_in_masque_mode(self):
        self.assertEqual(self.source.count('wg_bootstrap'), 2)
        body = self.piece('link_up() {', 'link_down() {')
        self.assertLess(body.index('masque_up'), body.index('else'))
        self.assertLess(body.index('else'), body.index('wg_bootstrap || return 1'))
        self.assertIn('sh "${WARP_FIXUP:-/warp_fixup.sh}" ready', self.source)
