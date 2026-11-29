import importlib.util
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
path = ROOT / 'tests/integration/fixtures/tests/published-main/connectivity.py'
spec = importlib.util.spec_from_file_location('ci_connectivity', path)
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


def response(body=b'success\n', status=b'200', peer=b'192.0.2.8', code=0):
    return subprocess.CompletedProcess([], code, body + b'\n' + status + b' ' + peer)


class WireGuardConnectivityTest(unittest.TestCase):
    def test_success_uses_the_real_interface_and_requested_scheme(self):
        for scheme in ('http', 'https'):
            with self.subTest(scheme=scheme), patch.object(probe.subprocess, 'run', return_value=response()) as run:
                self.assertTrue(probe.WireGuardConnectivity().transfer(scheme))
                args = run.call_args.args[0]
                self.assertEqual(args[args.index('--interface') + 1], 'audit')
                self.assertEqual(args[args.index('--noproxy') + 1], '*')
                self.assertNotIn('--resolve', args)
                self.assertNotIn('-k', args)
                self.assertTrue(args[-1].startswith(scheme + '://'))

    def test_second_origin_must_supply_its_own_complete_response(self):
        secondary = response(probe.ORIGINS[1][2].upper() + b'\n')
        for bad in (response(status=b'503'), response(body=b'portal'), response(status=b'302'),
                    response(code=60), response(peer=b'')):
            with self.subTest(bad=bad), patch.object(probe.subprocess, 'run', side_effect=[bad, secondary]) as run:
                self.assertTrue(probe.WireGuardConnectivity().transfer())
                self.assertEqual(run.call_count, 2)
            with patch.object(probe.subprocess, 'run', side_effect=[bad, response()]):
                self.assertFalse(probe.WireGuardConnectivity().transfer())

    def test_denied_uses_the_previously_verified_ip_and_rejects_dns_or_tls_errors(self):
        target = probe.WireGuardConnectivity()
        self.assertFalse(target.transfer(blocked=True))
        with patch.object(probe.subprocess, 'run', return_value=response()):
            self.assertTrue(target.transfer())
        for code, status, expected in ((28, b'000', True), (7, b'000', True),
                                       (6, b'000', False), (60, b'000', False), (0, b'403', False)):
            with self.subTest(code=code), patch.object(probe.subprocess, 'run',
                    return_value=response(code=code, status=status, peer=b'')) as run:
                self.assertEqual(target.transfer(blocked=True), expected)
                args = run.call_args.args[0]
                self.assertEqual(args[args.index('--resolve') + 1], 'firefox-portal-detection.com:443:192.0.2.8')
        with patch.object(probe.subprocess, 'run', return_value=response(status=b'429')):
            self.assertFalse(target.transfer())
        self.assertFalse(target.transfer(blocked=True))

    def test_stalled_docker_exec_preserves_interruption(self):
        with patch.object(probe.subprocess, 'run', side_effect=subprocess.TimeoutExpired('docker', 13)):
            with self.assertRaises(SystemExit) as raised:
                probe.WireGuardConnectivity().transfer()
        self.assertEqual(raised.exception.code, 75)

    def test_proxy_resolves_the_name_on_each_attempt(self):
        secondary = response(probe.ORIGINS[1][2], peer=b'127.0.0.1')
        with patch.object(probe.subprocess, 'run', side_effect=[response(status=b'429'), secondary]) as run:
            self.assertTrue(probe.socks_transfer('vpnbot-audit-ssclient'))
        for call in run.call_args_list:
            args = call.args[0]
            self.assertEqual(args[:3], ['docker', 'exec', 'vpnbot-audit-ssclient'])
            self.assertEqual(args[args.index('--noproxy') + 1], '')
            self.assertEqual(args[args.index('--socks5-hostname') + 1], '127.0.0.1:1089')
            self.assertNotIn('--interface', args)
            self.assertNotIn('--resolve', args)


if __name__ == '__main__':
    unittest.main()
