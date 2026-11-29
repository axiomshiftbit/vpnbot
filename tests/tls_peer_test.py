"""The scheduler fixture requires fresh peer connections and the exact leaf."""
from contextlib import ExitStack
import importlib.util
from pathlib import Path
import ssl
import tempfile
import unittest
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parents[1]
LOCATION = ROOT / 'tests/integration/fixtures/tests/published-main/protocol_regressions/dns/tls_peer.py'
spec = importlib.util.spec_from_file_location('fixture_tls_peer', LOCATION)
peer = importlib.util.module_from_spec(spec)
spec.loader.exec_module(peer)


class TLSObservationTest(unittest.TestCase):
    def samples(self, phase, sequence):
        clock = [0.]
        calls = []
        def connect(address, timeout):
            self.assertEqual(address, ('127.0.0.1', 8443))
            self.assertGreater(timeout, 0)
            certificate = sequence[min(len(calls), len(sequence) - 1)]
            calls.append(certificate)
            if certificate is None:
                raise OSError('fixture connection unavailable')
            tls.__enter__.return_value.getpeercert.return_value = certificate
            return MagicMock()
        def sleep(seconds):
            clock[0] += seconds
        tls = MagicMock()
        with ExitStack() as stack:
            stack.enter_context(patch.object(peer, 'leaf', side_effect=lambda path: path.encode()))
            stack.enter_context(patch.object(peer.socket, 'create_connection', side_effect=connect))
            context = stack.enter_context(patch.object(peer.ssl, 'SSLContext')).return_value
            context.wrap_socket.return_value = tls
            stack.enter_context(patch.object(peer.time, 'monotonic', side_effect=lambda: clock[0]))
            stack.enter_context(patch.object(peer.time, 'sleep', side_effect=sleep))
            response = peer.observe('127.0.0.1', 8443, 'tls.audit.test', 'new', 'old', phase, timeout=.8)
            for call in context.wrap_socket.call_args_list:
                self.assertEqual(call.kwargs['server_hostname'], 'tls.audit.test')
        return response, calls

    def test_control_and_recovery_need_two_consecutive_matches(self):
        for phase in ('control', 'recover'):
            result, calls = self.samples(phase, [b'old', b'new', None, b'new', b'new'])
            self.assertTrue(result['served_matches_file'])
            self.assertFalse(result['served_is_old'])
            self.assertEqual(len(calls), 5)
            self.assertEqual(result['observations'], dict(previous=1, installed=3, other=0, unavailable=1))

    def test_no_peer_or_wrong_peer_exhausts_bounded_check(self):
        for value in (None, b'other', b'old'):
            result, calls = self.samples('control', [value])
            self.assertFalse(result['served_matches_file'])
            self.assertGreater(len(calls), 1)
            self.assertLess(len(calls), 8)

    def test_unstable_peer_cannot_produce_success(self):
        result, _ = self.samples('control', [b'new', b'old'] * 5)
        self.assertFalse(result['served_matches_file'])

    def test_fault_checks_both_samples_without_waiting_for_a_favorable_result(self):
        for sequence, old, new in (([b'old', b'old'], True, False), ([b'new', b'new'], False, True),
                                   ([b'new', b'old', b'old'], False, False), ([None, b'old'], False, False)):
            result, calls = self.samples('fault', sequence)
            self.assertEqual(len(calls), 2)
            self.assertEqual((result['served_is_old'], result['served_matches_file']), (old, new))

    def test_leaf_uses_only_the_first_pem_certificate(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'public.pem'
            chain = ssl.DER_cert_to_PEM_cert(b'leaf') + ssl.DER_cert_to_PEM_cert(b'chain')
            # Installing a combined bundle leaves whitespace before the first certificate.
            for prefix in ('', '\n', '\r\n \t'):
                path.write_text(prefix + chain)
                self.assertEqual(peer.leaf(path), b'leaf')
            with self.assertRaises(ValueError):
                peer.observe('127.0.0.1', 8443, 'tls.audit.test', path, path, 'control')
            with self.assertRaises(ValueError):
                peer.observe('127.0.0.1', 8443, 'tls.audit.test', path, path, 'wrong')


if __name__ == '__main__':
    unittest.main()
