#!/usr/bin/env python3
"""Нода: серверный Fragment на REALITY только на форке (D01), согласованная пара Encryption (E03); аудит 07.12.2026."""
import base64
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from node_config_test import HOST, KEYS, OPTIONS, node  # noqa: E402

MASK = {'finalmask': {'fragment': {'enabled': True}, 'noise': {'enabled': True}}}


class RealityServerFragment(unittest.TestCase):
    def stream(self, transport, core):
        options = OPTIONS | {'transport': transport, 'core': core, 'xray': MASK}
        if transport != 'reality':
            options['domain'] = 'node.example.test'
        return node.core_config(options, HOST, KEYS)['inbounds'][0]['streamSettings']

    def test_xtls_cores_drop_tcp_fragment_on_reality(self):
        for core in ('origin', 'origin2', 'origin3'):
            with self.subTest(core=core):
                mask = self.stream('reality', core).get('finalmask', {})
                self.assertNotIn('tcp', mask)
                self.assertIn('udp', mask)

    def test_fork_and_other_transports_keep_tcp_fragment(self):
        self.assertIn('tcp', self.stream('reality', 'fork')['finalmask'])
        for transport in ('ws', 'grpc'):
            with self.subTest(transport=transport):
                self.assertIn('tcp', self.stream(transport, 'origin')['finalmask'])


class EncryptionHalves(unittest.TestCase):
    def test_halves_of_different_pairs_are_rejected_and_regenerated(self):
        import hashlib
        import node_runtime
        import node_xray
        b64 = lambda data: base64.urlsafe_b64encode(data).decode().rstrip('=')
        secret = b'\x01' * 32
        good = dict(auth='x25519', decryption='mlkem768x25519plus.native.600s.' + b64(secret),
                    encryption='mlkem768x25519plus.native.0rtt.' + b64(node_xray.x25519_public(secret)))
        node_xray.encryption_identity(good)
        mixed = good | {'encryption': 'mlkem768x25519plus.native.0rtt.' + b64(node_xray.x25519_public(b'\x02' * 32))}
        with self.assertRaises(ValueError):
            node_xray.encryption_identity(mixed)
        seed = b'\x03' * 64
        rho = hashlib.sha3_512(seed[:32] + b'\x03').digest()[:32]
        # Контрольные значения: SHA-256 ключа клиента из `xray mlkem768 -i`
        # (Xray 26.11.9) для seed из байтов 0x03 и 0x78.
        for byte, digest in ((3, '29c92482409a8efb439f6ba849ad3a46e9c20cc48e415fdd871362e8166f0644'),
                             (0x78, '084b72b09d120f6c14ffcd2e23f3c268cc78fcb14a0eaecc3ba2c2647aefd543')):
            self.assertEqual(hashlib.sha256(node_xray.mlkem768_public(bytes([byte]) * 64)).hexdigest(), digest)
        pq = dict(auth='mlkem768', decryption='mlkem768x25519plus.native.600s.' + b64(seed),
                  encryption='mlkem768x25519plus.native.0rtt.' + b64(node_xray.mlkem768_public(seed)))
        self.assertTrue(node_runtime.encryption_consistent(pq))
        # Прежняя проверка по одному rho пропускала чужое тело ключа.
        self.assertFalse(node_runtime.encryption_consistent(pq | {'encryption': 'mlkem768x25519plus.native.0rtt.' + b64(b'\x00' * 1152 + rho)}))
        self.assertFalse(node_runtime.encryption_consistent(pq | {'encryption': 'mlkem768x25519plus.native.0rtt.' + b64(b'\x00' * 1184)}))
        self.assertFalse(node_runtime.encryption_consistent(None))


if __name__ == '__main__':
    unittest.main()
