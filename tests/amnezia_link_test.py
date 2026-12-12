import base64
import json
from pathlib import Path
import subprocess
import sys
import unittest
import zlib


class AmneziaLinkTest(unittest.TestCase):
    def link(self, data):
        script = Path(__file__).resolve().parents[1] / 'app/amnezia.py'
        # Рабочий образ использует только стандартную библиотеку Python.
        result = subprocess.run([sys.executable, '-S', str(script)], input=data,
                                capture_output=True, check=True, timeout=10)
        self.assertEqual(result.stderr, b'')
        self.assertRegex(result.stdout, rb'^vpn://[A-Za-z0-9_-]+\n\Z')
        return result.stdout[6:-1]

    def test_qt_reference_values(self):
        # qCompress для пустой строки пишет только размер, без потока zlib.
        self.assertEqual(self.link(b' \r\n'), b'AAAAAA')
        self.assertEqual(self.link(b' {}\n'), b'AAAAAnicq64FAAF1APk')

    def test_profile_length_is_encoded_in_utf8_bytes(self):
        for kind in ('amnezia-awg', 'amnezia-awg2'):
            with self.subTest(kind=kind):
                data = json.dumps({'description': 'Тест 🛰' * 7000, 'defaultContainer': kind,
                                   'containers': [{'container': kind, 'awg': {'last_config': '{}'}}]},
                                  ensure_ascii=False, indent=2).encode()
                payload = self.link(data)
                packed = base64.urlsafe_b64decode(payload + b'=' * (-len(payload) % 4))
                self.assertEqual(int.from_bytes(packed[:4], 'big'), len(data))
                self.assertEqual(zlib.decompress(packed[4:]), data)


if __name__ == '__main__':
    unittest.main()
