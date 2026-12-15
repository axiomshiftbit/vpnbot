"""Потерянный ledger не даёт повторно исчерпанную квоту; явный restore допустим."""
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from protocol_service import Supervisor, atomic_json
from masque_service import MasqueSupervisor
from mieru_service import MieruSupervisor


class MissingUsageTest(unittest.TestCase):
    def test_missing_existing_ledger_fails_closed_for_all_adapters(self):
        for kind in ('anytls', 'tuic', 'shadowtls', 'mieru', 'masque'):
            with self.subTest(protocol=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                uid = 'a' * 16
                state = {'users': {uid: {'quota': 100, 'reset': 'b' * 16}}}
                atomic_json(root / 'desired.json', state)
                atomic_json(root / 'usage.json', {'users': {uid: {'upload': 100, 'download': 0, 'reset': 'b' * 16}}})
                factory = (lambda: MasqueSupervisor(root)) if kind == 'masque' else (
                    (lambda: MieruSupervisor(root)) if kind == 'mieru' else (lambda: Supervisor(root, protocol=kind)))
                self.assertEqual(100, factory().usage['users'][uid]['upload'])
                (root / 'usage.json').unlink()
                with self.assertRaisesRegex(ValueError, '^missing_usage$'):
                    factory()
                self.assertFalse((root / 'usage.json').exists())

    def test_restore_cannot_be_replayed_after_ledger_loss(self):
        for kind in ('anytls', 'tuic', 'shadowtls', 'mieru', 'masque'):
            with self.subTest(protocol=kind), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                uid = 'a' * 16
                row = {'upload': 20, 'download': 0, 'reset': 'b' * 16}
                state = {'protocol': kind, 'schema': 1, 'enabled': False, 'revision': 3,
                         'users': {uid: {'quota': 100, 'reset': row['reset']}}, 'config': {},
                         'restore_usage': {'id': 'c' * 32, 'users': {uid: row}}}
                atomic_json(root / 'desired.json', state)
                factory = (lambda: MasqueSupervisor(root)) if kind == 'masque' else (
                    (lambda: MieruSupervisor(root)) if kind == 'mieru' else (lambda: Supervisor(root, protocol=kind)))
                service = factory()
                # Stop at the common restore stage; no core is required.
                service.prepare = lambda state: ({'inbounds': [{}]}, {})
                service.write_status = lambda *args: None
                service.tick()
                self.assertEqual(20, service.usage['users'][uid]['upload'])
                row['upload'] = 100
                atomic_json(root / 'usage.json', {'users': {uid: row}, 'restored': 'c' * 32})
                self.assertEqual(100, factory().usage['users'][uid]['upload'])
                (root / 'usage.json').unlink()
                with self.assertRaisesRegex(ValueError, '^missing_usage$'):
                    factory()
                state['restore_usage']['id'] = 'd' * 32
                atomic_json(root / 'desired.json', state)
                self.assertEqual({}, factory().usage['users'])

    def test_clean_empty_state_and_explicit_restore_are_distinct(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.assertEqual({}, Supervisor(root).usage['users'])
            atomic_json(root / 'desired.json', {'users': {}})
            self.assertEqual({}, Supervisor(root).usage['users'])
            atomic_json(root / 'desired.json', {'users': {'a' * 16: {}},
                        'restore_usage': {'id': 'c' * 32, 'users': {'a' * 16: {'upload': 100, 'download': 0}}}})
            self.assertEqual({}, Supervisor(root).usage['users'])


if __name__ == '__main__':
    unittest.main()
