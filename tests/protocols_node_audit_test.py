#!/usr/bin/env python3
"""Нода: границы ввода REALITY и XHTTP совпадают с ядром и контроллером (аудит 07.12.2026)."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
sys.path.insert(0, str(Path(__file__).resolve().parent))
import node_xray  # noqa: E402
from node_config_test import HOST, KEYS, OPTIONS, node  # noqa: E402


class RealityBounds(unittest.TestCase):
    def reality(self, **values):
        return node_xray.settings({'reality': values}, 'fork', 'reality')['reality']

    def test_client_version_component_is_a_byte(self):
        for field in ('minClientVer', 'maxClientVer'):
            with self.subTest(field=field):
                self.assertEqual(self.reality(**{field: '26.0.255'})[field], '26.0.255')
                with self.assertRaises(ValueError):
                    self.reality(**{field: '26.0.256'})

    def test_version_order_checked_for_requested_changes(self):
        from node_manager import operation
        def proposal(low, high):
            xray = {'reality': {'minClientVer':low, 'maxClientVer':high}}
            return operation({'operation':'configure', 'value':OPTIONS | {'transport':'reality', 'xray':xray}})
        with self.assertRaises(ValueError):
            proposal('1.10.0', '1.9.255')
        for upper in ('1.10.0', '2.0.0', ''):
            proposal('1.10.0', upper)

    def test_spider_path_gets_leading_slash_and_controller_length(self):
        self.assertEqual(self.reality(spiderX='docs')['spiderX'], '/docs')
        self.assertEqual(self.reality(spiderX='/' + 'a' * 255)['spiderX'], '/' + 'a' * 255)
        with self.assertRaises(ValueError):
            self.reality(spiderX='/' + 'a' * 256)
        with self.assertRaises(ValueError):
            self.reality(spiderX='a' * 256)


class XhttpBounds(unittest.TestCase):
    def options(self, **xray):
        return OPTIONS | {'transport': 'xhttp', 'domain': 'node.example.test', 'core': 'fork', 'xray': xray}

    def test_padding_range_cannot_start_at_zero(self):
        for value in ('0-100', '00-1'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                node_xray.settings({'xhttp': {'extra': {'xPaddingBytes': value}}}, 'fork', 'xhttp')
        for value in ('0', '0-0', '1-100', '100-1000'):
            with self.subTest(value=value):
                node_xray.settings({'xhttp': {'extra': {'xPaddingBytes': value}}}, 'fork', 'xhttp')

    def test_smux_wins_over_mux_cool_on_one_outbound(self):
        outbound = node.export_profile(self.options(smux={'enabled': True}, xhttp={'mux': True}), HOST, KEYS)['outbound']
        self.assertIn('smux', outbound)
        self.assertNotIn('mux', outbound)
        alone = node.export_profile(self.options(xhttp={'mux': True}), HOST, KEYS)['outbound']
        self.assertTrue(alone['mux']['enabled'])


if __name__ == '__main__':
    unittest.main()
