#!/usr/bin/env python3
"""Остановка контейнера доходит до VPN-службы, и та прощается с клиентами."""
import os
import pathlib
import signal
import subprocess
import tempfile
import time
import unittest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / 'scripts'


class ContainerStopTest(unittest.TestCase):
    def stop(self, script):
        text = (SCRIPTS / script).read_text()
        ending = text[text.index("\ntrap '"):]
        with tempfile.TemporaryDirectory() as directory:
            box = pathlib.Path(directory)
            # Служба завершается не сразу: pgrep находит её ещё один раз.
            (box / 'pkill').write_text('#!/bin/sh\necho "kill $2" >> "$BOX/log"\n')
            (box / 'pgrep').write_text('#!/bin/sh\necho "wait $2" >> "$BOX/log"\n[ -e "$BOX/seen" ] && exit 1\n: > "$BOX/seen"\n')
            for name in ('pkill', 'pgrep'):
                (box / name).chmod(0o755)
            process = subprocess.Popen(['sh', '-c', ending], start_new_session=True,
                                       env=dict(os.environ, BOX=directory, PATH=directory + ':' + os.environ['PATH']))
            try:
                time.sleep(0.5)
                self.assertIsNone(process.poll(), 'контейнер должен работать до остановки')
                process.terminate()
                self.assertEqual(process.wait(5), 0)
            finally:
                os.killpg(process.pid, signal.SIGKILL)
            return (box / 'log').read_text().split('\n')[:-1]

    def test_openvpn_warns_clients(self):
        self.assertEqual(self.stop('start_ovpn.sh'), ['kill openvpn', 'wait openvpn', 'wait openvpn'])

    def test_l2tp_closes_before_its_ipsec(self):
        self.assertEqual(self.stop('start_ipsec.sh'), ['kill xl2tpd', 'kill charon', 'wait charon', 'wait charon'])


if __name__ == '__main__':
    unittest.main()
