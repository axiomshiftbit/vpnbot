"""Адрес сервера после перезагрузки: cron запускает make r раньше, чем поднимется сеть.

Найдено 2027-01-02: пустой адрес уходил вложенным make аргументом IP=, цикл
update.sh наследовал его в MAKEFLAGS, и контейнеры пересоздавались без адреса
при каждом обновлении до следующей перезагрузки — профили со строгим DNS
отвечали 503.
"""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]


class HostIp(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name in ('bin', 'scripts', 'update'):
            (self.root / name).mkdir()
        shutil.copy2(ROOT / 'makefile', self.root / 'makefile')
        shutil.copy2(ROOT / 'scripts/host_ip.sh', self.root / 'scripts/host_ip.sh')
        (self.root / '.env').write_text('IP=\n')
        self.program('sleep', 'exit 0')

    def program(self, name, body):
        path = self.root / 'bin' / name
        path.write_text('#!/bin/sh\n' + body + '\n')
        path.chmod(0o700)

    def env(self, **extra):
        env = {k: v for k, v in os.environ.items() if k not in ('IP', 'MAKEFLAGS', 'MAKEOVERRIDES', 'MAKELEVEL')}
        return env | {'PATH': f"{self.root / 'bin'}:{env['PATH']}"} | extra

    def host_ip(self):
        return subprocess.run(['sh', 'scripts/host_ip.sh'], cwd=self.root, env=self.env(),
                              capture_output=True, text=True, timeout=20, check=True).stdout.strip()

    def test_waits_for_the_network_after_boot(self):
        self.program('hostname', 'echo x >> calls; [ "$(wc -l < calls)" -lt 4 ] || echo "203.0.113.5 2001:db8::5"')
        self.assertEqual('203.0.113.5', self.host_ip())

    def test_gives_up_without_a_network(self):
        self.program('hostname', 'echo x >> calls')
        self.assertEqual('', self.host_ip())
        self.assertEqual(61, len((self.root / 'calls').read_text().split()))

    def test_nat_address_is_asked_again_while_the_route_appears(self):
        self.program('hostname', 'echo 10.0.0.4')
        self.program('curl', 'echo x >> asked; [ "$(wc -l < asked)" -ge 3 ] && echo 203.0.113.9')
        self.assertEqual('203.0.113.9', self.host_ip())
        self.program('curl', 'echo "<html>limit</html>"')
        self.assertEqual('10.0.0.4', self.host_ip())

    def make(self, *arguments, **extra):
        (self.root / 'show.mk').write_text('show:\n\t@echo "[$(IP)] [$$IP]"\n')
        return subprocess.run(['make', '-s', '--no-print-directory', '-f', 'makefile', '-f', 'show.mk', 'show', *arguments],
                              cwd=self.root, env=self.env(**extra), capture_output=True, text=True, timeout=20, check=True).stdout.strip()

    def test_empty_argument_does_not_hide_the_address(self):
        self.program('hostname', 'echo 203.0.113.5')
        self.assertEqual('[203.0.113.5] [203.0.113.5]', self.make())
        self.assertEqual('[203.0.113.5] [203.0.113.5]', self.make('IP='))
        # Так выглядит окружение цикла update.sh, запущенного прежним makefile без сети.
        self.assertEqual('[203.0.113.5] [203.0.113.5]', self.make(MAKEFLAGS=' -- IP=', MAKEOVERRIDES='${-*-command-variables-*-}'))
        self.assertEqual('[198.51.100.9] [198.51.100.9]', self.make('IP=198.51.100.9'))

    def test_update_loop_does_not_inherit_the_address(self):
        self.program('hostname', 'echo 203.0.113.5')
        (self.root / 'update/update.sh').write_text('printf "%s|%s" "$MAKEFLAGS" "$MAKEOVERRIDES" > seen.tmp; mv seen.tmp seen\n')
        subprocess.run(['make', '-s', 'preup', 'IP=203.0.113.5'], cwd=self.root, env=self.env(),
                       capture_output=True, timeout=20, check=True)
        deadline = time.monotonic() + 5
        while not (self.root / 'seen').exists() and time.monotonic() < deadline:
            time.sleep(.05)
        self.assertEqual('|', (self.root / 'seen').read_text())


if __name__ == '__main__':
    unittest.main()
