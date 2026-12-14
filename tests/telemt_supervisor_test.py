import fcntl
import os
import signal
import subprocess
import tempfile
import time
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


class TelemtSupervisorTest(unittest.TestCase):
    def test_saved_state_restart_lock_and_disable(self):
        # Настоящие процессы и flock; отдельное имя исключает pkill рабочего TeleMT.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'logs').mkdir()
            (root / 'telemt').mkdir()
            (root / 'public').write_text('fixture')
            name = 'tmtest' + str(os.getpid())
            core = root / 'core'
            core.write_text('#!/usr/bin/env python3\nimport ctypes,time\n'
                            f'ctypes.CDLL(None).prctl(15, b"{name}", 0, 0, 0)\n'
                            'while True: time.sleep(1)\n')
            core.chmod(0o700)
            script = (ROOT / 'scripts/start_telemt.sh').read_text()
            for old, new in [('/root/.ssh/authorized_keys', root / 'authorized'),
                             ('/ssh/key.pub', root / 'public'), ('ssh-keygen -A', 'true'),
                             ('/usr/sbin/sshd', 'true'), ('/telemt/', str(root / 'telemt') + '/'),
                             ('/logs', root / 'logs'), ('pgrep -x telemt', 'pgrep -x ' + name),
                             ('= telemt ]', '= ' + name + ' ]'),
                             ('pkill -TERM -x telemt', 'pkill -TERM -x ' + name),
                             ('telemt run', str(core) + ' run')]:
                script = script.replace(old, str(new))
            config = root / 'telemt/telemt.toml'
            state = root / 'telemt/service-enabled'
            secret = 'ab' * 16
            users = '[general]\nuse_middle_proxy = false\n\n[access.users]\n"alice" = "%s"\n' % secret
            # Конфигурация прежней версии бота: show_link печатал ссылки с секретом.
            config.write_text('show_link = ["alice"]\n\n' + users)
            # Журнал прежней версии: ссылка с секретом и права 0644.
            log = root / 'logs/telemt'
            log.write_text('Classic: tg://proxy?server=203.0.113.10&port=443&secret=%s\n' % secret)
            log.chmod(0o644)

            def pids():
                result = subprocess.run(['pgrep', '-x', name], capture_output=True, text=True)
                alive = []
                for pid in result.stdout.split():
                    try:
                        if Path('/proc', pid, 'stat').read_text().split(') ')[1][0] != 'Z':
                            alive.append(int(pid))
                    except (FileNotFoundError, ProcessLookupError):
                        pass  # Процесс мог завершиться между pgrep и чтением stat.
                return alive

            def wait_for(predicate):
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if predicate():
                        return
                    time.sleep(.05)
                self.fail('Супервизор не достиг ожидаемого состояния')

            inode = log.stat().st_ino
            with (root / 'logs/.lock.telemt').open('w') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                process = subprocess.Popen(['sh', '-c', script], start_new_session=True,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                try:
                    time.sleep(1.2)
                    self.assertEqual([], pids(), 'Запуск ждёт блокировку Bot::restartTelemt')
                    self.assertEqual(0o600, log.stat().st_mode & 0o777, 'Журнал закрыт для остальных')
                    self.assertEqual(inode, log.stat().st_ino, 'Очистка сохраняет inode примонтированного журнала')
                    self.assertNotIn(secret, log.read_text(), 'Секрет из старых строк журнала вычищен')
                    fcntl.flock(lock, fcntl.LOCK_UN)
                    wait_for(lambda: len(pids()) == 1)  # Старый конфиг без нового флага.
                    self.assertNotIn('show_link', config.read_text(), 'Старый show_link заменён до запуска')
                    self.assertIn('[general.links]\nshow = []\n', config.read_text())
                    self.assertIn('"alice" = "%s"' % secret, config.read_text(), 'Пользователи сохранены')
                    first = pids()[0]
                    time.sleep(1.2)
                    self.assertEqual([first], pids(), 'Работающий процесс не дублируется')
                    # Ядро не должно удерживать общую блокировку после запуска.
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    fcntl.flock(lock, fcntl.LOCK_UN)
                    os.kill(first, signal.SIGKILL)
                    # Один снимок: между двумя вызовами pids() новый процесс мог смениться.
                    wait_for(lambda: (lambda alive: len(alive) == 1 and alive[0] != first)(pids()))
                    state.write_text('0\n')
                    wait_for(lambda: not pids())
                    time.sleep(1.2)
                    self.assertEqual([], pids(), 'Отключённый сервис остаётся выключенным')
                    state.write_text('1\n0\n')
                    time.sleep(1.2)
                    self.assertEqual([], pids(), 'Повреждённый флаг не включает службу')
                    state.write_text('1')
                    wait_for(lambda: len(pids()) == 1)  # Флаг без завершающего перевода строки.
                    state.write_text('')
                    wait_for(lambda: not pids())
                    state.write_text('1\n\n')
                    wait_for(lambda: len(pids()) == 1)
                    state.write_text('invalid\n')
                    wait_for(lambda: not pids())
                    current = config.read_text()
                    config.write_text('[general]\nuse_middle_proxy = false\n\n[access.users]\n# "alice" = "x"\n\n[access.user_enabled]\nalice = true\n')
                    state.write_text('1\n')
                    time.sleep(1.2)
                    self.assertEqual([], pids(), 'Без пользователей ядро не стартует')
                    config.write_text(current.replace('"alice" =', 'alice ='))
                    wait_for(lambda: len(pids()) == 1)  # Ключ TOML без кавычек — тоже пользователь.
                    fcntl.flock(lock, fcntl.LOCK_EX)
                    time.sleep(1.2)  # Очередная итерация ждёт тот же лок, что и бот.
                    process.terminate()
                    fcntl.flock(lock, fcntl.LOCK_UN)
                    process.wait(timeout=5)
                    self.assertEqual(0, process.returncode)
                    self.assertEqual([], pids(), 'SIGTERM не оставляет поздний запуск ядра')
                finally:
                    fcntl.flock(lock, fcntl.LOCK_UN)
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=5)


if __name__ == '__main__':
    unittest.main()
