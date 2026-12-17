"""Persistent apply worker, including the handoff to the Bash update controller."""
import fcntl
import importlib.util
import os
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts/protocol_modules.py'
spec = importlib.util.spec_from_file_location('modules', SCRIPT)
modules = importlib.util.module_from_spec(spec)
spec.loader.exec_module(modules)


class WorkerTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for directory in ('update', 'scripts', 'config/protocols/tuic'):
            (self.root / directory).mkdir(parents=True)
        self.pipe = self.root / 'update/pipe'
        self.pipe.touch()
        self.calls = []
        self.now = 0

    def run_worker(self, change=None, during=None):
        def sleep(seconds):
            self.assertGreater(seconds, 0)
            self.assertLessEqual(seconds, 1)
            self.now += seconds
            self.assertLessEqual(self.now, 301)
            if change:
                change(self.now)

        def apply(root):
            self.calls.append(self.now)
            if during:
                during()

        with patch.object(modules.time, 'sleep', sleep), \
             patch.object(modules.time, 'monotonic', lambda: self.now), \
             patch.object(modules, 'apply_once', apply):
            return modules.watch_apply(self.root, os.getppid(), '')

    def test_bounded_lifetime_and_ten_second_heartbeat(self):
        self.run_worker()
        self.assertEqual(list(range(0, 300, 10)), self.calls)
        self.assertEqual(300, self.now)

    def test_commands_preempt_periodic_apply_and_stay_in_queue(self):
        for request in (self.pipe, self.root / 'update/release-check'):
            self.calls.clear()
            self.now = 0
            self.run_worker(lambda t: request.write_text('2') if t == 10 else None)
            self.assertEqual([0], self.calls)
            self.assertEqual('2', request.read_text())
            self.assertEqual(10, self.now)
            request.unlink()
            self.pipe.touch()

    def test_command_queued_before_start_or_during_apply(self):
        self.pipe.write_text('2')
        self.run_worker()
        self.assertFalse(self.calls)
        self.pipe.write_text('')
        self.run_worker(during=lambda: self.pipe.write_text('1'))
        self.assertEqual([0], self.calls)
        self.assertLessEqual(self.now, 1)
        self.assertEqual('1', self.pipe.read_text())

    def test_change_during_apply_is_seen_on_next_tick(self):
        request = self.root / 'config/port-apply.request.json'
        self.run_worker(lambda t: self.pipe.write_text('1') if t == 3 else None,
                        lambda: request.touch() if len(self.calls) == 1 else None)
        self.assertEqual([0, 1], self.calls)

    def test_inventory_can_run_after_three_normal_passes(self):
        checked = []

        def inventory():
            # apply_modules records checked_at only after Docker responds.
            if not checked or self.now - checked[-1] >= 30:
                self.now += .25
                checked.append(self.now)
            if len(self.calls) == 4:
                self.pipe.write_text('2')

        self.run_worker(during=inventory)
        self.assertEqual([.25, 30.5], checked)

    def test_slow_apply_does_not_catch_up_skipped_ticks(self):
        def slow():
            if len(self.calls) == 1:
                self.now += 15
            else:
                self.pipe.write_text('2')

        self.run_worker(during=slow)
        self.assertEqual([0, 16], self.calls)

    def test_creation_atomic_replacement_and_removal(self):
        desired = self.root / 'config/protocols/tuic/desired.json'

        def change(t):
            if t == 1:
                desired.write_text('a')
            elif t == 2:
                other = desired.with_suffix('.tmp')
                other.write_text('b')
                os.utime(other, ns=(desired.stat().st_mtime_ns,) * 2)
                other.replace(desired)
            elif t == 3:
                desired.unlink()
            elif t == 4:
                self.pipe.write_text('1')

        self.run_worker(change)
        self.assertEqual([0, 1, 2, 3], self.calls)

    def test_new_version_or_code_returns_to_bash_before_apply(self):
        for name in ['override.env', 'scripts/protocol_modules.py', 'update/update.sh', 'update/image-bundle.json']:
            with self.subTest(name=name):
                self.calls.clear()
                self.now = 0
                self.run_worker(lambda t: (self.root / name).touch() if t == 10 else None)
                self.assertEqual(10, self.now)
                self.assertEqual([0], self.calls)
                (self.root / name).unlink()

    def test_version_changed_during_process_start(self):
        (self.root / 'override.env').write_text('VER=fresh\n')
        with patch.object(modules, 'apply_once') as attempt:
            self.assertEqual(modules.RETURN_TO_UPDATE, modules.watch_apply(self.root, os.getppid(), ''))
            attempt.assert_not_called()

    def test_failure_returns_to_controller(self):
        def busy():
            raise BlockingIOError
        with self.assertRaises(BlockingIOError):
            self.run_worker(during=busy)
        self.assertEqual([0], self.calls)

    def test_apply_command_still_one_shot_and_orphan_does_nothing(self):
        status = self.root / modules.PORT_STATUS
        (self.root / 'config/port-apply.firewall.json').touch()
        cmd = ['python3', '-IB', str(SCRIPT), 'apply']
        subprocess.run(cmd, cwd=self.root, check=True, timeout=5)
        self.assertTrue(status.exists())
        status.unlink()
        subprocess.run(cmd + ['--watch', '0', ''], cwd=self.root, check=True, timeout=5)
        self.assertFalse(status.exists())


class ControllerTests(unittest.TestCase):
    """Real Bash, worker, per-pass lock and heartbeat. No Docker or Telegram."""

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for directory in ('update', 'scripts', 'config'):
            (self.root / directory).mkdir()
        (self.root / 'update/update.sh').write_bytes((ROOT / 'update/update.sh').read_bytes())
        self.override = self.root / 'override.env'
        self.override.write_text('VER=first\n')
        self.events = self.root / 'events'
        self.lock = self.root / 'update/protocol-services.lock'
        # Replace only the outer probes, keep the real command line and fork.
        shim = """
def apply_modules(root):
    with open(root / 'events', 'a') as stream:
        print(os.environ['VER'], os.getppid(), os.getpid(), file=stream)
    if (root / 'hold').exists():
        until = time.monotonic() + 10
        while (root / 'hold').exists() and time.monotonic() < until:
            time.sleep(.02)

def firewall_report(root, force=False):
    pass
"""
        entry = 'if __name__ == "__main__":'
        code = SCRIPT.read_text()
        self.assertEqual(1, code.count(entry))
        (self.root / 'scripts/protocol_modules.py').write_text(code.replace(entry, shim + '\n' + entry))
        self.status = self.root / modules.PORT_STATUS
        docker = self.root / 'scripts/docker'
        docker.write_text('#!/bin/sh\ncase "$1" in\n'
                          '  ps) echo php-test ;;\n'
                          '  inspect) cat container-version ;;\n'
                          'esac\n')
        docker.chmod(0o755)
        env = dict(os.environ, PATH=str(docker.parent) + os.pathsep + os.environ['PATH'])
        self.proc = subprocess.Popen(['bash', 'update/update.sh'], cwd=self.root, start_new_session=True,
                                     env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(self.stop)
        self.wait(self.status.exists)

    def stop(self):
        (self.root / 'hold').unlink(missing_ok=True)
        if self.proc.poll() is not None:
            return
        try:
            os.killpg(self.proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        self.proc.wait(timeout=5)

    def wait(self, ready, seconds=5):
        deadline = time.monotonic() + seconds
        while not ready():
            if time.monotonic() > deadline:
                self.fail('controller timed out')
            time.sleep(.03)

    def rows(self):
        return [line.split() for line in self.events.read_text().splitlines()]

    def test_reuse_new_version_and_pending_commands(self):
        # The controller must not hold the module lock while idle.
        self.wait(lambda: self.lock_free(self.lock))
        first = self.rows()[0]
        self.assertNotEqual(str(self.proc.pid), first[1])
        (self.root / 'config/nginx.conf').touch()
        self.wait(lambda: len(self.rows()) >= 2)
        second = self.rows()[1]
        self.assertEqual(first[:2], second[:2])
        self.assertNotEqual(first[2], second[2])
        self.override.write_text('VER=second\n')
        self.wait(lambda: len(self.rows()) >= 3)
        third = self.rows()[2]
        self.assertEqual('second', third[0])
        self.assertNotEqual(second[1], third[1])
        request = self.root / 'update/release-check'
        request.write_text('invalid')
        self.wait(lambda: not request.exists())
        pipe = self.root / 'update/pipe'
        pipe.write_text('invalid')
        self.wait(lambda: not pipe.read_text())

    def test_compose_change_rechecks_running_version(self):
        version = self.root / 'container-version'
        version.write_text('VER=running1\n')
        self.override.unlink()
        self.wait(lambda: len(self.rows()) >= 2)
        self.assertEqual('running1', self.rows()[1][0])
        version.write_text('VER=running2\n')
        (self.root / 'docker-compose.yml').touch()
        self.wait(lambda: len(self.rows()) >= 3)
        self.assertEqual('running2', self.rows()[2][0])

    def test_busy_lock_retries_once_and_leaves_the_worker_stoppable(self):
        with self.lock.open('a') as handle:
            fcntl.flock(handle, fcntl.LOCK_EX)
            (self.root / 'config/upstream.conf').touch()
            worker = Path('/proc') / self.rows()[0][1]
            self.wait(lambda: not worker.exists())
            self.assertEqual(1, len(self.rows()))
        self.wait(lambda: len(self.rows()) > 1)
        # The retry is a direct child of Bash, not another resident worker.
        self.assertEqual(str(self.proc.pid), self.rows()[1][1])
        self.assertTrue(self.status.exists())

    def test_orphan_releases_controller_lock_after_active_apply(self):
        hold = self.root / 'hold'
        hold.touch()
        (self.root / 'config/nginx.conf').touch()
        self.wait(lambda: len(self.rows()) >= 2)
        self.proc.terminate()
        self.proc.wait(timeout=5)
        lock = self.root / 'update/.lock'
        self.assertFalse(self.lock_free(lock))
        hold.unlink()
        self.wait(lambda: self.lock_free(lock))
        self.assertEqual(2, len(self.rows()))

    @staticmethod
    def lock_free(path):
        with path.open('a') as handle:
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                return False
            return True


if __name__ == '__main__':
    unittest.main()
