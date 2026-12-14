"""start_call.sh with fake creators: links and call identifiers never reach the
container log or the device state file, a failing device does not restart the
others, the state file stays bounded while a creator runs, and every run is
marked so the bot can tell a running call from a stopped one."""
import json
import os
import signal
import stat
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'scripts' / 'start_call.sh'

FAKE = r'''#!/bin/sh
while [ $# -gt 0 ]; do
    case "$1" in --write-file) wf=$2; shift ;; --vk-link) link=$2; shift ;; esac
    shift
done
id=$(basename "$wf" .link)
echo "start ${link:-none}" >> "$FAKE_DIR/$id.starts"
[ -n "${link:-}" ] || link="https://vk.com/call/join/SECRETLINK$id"
echo "[auth] Joining existing call token=SECRETTOKEN$id" >&2
echo "[auth] call_id: SECRETCALL$id" >&2
echo '{"room":"SECRETJSON"}'
echo "Room: SECRETCAPITAL"
echo "  CALL CREATED"
[ "$id" != aaaa0001 ] || printf '%0140000d\n' 1
echo "  join_link: $link"
printf '%s\n' "$link" >> "$wf"
echo "[obf] key-source=\"$link\" localEpoch=0x00000001" >&2
case "$id" in
    dead0001) exit 1 ;;
    f100d001) i=0; while [ $i -lt 4000 ]; do echo "noise $i padding padding padding padding padding padding"; echo "  CALL CREATED"; i=$((i+1)); done; exec sleep 100 ;;
    *) exec sleep 100 ;;
esac
'''


def drop_privileges():
    if os.geteuid() == 0:
        os.setgroups([])
        os.setgid(65534)
        os.setuid(65534)


class InactivePlatformTest(unittest.TestCase):
    def test_removed_device_state_is_cleaned_without_cookies(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            root.chmod(0o755)
            state = root / 'state'
            state.mkdir()
            state.chmod(0o777)
            script = root / 'start_call.sh'
            script.write_text(SCRIPT.read_text())
            conf = root / 'call.json'
            conf.write_text(json.dumps({'platform': 'vk', 'devices': [{'id': 'aaaa0001'}]}))
            for item in (script, conf):
                item.chmod(0o644)
            for suffix in ('link', 'out'):
                for device in ('aaaa0001', 'bbbb0002'):
                    (state / f'{device}.{suffix}').touch()
            env = dict(os.environ, CALL_DIR=tmp, CALL_STATE=str(state), CALL_TICK='1')
            proc = subprocess.Popen(['sh', str(script)], env=env, preexec_fn=drop_privileges,
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                end = time.monotonic() + 5
                while not (state / 'call.log').exists() and time.monotonic() < end:
                    time.sleep(0.05)
                self.assertTrue((state / 'call.log').exists())
                for suffix in ('link', 'out'):
                    self.assertTrue((state / f'aaaa0001.{suffix}').exists())
                    self.assertFalse((state / f'bbbb0002.{suffix}').exists())
            finally:
                proc.terminate()
                proc.wait(timeout=5)


class StartCallTest(unittest.TestCase):
    def setUp(self):
        # Другие тесты набора ставят umask 077: файлы от root тогда не прочтёт nobody.
        self.addCleanup(os.umask, os.umask(0o022))
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        os.chmod(base, 0o777)
        self.call, self.state, self.fake, self.bin = (base / n for n in ('call', 'state', 'fake', 'bin'))
        for d in (self.call, self.state, self.fake, self.bin):
            d.mkdir()
            os.chmod(d, 0o777)
        # A copy: under root the script runs as nobody, and the checkout may be unreadable to it.
        script = base / 'start_call.sh'
        script.write_text(SCRIPT.read_text())
        creator = self.bin / 'headless-vk-creator'
        creator.write_text(FAKE)
        creator.chmod(0o755)
        devices = [{'id': i, 'name': i} for i in ('aaaa0001', 'dead0001', 'f100d001')]
        (self.call / 'call.json').write_text(json.dumps({'platform': 'vk', 'devices': devices}))
        (self.call / 'cookies-vk.json').write_text('[]\n')
        env = dict(os.environ, CALL_DIR=str(self.call), CALL_STATE=str(self.state), CALL_TICK='1',
                   FAKE_DIR=str(self.fake), PATH=f'{self.bin}:{os.environ["PATH"]}')
        # The log goes to a file: Docker drains the container output, an unread pipe would stall it.
        log = base / 'log'
        with open(log, 'wb') as sink:
            self.proc = subprocess.Popen(['sh', str(script)], env=env, stdout=sink, stderr=subprocess.STDOUT,
                                         preexec_fn=drop_privileges, start_new_session=True)
        time.sleep(9)
        self.proc.send_signal(signal.SIGTERM)
        try:
            self.proc.wait(timeout=15)
            self.log = log.read_text(errors='replace')
        finally:
            if self.proc.poll() is None:
                os.killpg(self.proc.pid, signal.SIGKILL)
                self.proc.wait()
        time.sleep(0.3)
        self.leftover = subprocess.run(['pgrep', '-f', str(self.bin)], capture_output=True, text=True).stdout.split()

    def tearDown(self):
        for pid in self.leftover:
            try:
                os.kill(int(pid), signal.SIGKILL)
            except (ProcessLookupError, ValueError):
                pass
        self.tmp.cleanup()

    def starts(self, device):
        path = self.fake / f'{device}.starts'
        return path.read_text().splitlines() if path.exists() else []

    def out(self, device):
        path = self.state / f'{device}.out'
        return path.read_text(errors='replace') if path.exists() else ''

    def test_supervisor(self):
        with self.subTest('01: no link or call identifier in the container log or state files'):
            history = (self.state / 'call.log').read_text()
            self.assertIn('CALL CREATED', history)
            self.assertIn('exit 1', history)
            text = history + self.log + ''.join(self.out(d) for d in ('aaaa0001', 'dead0001', 'f100d001'))
            self.assertFalse('SECRET' in text, f"secret in output: {text.count('SECRET')} times")
            self.assertIn('CALL CREATED', self.out('aaaa0001'))
        with self.subTest('18: a failing device does not restart the others'):
            self.assertGreaterEqual(len(self.starts('dead0001')), 3)
            self.assertEqual(len(self.starts('aaaa0001')), 1)
        with self.subTest('05: a restart rejoins the saved call'):
            starts = self.starts('dead0001')
            self.assertTrue(starts and all(s == 'start https://vk.com/call/join/SECRETLINKdead0001' for s in starts[1:]))
            lines = (self.state / 'dead0001.link').read_text().splitlines()
            self.assertLessEqual(len(lines), 2)
        with self.subTest('26: the state file stays bounded while a creator runs'):
            size = (self.state / 'f100d001.out').stat().st_size
            self.assertLessEqual(size, 65536)
            self.assertLessEqual((self.state / 'aaaa0001.out').stat().st_size, 65536)
        with self.subTest('26: after the file restarts, the running call still reads as created'):
            text = self.out('f100d001')
            self.assertNotIn('noise', text)
            self.assertGreater(text.count('CALL CREATED'), 1)
            self.assertIn('CALL CREATED', text[text.rindex('== start'):])
        with self.subTest('25: every run is marked, an exit is recorded'):
            self.assertTrue(self.out('aaaa0001').startswith('== start'))
            self.assertIn('== exit', self.out('dead0001'))
        with self.subTest('TERM stops every creator'):
            self.assertEqual(self.proc.returncode, 0)
            self.assertEqual(self.leftover, [])
            self.assertIn('== exit', self.out('aaaa0001'))
        with self.subTest('state files stay private to the container user'):
            for f in self.state.iterdir():
                self.assertFalse(f.stat().st_mode & stat.S_IROTH, f.name)


if __name__ == '__main__':
    unittest.main()
