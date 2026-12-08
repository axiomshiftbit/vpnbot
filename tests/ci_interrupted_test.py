"""A fresh runner may repeat an interrupted check without accepting a failed test."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import ci_native_clients as clients
import ci_retry_interrupted as retry
from image_bundle import IMAGES, REGISTRY, canonical


SHA = 'a' * 40
LAYER = 'sha256:' + 'b' * 64
BUNDLE = dict(schema=1, source=SHA, run=8, attempt=1, state_epoch=1,
              images={name: REGISTRY + name + '@' + LAYER for name in IMAGES})
RUN = dict(id=8, head_repository={'full_name': retry.PUBLIC_REPO}, path='.github/workflows/images.yml',
           event='workflow_dispatch', head_branch='dev', status='completed', conclusion='failure',
           run_attempt=1, head_sha=SHA)
MARK = 'Подтверждено прерывание теста'
CORE = 'Стенд native stand-before'


def job(name='native (stand-before)', result='failure', steps=()):
    return dict(name=name, status='completed', conclusion=result,
                steps=[dict(name=n, conclusion=v) for n, v in steps])


class RetryTest(unittest.TestCase):
    def test_only_current_trusted_first_attempt(self):
        self.assertTrue(retry.eligible(RUN, retry.PUBLIC_REPO, SHA))
        self.assertTrue(retry.eligible(RUN | {'event': 'schedule', 'head_branch': 'master'}, retry.PUBLIC_REPO, SHA))
        for override in (dict(event='pull_request'), dict(event='schedule'), dict(head_repository=None),
                         dict(head_repository={'full_name': 'fork/test'}), dict(run_attempt=2),
                         dict(status='queued'), dict(conclusion='cancelled'), dict(conclusion='success'),
                         dict(head_branch='feature'), dict(path='.github/workflows/tests.yml')):
            with self.subTest(override=override):
                self.assertFalse(retry.eligible(RUN | override, retry.PUBLIC_REPO, SHA))
        self.assertFalse(retry.eligible(RUN, retry.PUBLIC_REPO, 'b' * 40))
        self.assertFalse(retry.eligible(RUN, 'fork/test', SHA))

    def test_job_setup_transfer_and_explicit_interrupt(self):
        cases = [job('tests / tests', 'startup_failure'), job('security (php)', 'timed_out'),
                 job('bundle', 'timed_out'), job('native-gate', 'timed_out'),
                 job('build (php)', steps=[('Set up job', 'failure')]),
                 job(steps=[('Run ./.github/actions/download-artifact', 'failure')]),
                 job('native (isolated-managed-node)', steps=[('Стенд native isolated-managed-node', 'failure'), (MARK, 'success')]),
                 job('native (all)', steps=[('Стенд native all', 'failure'), (MARK, 'success')]),
                 job('build-order', 'timed_out'), job('native-order', 'startup_failure'),
                 job('native-clients', steps=[('Подготовить тестовые клиенты для всех стендов', 'failure'), (MARK, 'success')]),
                 job(steps=[(CORE, 'failure'), (MARK, 'success')])]
        for test in cases:
            with self.subTest(case=test):
                self.assertTrue(retry.recoverable([job('promote', 'success'), test, job('publish', 'skipped')], lambda _: False))

    def test_assertion_security_cancel_or_publication_blocks_repeat(self):
        timeout = job('native (isolated-a)', 'timed_out')
        cases = [job(steps=[(CORE, 'failure'), (MARK, 'skipped')]),
                 job('security (php)', steps=[('Проверка CVE точного digest', 'failure')]),
                 job('native-clients', steps=[('Подготовить тестовые клиенты для всех стендов', 'failure')]),
                 job('bundle', steps=[('Секреты и приметы установки в файлах репозитория', 'failure')]),
                 job('native-gate', steps=[('Объединить результаты', 'failure')]),
                 job('tests / tests', 'cancelled'), job('publish', 'failure'), job('release', 'success'),
                 job('promote', 'failure'), job('unknown', 'timed_out'), job() | {'status': 'in_progress'},
                 job(result='timed_out', steps=[(CORE, 'failure')])]
        for case in cases:
            with self.subTest(case=case):
                self.assertFalse(retry.recoverable([timeout, case], lambda _: False))
        self.assertFalse(retry.recoverable([], lambda _: True))
        self.assertFalse(retry.recoverable([job(result='success')], lambda _: True))

    def simulate(self, directory, jobs, *, refs=(SHA, SHA, SHA), notes=(), live=RUN, result=0, request_error=None):
        path = directory / 'event.json'
        path.write_bytes(canonical({'repository': {'private': False}, 'workflow_run': RUN}))
        refs = iter(refs)
        def read(route):
            if '/git/ref/' in route:
                return {'object': {'sha': next(refs)}}
            if '/attempts/1/jobs?' in route:
                return {'total_count': len(jobs), 'jobs': jobs}
            if '/annotations?' in route:
                return notes
            return live
        with patch.dict(os.environ, {'GITHUB_REPOSITORY': retry.PUBLIC_REPO, 'GITHUB_EVENT_PATH': str(path)}), \
                patch.object(retry, 'read_api', side_effect=read), \
                patch.object(retry.subprocess, 'run', side_effect=request_error,
                             return_value=subprocess.CompletedProcess([], result)) as post:
            try:
                retry.main()
            finally:
                self.requests = [v.args[0] for v in post.call_args_list]
        return self.requests

    def test_one_post_and_branch_checked_again(self):
        timeout = [job(result='timed_out')]
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            posts = self.simulate(root, timeout)
            self.assertEqual(posts, [['gh', 'api', '--method', 'POST',
                                      '/repos/' + retry.PUBLIC_REPO + '/actions/runs/8/rerun-failed-jobs']])
            self.assertFalse(self.simulate(root, timeout, refs=(SHA, 'b' * 40)))
            for changed in ({'run_attempt': 2}, {'id': 9}, {'head_branch': 'master'}):
                self.assertFalse(self.simulate(root, timeout, live=RUN | changed))
            with self.assertRaises(RuntimeError):
                self.simulate(root, timeout, request_error=subprocess.TimeoutExpired('gh', 45))
            self.assertEqual(len(self.requests), 1)

    def test_only_hosted_platform_annotations_may_stand_for_lost_runner(self):
        check = 'https://api.github.com/repos/' + retry.PUBLIC_REPO + '/check-runs/123'
        task = job(steps=[(CORE, 'failure')]) | {'check_run_url': check}
        platform = dict(annotation_level='failure', path='.github',
                        message='The hosted runner lost communication with the server.')
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            self.assertTrue(self.simulate(root, [task], notes=[platform]))
            for notes in ([], [platform | {'path': 'app/script'}], [platform] * 100,
                          [platform, platform | {'message': 'Assertion failed'}]):
                self.assertFalse(self.simulate(root, [task], notes=notes))
            self.assertFalse(self.simulate(root, [task | {'check_run_url': check + '/else'}], notes=[platform]))

    def test_shell_keeps_status_and_writes_only_the_constant_signal(self):
        with tempfile.TemporaryDirectory() as t:
            output = Path(t) / 'out'
            for code in (0, 1, 2, 75, 124, 137, 143):
                output.write_text('')
                p = subprocess.run(['sh', str(ROOT / 'scripts/ci_record_interruption.sh'),
                                    'sh', '-c', 'exit "$1"', 'test', str(code)],
                                   env={'PATH': os.defpath, 'GITHUB_OUTPUT': str(output)}, capture_output=True)
                self.assertEqual((p.returncode, p.stdout, p.stderr), (code, b'', b''))
                self.assertEqual(output.read_text(), 'interrupted=true\n' if code in (75, 137, 143) else '')

    def test_worker_signal_timeout_and_real_assertion_have_distinct_exits(self):
        import shutil
        with tempfile.TemporaryDirectory() as t:
            work = Path(t)
            shutil.copy(ROOT / 'tests/integration/suite/isolated.py', work)
            (work / 'manifest').write_bytes(canonical(BUNDLE))
            (work / 'isolated_cases.py').write_text(
                "from pathlib import Path\nimport sys\nROOT=Path(__file__).parent\n"
                "CASES=['signal','shellkill','shellterm','tempfail','timeout','assertion','normal']\n"
                "def run_case(name, ctx):\n"
                " if name=='assertion': ctx['check']('native','assertion',False)\n"
                " if name=='signal': ctx['run'](name,[sys.executable,'-c','import os,signal;os.kill(os.getpid(),signal.SIGTERM)'])\n"
                " if name in ('shellkill','shellterm'): ctx['run'](name,[sys.executable,'-c','import sys;sys.exit('+('137' if name=='shellkill' else '143')+')'])\n"
                " if name=='tempfail': ctx['run'](name,[sys.executable,'-c','import os;raise SystemExit(os.EX_TEMPFAIL)'])\n"
                " if name=='timeout': ctx['run'](name,[sys.executable,'-c','import time;time.sleep(10)'],timeout=0.15)\n"
                " if name=='normal': ctx['check']('native','normal',True)\n")
            for name, expected in [('signal', 75), ('shellkill', 75), ('shellterm', 75), ('tempfail', 75), ('timeout', 75),
                                   ('assertion', 1), ('normal', 0)]:
                dest = work / name
                dest.mkdir()
                process = subprocess.run([sys.executable, str(work / 'isolated.py'), '--checkout', str(ROOT),
                                          '--manifest', str(work / 'manifest'), '--results', str(dest), '--cases', name],
                                         capture_output=True, timeout=15)
                self.assertEqual(process.returncode, expected, name)
                self.assertEqual((dest / 'summary.json').is_file(), expected == 0)

    def test_workflow_connections_and_write_boundary(self):
        jobs = yaml.safe_load((ROOT / '.github/workflows/images.yml').read_bytes())['jobs']
        producer = jobs['native-clients']
        uploads = [s for s in producer['steps'] if s.get('with', {}).get('name') == 'native-client-tools']
        self.assertEqual(len(uploads), 1)
        self.assertEqual(producer['permissions'], {'contents': 'read', 'packages': 'read'})
        for name in ('native',):
            self.assertIn('native-clients', jobs[name]['needs'])
            consumer = next(s for s in jobs[name]['steps'] if '--client-pack' in s.get('run', ''))
            self.assertIn('needs.native-clients.outputs.digest', consumer['env']['NATIVE_CLIENTS_SHA'])
            self.assertIn('--client-sha "$NATIVE_CLIENTS_SHA"', consumer['run'])
            marker = next(s for s in jobs[name]['steps'] if s.get('name') == MARK)
            self.assertIn("steps.integration.outputs.interrupted == 'true'", marker['if'])
        controller = yaml.safe_load((ROOT / '.github/workflows/retry-interrupted.yml').read_bytes())
        self.assertEqual(controller['permissions'], {})
        target = controller['jobs']['retry']
        self.assertEqual(target['permissions'], {'actions': 'write', 'checks': 'read', 'contents': 'read'})
        self.assertIn('github.sha', target['steps'][0]['with']['ref'])
        self.assertFalse(target['steps'][0]['with']['persist-credentials'])


class PackTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.pack = self.root / 'pack'
        self.dest = self.root / 'bin'
        self.loaded = []
        self.layers = [LAYER]
        self.image = LAYER
        def docker(*args):
            if args[2] == 'save':
                Path(args[4]).write_bytes(b'image saved by Docker')
            elif args[2] == 'load':
                self.loaded.append(Path(args[4]))
            else:
                self.assertEqual(args[2], 'inspect')
                return self.image + ' ' + json.dumps(self.layers)
        def binaries(dest):
            dest.mkdir()
            for name in clients.tool_names():
                (dest / name).write_text(name)
        for key, fn in [('command', docker), ('build_clients', lambda *_: None), ('client_downloads', binaries)]:
            mock = patch.object(clients, key, side_effect=fn)
            mock.start()
            self.addCleanup(mock.stop)
        clients.prepare(self.root, BUNDLE, self.pack)
        self.receipt = self.pack / 'receipt.json'
        self.sha = clients.digest(self.receipt)

    def test_valid_in_every_fresh_destination(self):
        for dest in (self.dest, self.root / 'another'):
            clients.restore(self.pack, self.sha, BUNDLE, dest)
            self.assertEqual({p.name for p in dest.iterdir()}, clients.tool_names())
            self.assertTrue(all(os.access(p, os.X_OK) and p.read_text() == p.name for p in dest.iterdir()))
        self.assertEqual(len(self.loaded), 2)
        with self.assertRaises(ValueError):
            clients.restore(self.pack, self.sha, BUNDLE, self.dest)
        self.assertEqual(len(self.loaded), 2)

    def test_receipt_candidate_and_context(self):
        for sha, bundle in [(self.sha[:-1], BUNDLE), ('0' * 64, BUNDLE), (self.sha, BUNDLE | {'run': 9}),
                            (self.sha, BUNDLE | {'source': 'c' * 40})]:
            with self.assertRaises(ValueError):
                clients.restore(self.pack, sha, bundle, self.dest)
        self.assertFalse(self.loaded)
        self.assertFalse(self.dest.exists())

    def test_mutated_image_and_missing_or_extra_tools(self):
        image = self.pack / 'client-image.tar'
        original = image.read_bytes()
        image.write_bytes(b'changed')
        with self.assertRaises(ValueError):
            clients.restore(self.pack, self.sha, BUNDLE, self.dest)
        image.write_bytes(original)
        extra = self.pack / 'tools/other'
        extra.touch()
        with self.assertRaises(ValueError):
            clients.restore(self.pack, self.sha, BUNDLE, self.dest)
        extra.unlink()
        (self.pack / 'tools/naive').unlink()
        with self.assertRaises(ValueError):
            clients.restore(self.pack, self.sha, BUNDLE, self.dest)
        self.assertFalse(self.loaded)

    def test_file_replacement_and_symlinks(self):
        tool = self.pack / 'tools/naive'
        tool.write_text('changed')
        with self.assertRaises(ValueError):
            clients.restore(self.pack, self.sha, BUNDLE, self.dest)
        tool.unlink()
        target = self.root / 'original'
        target.write_text('naive')
        tool.symlink_to(target)
        with self.assertRaises(ValueError):
            clients.restore(self.pack, self.sha, BUNDLE, self.dest)
        self.assertFalse(self.loaded)

    def test_docker_layers_and_partial_install(self):
        self.layers = ['sha256:' + 'd' * 64]
        with self.assertRaises(ValueError):
            clients.restore(self.pack, self.sha, BUNDLE, self.dest)
        self.assertFalse(self.dest.exists())
        self.layers = [LAYER]
        self.image = 'sha256:' + 'e' * 64
        with self.assertRaises(ValueError):
            clients.restore(self.pack, self.sha, BUNDLE, self.dest)
        self.image = LAYER
        with patch.object(clients.shutil, 'copyfile', side_effect=OSError), self.assertRaises(OSError):
            clients.restore(self.pack, self.sha, BUNDLE, self.dest)
        self.assertFalse(self.dest.exists())
        clients.restore(self.pack, self.sha, BUNDLE, self.dest)

    def test_invalid_receipt_structure_and_failed_prepare(self):
        meta = json.loads(self.receipt.read_bytes())
        for override in ({'image': {'id': LAYER, 'layers': []}}, {'schema': True}, {'other': 1}):
            self.receipt.write_bytes(canonical(meta | override))
            with self.assertRaises(ValueError):
                clients.restore(self.pack, clients.digest(self.receipt), BUNDLE, self.dest)
        self.assertFalse(self.loaded)
        out = self.root / 'failed'
        with patch.object(clients, 'build_clients', side_effect=OSError), self.assertRaises(OSError):
            clients.prepare(self.root, BUNDLE, out)
        self.assertFalse(out.exists())


if __name__ == '__main__':
    unittest.main()
