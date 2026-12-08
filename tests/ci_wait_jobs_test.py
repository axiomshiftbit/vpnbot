"""Задание-порядок на home-build: ждёт задания своего прогона, пропускает только успех."""
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import ci_wait_jobs as wait  # noqa: E402
sys.path.pop(0)


def job(name, status='completed', conclusion='success', attempt=1, ident=1):
    return {'name': name, 'status': status, 'conclusion': conclusion if status == 'completed' else None,
            'run_attempt': attempt, 'id': ident}


class DecisionTests(unittest.TestCase):
    def test_latest_attempt_of_each_job_counts(self):
        jobs = [job('tests / tests', conclusion='failure', attempt=1, ident=1),
                job('tests / tests', attempt=2, ident=9), job('build (php)', ident=3)]
        found = wait.latest(jobs, ('tests / ',))
        self.assertEqual(['tests / tests'], list(found))
        self.assertEqual(9, found['tests / tests']['id'])

    def test_waits_while_running_or_absent(self):
        self.assertEqual('wait', wait.decide({}, 1, 0))
        self.assertEqual('wait', wait.decide({'tests / tests': job('tests / tests', status='in_progress')}, 1, 0))

    def test_success_only_when_every_job_succeeded(self):
        jobs = {n: job(n) for n in ('tests / tests', 'tests / alpine (84)')}
        self.assertEqual('success', wait.decide(jobs, 1, 0))
        for result in ('failure', 'cancelled', 'timed_out', 'skipped'):
            broken = dict(jobs, **{'tests / tests': job('tests / tests', conclusion=result)})
            with self.subTest(result=result):
                self.assertEqual(['tests / tests'], wait.decide(broken, 1, 0))

    def test_failure_of_an_earlier_attempt_may_be_rerun(self):
        jobs = {'tests / tests': job('tests / tests', conclusion='failure', attempt=1)}
        self.assertEqual('wait', wait.decide(jobs, 2, 10))
        self.assertEqual(['tests / tests'], wait.decide(jobs, 2, wait.RERUN_GRACE))

    def test_main_needs_a_stable_successful_set(self):
        rounds = [[job('tests / tests')], [job('tests / tests'), job('tests / alpine (84)', status='queued')],
                  [job('tests / tests'), job('tests / alpine (84)')], [job('tests / tests'), job('tests / alpine (84)')]]
        calls = iter(rounds)
        env = {'GITHUB_REPOSITORY': 'o/r', 'GITHUB_RUN_ID': '5', 'GITHUB_RUN_ATTEMPT': '1'}
        with patch.dict(os.environ, env), patch.object(sys, 'argv', ['x', '--prefix', 'tests / ']), \
                patch.object(wait, 'run_jobs', side_effect=lambda *a: next(calls)), \
                patch.object(wait.time, 'sleep') as sleep:
            self.assertEqual(0, wait.main())
        self.assertEqual(3, sleep.call_count)

    def test_main_fails_on_a_failed_job(self):
        env = {'GITHUB_REPOSITORY': 'o/r', 'GITHUB_RUN_ID': '5', 'GITHUB_RUN_ATTEMPT': '1'}
        with patch.dict(os.environ, env), patch.object(sys, 'argv', ['x', '--prefix', 'security (']), \
                patch.object(wait, 'run_jobs', return_value=[job('security (php)', conclusion='failure')]), \
                patch.object(wait.time, 'sleep'):
            self.assertEqual(1, wait.main())

    def test_unexpected_prefix_is_rejected(self):
        with patch.object(sys, 'argv', ['x', '--prefix', '$(id)']), self.assertRaises(ValueError):
            wait.main()


class WorkflowOrderTests(unittest.TestCase):
    def setUp(self):
        self.jobs = yaml.safe_load((ROOT / '.github/workflows/images.yml').read_text())['jobs']

    def needs(self, name):
        value = self.jobs[name].get('needs', [])
        return [value] if isinstance(value, str) else value

    def test_builds_wait_for_tests_only_through_the_order_job(self):
        self.assertEqual(['build-order'], self.needs('build'))
        self.assertEqual(['promote'], self.needs('build-order'))
        steps = self.jobs['build-order']['steps']
        wait = [s for s in steps if 'ci_wait_jobs.py' in s.get('run', '')]
        self.assertEqual(len(wait), 1)
        self.assertEqual(wait[0]['if'], "runner.environment == 'self-hosted'")
        self.assertIn("ci_wait_jobs.py --prefix 'tests / '", wait[0]['run'])
        self.assertEqual(self.jobs['build']['runs-on'], self.jobs['build-order']['runs-on'])

    def test_stand_waits_for_cve_scans_only_through_the_order_job(self):
        steps = self.jobs['native-order']['steps']
        wait = [s for s in steps if 'ci_wait_jobs.py' in s.get('run', '')]
        self.assertEqual(len(wait), 1)
        self.assertEqual(wait[0]['if'], "runner.environment == 'self-hosted'")
        self.assertIn("ci_wait_jobs.py --prefix 'security ('", wait[0]['run'])
        self.assertEqual(self.jobs['security']['runs-on'], self.jobs['native-order']['runs-on'])
        for name, job in self.jobs.items():
            if name.startswith('native') and name not in ('native-order', 'native-gate'):
                with self.subTest(job=name):
                    self.assertNotIn('security', self.needs(name))
                    self.assertIn('native-order', self.needs(name))

    def test_publication_still_requires_tests_and_cve_scans(self):
        self.assertTrue({'tests', 'security', 'build', 'native-gate'} <= set(self.needs('publish')))

    def test_order_jobs_may_only_read_actions(self):
        for name in ('build-order', 'native-order'):
            self.assertEqual({'actions': 'read', 'contents': 'read'}, self.jobs[name]['permissions'])


if __name__ == '__main__':
    unittest.main()
