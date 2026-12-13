"""CI-03 (audit A): repository files are scanned for secrets before any job
pushes candidate images to the registry (in the public repository the
packages are public). The bundle job keeps its own scan with private markers."""
from pathlib import Path
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCAN = 'python3 scripts/ci_scan_layers.py --tree .'


class SecretScanOrderTest(unittest.TestCase):
    def setUp(self):
        self.images = yaml.safe_load((ROOT / '.github/workflows/images.yml').read_text())['jobs']
        self.tests = yaml.safe_load((ROOT / '.github/workflows/tests.yml').read_text())['jobs']

    def test_every_pushing_job_waits_for_a_tree_scan(self):
        pushing = [name for name, job in self.images.items()
                   if any(step.get('with', {}).get('push') in (True, 'true') or 'ci_push_oci.py' in step.get('run', '')
                          for step in job.get('steps', []))]
        self.assertIn('build', pushing)
        # Сборки на серверах GitHub идут одновременно с tests: их пропускает
        # build-order, который сам проверяет файлы первым шагом без условий.
        order = [step for step in self.images['build-order']['steps'] if 'if' not in step]
        self.assertTrue(order[0]['uses'].startswith('actions/checkout@'))
        self.assertEqual(order[1].get('run'), SCAN)
        for name in pushing:
            needs = self.images[name].get('needs', [])
            needs = [needs] if isinstance(needs, str) else needs
            self.assertTrue({'tests', 'build-order'} & set(needs), name)
        self.assertEqual(self.images['tests'].get('uses'), './.github/workflows/tests.yml')
        steps = [step.get('run', '') for step in self.tests['tests']['steps']]
        self.assertTrue(any(SCAN in run for run in steps), 'tests job has no repository secret scan')
        # The scan precedes the long unit suites, so a leak stops the run early.
        index = next(i for i, run in enumerate(steps) if SCAN in run)
        self.assertLess(index, 6)

    def test_candidate_layers_are_scanned_before_they_reach_the_registry(self):
        # Аудит 09.12, М02: bake пишет локальный OCI-архив, его слои проверяются,
        # и только затем тот же digest уходит в открытый реестр.
        steps = self.images['build']['steps']
        bakes = [step for step in steps if step.get('run') == 'bash scripts/ci_bake.sh']
        self.assertEqual(len(bakes), 2)
        for step in bakes:
            self.assertNotIn('IMAGE', step['env'])
            self.assertEqual(step['env']['CANDIDATE_IMAGE'], '${{ matrix.image }}')
        bake = (ROOT / 'scripts/ci_bake.sh').read_text()
        self.assertIn('-${CANDIDATE_IMAGE}:candidate-', bake)
        self.assertNotIn('--push',bake)
        self.assertNotIn('cache-to',bake)
        self.assertNotIn('--allow',bake)
        self.assertIn('mktemp -d "$PWD/',bake)
        self.assertIn('*.output=type=oci,dest=$stage/image.tar',bake)
        self.assertIn('mv -- "$stage/image.tar" "$RUNNER_TEMP/image.tar"',bake)
        runs = [step.get('run', '') for step in steps]
        scan = next(i for i, run in enumerate(runs) if 'ci_scan_layers.py --oci-archive "$RUNNER_TEMP/image.tar"' in run)
        push = next(i for i, run in enumerate(runs) if 'ci_push_oci.py "$RUNNER_TEMP/image.tar"' in run)
        pulls = [i for i, run in enumerate(runs) if 'docker pull' in run]
        self.assertLess(steps.index(bakes[1]), scan)
        self.assertLess(scan, push)
        self.assertEqual(steps[scan]['id'], 'scan_oci')
        self.assertIn('steps.scan_oci.outputs.receipt', steps[push]['env']['OCI_SCAN_RECEIPT'])
        build = steps[push]['env']['OCI_BUILD_DIGEST']
        for field in ('steps.image.outputs.metadata', 'steps.image_retry.outputs.metadata', 'matrix.service', 'containerimage.digest'):
            self.assertIn(field, build)
        self.assertTrue(pulls and min(pulls) > push, 'candidate is pulled before it is published')
        self.assertNotIn('if', steps[scan])
        self.assertNotIn('continue-on-error', steps[scan])
        descriptor = next(run for run in runs if "containerimage.digest" in run)
        self.assertIn("digest==e['PUBLISHED']", descriptor)

    def test_bundle_job_keeps_the_private_marker_scan(self):
        self.assertTrue(any(SCAN in step.get('run', '') for step in self.images['bundle']['steps']))


if __name__ == '__main__':
    unittest.main()
