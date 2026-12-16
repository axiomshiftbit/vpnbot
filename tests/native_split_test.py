"""Native-проверка по частям: части одного прогона дают один допуск, и ничего меньше."""
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
spec = importlib.util.spec_from_file_location('hosted_ci_split', ROOT / 'scripts/ci_hosted_test.py')
ci = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci)
from image_bundle import IMAGES  # noqa: E402
import ci_release_policy  # noqa: E402,F401 -- ci.evidence() imports it lazily
sys.path.pop(0)


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, ROOT / path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


cases = load('isolated_cases', 'tests/integration/suite/isolated_cases.py')
shards = ci.SHARDS
PUBLISHED = shards.published_cases(ROOT)

BUNDLE = dict(schema=1, source='a' * 40, run=1, attempt=1, state_epoch=1,
              images={name: ci.BUNDLE_REPO.removesuffix('php') + name + '@sha256:' + 'b' * 64 for name in IMAGES})
SUITE = 'c' * 64


def counts(**values):
    return dict.fromkeys(ci.GROUPS, 0) | values


def shares():
    stand = [ci.part(BUNDLE, dict.fromkeys(ci.GROUPS, 10), SUITE, 'stand', name, [],
                     shards.blocks(name), shards.passes(name, PUBLISHED)) for name in shards.STAND]
    isolated = [ci.part(BUNDLE, counts(native=5), SUITE, 'isolated', name, cases=group)
                for name, group in shards.ISOLATED.items()]
    return stand + isolated


def replace(parts, name, **change):
    return [dict(p, **change) if p['part'] == name else p for p in parts]


class MergeTests(unittest.TestCase):
    def test_all_parts_of_this_run_give_the_usual_admission(self):
        result = ci.merge(BUNDLE, shares())
        n = len(shards.STAND)
        self.assertEqual(result, ci.evidence(BUNDLE, counts(**{g: 10 * n for g in ci.GROUPS}) | {
            'native': 10 * n + 5 * len(shards.ISOLATED)}, SUITE))
        self.assertEqual({'source', 'bundle', 'suite', 'status', 'checks'}, set(result))

    def test_a_missing_repeated_or_unknown_part_is_rejected(self):
        parts = shares()
        for broken in (parts[:-1], parts[1:], parts + [parts[0]], parts + [parts[-1]],
                       parts[:-1] + [dict(parts[-1], part='isolated-other')],
                       [dict(parts[0], part=None)] + parts[1:], [dict(parts[0], part=shards.ALL)] + parts[1:]):
            with self.subTest(parts=[p.get('part') for p in broken]), self.assertRaises(ValueError):
                ci.merge(BUNDLE, broken)

    def test_a_stand_part_must_run_exactly_its_blocks_and_pass_items(self):
        parts = shares()
        name = next(n for n in shards.STAND if shards.STAND[n].get('passes'))
        label = next(iter(shards.passes(name, PUBLISHED)))
        items = list(shards.passes(name, PUBLISHED)[label])
        blocks = list(shards.blocks(name))
        other = next(b for b in shards.BLOCKS if b not in blocks)
        for change in (dict(blocks=blocks[:-1]), dict(blocks=blocks + [other]), dict(blocks=blocks[::-1] + blocks if len(blocks) == 1 else blocks[::-1]),
                       dict(passes={label: items[:-1]}), dict(passes={label: items + ['unknown']}),
                       dict(passes={label: items[::-1]}), dict(passes={}), dict(cases=['managed-node']),
                       dict(split='isolated')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                ci.merge(BUNDLE, replace(parts, name, **change))

    def test_an_isolated_part_must_run_exactly_its_suites_without_warnings(self):
        parts = shares()
        name, group = next(iter(shards.ISOLATED.items()))
        for change in (dict(cases=list(group)[:-1] or ['other']), dict(cases=sorted(group) + ['managed-node']),
                       dict(blocks=['unit']), dict(passes={'native-before-restore': ['dnstt']}),
                       dict(warnings=[{'stage': 'native'}]), dict(split='stand')):
            with self.subTest(change=change), self.assertRaises(ValueError):
                ci.merge(BUNDLE, replace(parts, name, **change))

    def test_parts_of_another_candidate_or_suite_are_rejected(self):
        parts = shares()
        for key, value in (('source', 'd' * 40), ('bundle', 'e' * 64), ('suite', 'f' * 64), ('suite', 'short')):
            for index in (0, len(parts) - 1):
                broken = list(parts); broken[index] = dict(parts[index], **{key: value})
                with self.subTest(key=key, index=index), self.assertRaises(ValueError):
                    ci.merge(BUNDLE, broken)

    def test_malformed_counters_and_empty_parts_are_rejected(self):
        parts = shares()
        for bad in ({'native': True}, {'native': -1}, {'native': '1'}, {'profile': 1}):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                ci.merge(BUNDLE, replace(parts, parts[-1]['part'], counts=parts[-1]['counts'] | bad))
            with self.assertRaises(ValueError):
                ci.part(BUNDLE, counts() | bad, SUITE, 'isolated', 'isolated-managed-node')
        with self.assertRaises(ValueError):
            ci.merge(BUNDLE, replace(parts, parts[-1]['part'], counts=counts()))

    def test_a_group_without_checks_cannot_be_admitted(self):
        parts = [dict(p, counts=p['counts'] | {'update_rollback': 0}) for p in shares()]
        with self.assertRaises(ValueError):
            ci.merge(BUNDLE, parts)

    def test_warnings_of_every_stand_part_reach_the_admission(self):
        warning = {'stage': 'native', 'kind': 'test_failure', 'test': 'example', 'checks': 1}
        name = list(shards.STAND)[-1]
        with patch.object(ci_release_policy, 'validate_warnings', side_effect=lambda rows, policy: rows) as check:
            result = ci.merge(BUNDLE, replace(shares(), name, warnings=[warning]), allow_test_failures=True)
        check.assert_called_once_with([warning], {'allow_test_failures': True})
        self.assertEqual(result['status'], 'success_with_warnings')

    def test_an_inconsistent_plan_admits_nothing(self):
        with patch.object(ci, 'plan_errors', return_value=['broken']), self.assertRaises(ValueError):
            ci.merge(BUNDLE, shares())


class PlanTests(unittest.TestCase):
    def test_the_plan_is_complete_and_consistent(self):
        self.assertEqual([], ci.plan_errors())
        self.assertEqual(sorted(c for group in shards.ISOLATED.values() for c in group), sorted(cases.CASES))
        self.assertTrue(set(cases.NATIVE_MINI) <= set(cases.CASES))

    def test_retired_image_is_never_pulled_even_when_present_in_a_previous_release(self):
        ref = ci.BUNDLE_REPO.removesuffix('php') + 'snolc@sha256:' + 'd' * 64
        previous = dict(BUNDLE, run=42, images=dict(BUNDLE['images'], snolc=ref))

        def docker(*args):
            if args[:2] == ('docker', 'cp'):
                Path(args[-1]).write_text(json.dumps(previous))
            return 'id'

        with tempfile.TemporaryDirectory() as directory, patch.dict(os.environ, CI_FIRST_RELEASE='0'), \
                patch.object(ci, 'command', side_effect=docker), patch.object(ci, 'network') as pull, \
                patch.object(ci, 'rollback_reference', return_value='previous'), \
                patch.object(ci, 'build_clients'), patch.object(ci, 'client_downloads'), \
                patch('sys.stdout', new_callable=io.StringIO):
            root = Path(directory)
            manifest = root / 'bundle.json'
            manifest.write_text(json.dumps(previous))
            with self.assertRaises(ValueError):
                ci.assets(root, manifest)
            pull.assert_not_called()
            manifest.write_text(json.dumps(BUNDLE))
            ci.assets(root, manifest)
            self.assertNotIn('snolc', BUNDLE['images'])
            self.assertCountEqual([call.args[2] for call in pull.call_args_list],
                                  [*BUNDLE['images'].values(), 'previous', previous['images']['php'], previous['images']['ng']])
            self.assertEqual(json.loads((root / 'rollback-bundle.json').read_text()), previous)
            self.assertEqual(json.loads((root / 'rollback-images.json').read_text()),
                             {k: previous['images'][k] for k in ('php', 'ng')})

            # A stale extra reference in the saved rollback pair must not reach docker pull.
            pair = {k: previous['images'][k] for k in ('php', 'ng', 'snolc')}
            (root / 'rollback-images.json').write_text(json.dumps(pair))
            with patch.object(ci.os, 'geteuid', return_value=0), patch.object(ci, 'ROOT', root / 'stand'), \
                    patch.object(ci, 'command', return_value=BUNDLE['source']), \
                    self.assertRaisesRegex(ValueError, 'rollback images'):
                ci.test(root, manifest, root / 'result.json')
            self.assertFalse((root / 'stand').exists())

    def test_every_block_pass_item_and_suite_runs_exactly_once_on_github(self):
        blocks = [b for name in shards.STAND for b in shards.blocks(name)]
        self.assertEqual(set(blocks), set(shards.BLOCKS))
        for block in shards.BLOCKS:
            if block not in shards.PASSES:
                self.assertEqual(blocks.count(block), 1, block)
        for label in shards.PASSES:
            items = [i for name in shards.STAND for i in shards.passes(name, PUBLISHED).get(label, ())]
            self.assertEqual(sorted(items), sorted(shards.pass_items(PUBLISHED)))
        self.assertEqual(shards.blocks(shards.ALL), shards.BLOCKS)
        self.assertEqual(shards.passes(shards.ALL, PUBLISHED), {l: shards.pass_items(PUBLISHED) for l in shards.PASSES})

    def test_backup_runs_after_the_suites_whose_files_it_reuses(self):
        # Отказ прогона 48198554437: stand-restore шёл без профиля IKEv2 из results/ikev2.
        for name in shards.STAND:
            if 'backup' not in shards.blocks(name):
                continue
            label, required = shards.NEEDS['backup']
            order = list(shards.blocks(name))
            self.assertLess(order.index(label), order.index('backup'))
            self.assertTrue({'ikev2', 'openconnect'} <= set(required) <= set(shards.passes(name, PUBLISHED)[label]))
        entry = (ROOT / 'tests/integration/fixtures/backup-protocols-native/stand-entry.py').read_text()
        self.assertIn('results/ikev2/swanctl.conf', entry)
        self.assertIn('/tmp/audit-oc-ca.crt', entry)
        for case, made in (('ikev2', "OUT=ROOT/'results/ikev2'"), ('openconnect', ":/tmp/audit-oc-ca.crt'")):
            self.assertIn(made, (ROOT / 'tests/integration/fixtures/tests/published-main' / (case + '.py')).read_text())

    def test_a_new_protocol_suite_goes_to_the_rest(self):
        extended = PUBLISHED + ('new_protocol',)
        self.assertEqual([], shards.validate(extended))
        owners = [n for n in shards.STAND if 'new_protocol' in shards.passes(n, extended).get('native-before-restore', ())]
        self.assertEqual(len(owners), 1)

    def test_broken_plans_are_reported(self):
        stand = shards.STAND
        first, second = list(stand)[:2]
        broken = [
            dict(stand, **{first: dict(stand[first], blocks=stand[first]['blocks'] + stand[second]['blocks'][:1])}),
            dict(stand, **{first: dict(stand[first], blocks=tuple(b for b in stand[first]['blocks'] if b != 'unit'))}),
            {n: dict(v, blocks=tuple(b for b in v['blocks'] if b != 'backup')) for n, v in stand.items()},
            {n: dict(v, passes={k: () for k in v.get('passes', {})}) for n, v in stand.items()},
            {n: dict(v, passes={k: ('unknown',) for k in v.get('passes', {})}) for n, v in stand.items()},
            dict(stand, **{first: dict(stand[first], extra=1)}),
            {n: dict(v, blocks=v['blocks'] + ('backup',)) if n == first else v for n, v in stand.items()},
            {n: dict(v, passes=dict(v['passes'], **{'native-before-restore': ('ikev2',)}))
             if 'native-before-restore' in v.get('passes', {}) and v['passes']['native-before-restore'] != shards.REST else v
             for n, v in stand.items()},
            {n: dict(v, blocks=tuple(b for b in v['blocks'] if b != 'native-before-restore'),
                     passes={k: c for k, c in v.get('passes', {}).items() if k != 'native-before-restore'})
             if 'backup' in v['blocks'] else v for n, v in stand.items()},
        ]
        for plan in broken:
            with self.subTest(plan=plan), patch.object(shards, 'STAND', plan):
                self.assertNotEqual([], shards.validate(PUBLISHED))
        with patch.object(shards, 'ISOLATED', dict(shards.ISOLATED, **{'isolated-extra': ('managed-node',)})):
            self.assertNotEqual([], ci.plan_errors())

    def test_matrix_for_each_runner_kind(self):
        self.assertEqual(shards.matrix(True), [{'part': shards.ALL}])
        self.assertEqual([row['part'] for row in shards.matrix(False)], list(shards.parts()))
        for runner, expected in (('self-hosted', shards.matrix(True)), ('github-hosted', shards.matrix(False))):
            with patch.object(sys, 'argv', ['ci_hosted_test.py', 'plan', '--runner', runner]), \
                    patch('sys.stdout', new_callable=io.StringIO) as out:
                ci.main()
            key, value = out.getvalue().strip().split('=', 1)
            self.assertEqual((key, json.loads(value)), ('matrix', {'include': expected}))
        with patch.object(sys, 'argv', ['ci_hosted_test.py', 'plan', '--runner', 'other']), self.assertRaises(ValueError):
            ci.main()


class RunWiringTests(unittest.TestCase):
    def setUp(self):
        self.run = (ROOT / 'tests/integration/suite/run.py').read_text()

    def test_blocks_appear_once_and_in_plan_order(self):
        import re
        used = re.findall(r"^ if block\('([a-z-]+)'\):$", self.run, re.M)
        self.assertEqual(used, list(shards.BLOCKS))
        self.assertEqual(len(re.findall(r"block\('", self.run)), len(shards.BLOCKS))

    def test_extras_and_self_contained_suites_come_from_shared_definitions(self):
        for direct in ('node-cold.py', 'naive-upgrade/run.py', 'mieru-idle/run.py', 'ocserv-upgrade/run.py',
                       "('telemt-native',", "'Naive-H2-H3-auth-idle'", 'managed-node-ci.py'):
            self.assertNotIn(direct, self.run)
        self.assertIn("if [n for n,_ in extras]!=list(shards.EXTRAS):raise", self.run)
        self.assertIn("if PART==shards.ALL:isolated.run_case(", self.run)
        self.assertIn("isolated_case('managed-node')", self.run)
        self.assertEqual(self.run.count("isolated_case('managed-node')"), 1)

    def test_published_runner_takes_only_the_chosen_cases(self):
        source = ROOT / 'tests/integration/fixtures/tests/published-main/run.py'
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            shutil.copy(source, work / 'run.py')
            (work / 'registry.py').write_text(
                "from pathlib import Path\nCASES=('alpha','beta','gamma')\nHELPERS={'run','registry'}\n"
                "def load_cases(base):\n return list(CASES)\n"
                "def validate_results(rows, expected):\n"
                " assert [r['case'] for r in rows]==list(expected) and all(r['exit']==0 for r in rows)\n return True\n")
            for name in ('alpha', 'beta', 'gamma'):
                (work / (name + '.py')).write_text('print(\'{"passed": 1, "total": 1}\')\n')
            for chosen, code, names in (('gamma,alpha', 0, ['alpha', 'gamma']), (None, 0, ['alpha', 'beta', 'gamma']),
                                        ('alpha,alpha', 1, None), ('delta', 1, None), ('', 1, None)):
                (work / 'results.json').unlink(missing_ok=True)
                env = {k: v for k, v in os.environ.items() if k != 'VPNBOT_NATIVE_CASES'}
                if chosen is not None:
                    env['VPNBOT_NATIVE_CASES'] = chosen
                p = subprocess.run([sys.executable, str(work / 'run.py')], cwd=work, env=env, capture_output=True, timeout=60)
                with self.subTest(chosen=chosen):
                    self.assertEqual(p.returncode, code, p.stderr)
                    if names:
                        self.assertEqual([r['case'] for r in json.loads((work / 'results.json').read_text())], names)


class CommandLineTests(unittest.TestCase):
    def test_parts_other_than_all_run_only_hosted_tests(self):
        for argv in (['test', '--local-test', '--part', 'stand-before'], ['assets', '--part', 'isolated-managed-node'],
                     ['cleanup', '--part', 'stand-before'], ['test', '--part', 'unknown'], ['test', '--part', 'core']):
            with self.subTest(argv=argv), patch.object(sys, 'argv', ['ci_hosted_test.py'] + argv), \
                    patch.object(ci, 'host') as host, patch.object(ci, 'test') as test, \
                    self.assertRaises(ValueError):
                ci.main()
            host.assert_not_called(); test.assert_not_called()

    def test_a_part_reaches_the_test(self):
        argv = ['ci_hosted_test.py', 'test', '--part', 'stand-before', '--manifest', 'm.json', '--output', 'o.json']
        with patch.object(sys, 'argv', argv), patch.object(ci, 'host'), patch.object(ci, 'test') as test:
            ci.main()
        self.assertEqual(test.call_args.args[-1], 'stand-before')

    def test_merge_action_writes_the_admission_and_summary(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            (directory / 'parts').mkdir()
            (directory / 'bundle.json').write_text(ci.canonical(BUNDLE).decode())
            for share in shares():
                share['timings'] = {'total': 600, 'stages': [['fresh-installation', 120], ['module-cycles', 480]]}
                (directory / 'parts' / ('native-part-%s.json' % share['part'])).write_text(json.dumps(share))
            argv = ['ci_hosted_test.py', 'merge', '--manifest', str(directory / 'bundle.json'),
                    '--parts', str(directory / 'parts'), '--output', str(directory / 'native.json')]
            summary = directory / 'summary.md'
            with patch.object(sys, 'argv', argv), patch.object(ci, 'read', return_value=BUNDLE), \
                    patch.object(ci, 'host') as host, patch.dict(os.environ, {'GITHUB_STEP_SUMMARY': str(summary)}), \
                    patch('sys.stdout', new_callable=io.StringIO) as out:
                ci.main()
            host.assert_not_called()
            self.assertEqual(json.loads((directory / 'native.json').read_text()), ci.merge(BUNDLE, shares()))
            self.assertIn('module-cycles', out.getvalue())
            self.assertIn('| stand-before | 10 мин |', summary.read_text())


class FinishTests(unittest.TestCase):
    def finish(self, name, blocks, passes, warnings=()):
        with tempfile.TemporaryDirectory() as directory:
            results = Path(directory)
            (results / 'summary.json').write_text(json.dumps(dict.fromkeys(ci.GROUPS, 3)))
            (results / 'warnings.json').write_text(json.dumps(list(warnings)))
            (results / 'blocks.json').write_text(json.dumps(blocks))
            (results / 'passes.json').write_text(json.dumps(passes))
            output = results / 'out.json'
            timings = {'total': 5, 'stages': []}
            with patch.object(ci, 'identity', return_value=SUITE), patch.object(ci, 'read', return_value=BUNDLE), \
                    patch.object(ci, 'command', return_value=BUNDLE['source']), \
                    patch('sys.stdout', new_callable=io.StringIO):
                ci.finish(ROOT, results / 'm.json', BUNDLE, output, SUITE, results, timings, name, False)
            return json.loads(output.read_text())

    def planned(self, name):
        return list(shards.blocks(name)), {k: list(v) for k, v in shards.passes(name, PUBLISHED).items()}

    def test_a_stand_part_reports_its_work_and_timings(self):
        for name in shards.STAND:
            blocks, passes = self.planned(name)
            result = self.finish(name, blocks, passes)
            with self.subTest(part=name):
                self.assertEqual((result['part'], result['split'], result['blocks'], result['passes']), (name, 'stand', blocks, passes))
                self.assertEqual(result['timings'], {'total': 5, 'stages': []})

    def test_the_full_stand_gives_the_admission_directly(self):
        blocks, passes = self.planned(shards.ALL)
        self.assertEqual({'source', 'bundle', 'suite', 'status', 'checks'}, set(self.finish(shards.ALL, blocks, passes)))

    def test_skipped_or_extra_work_is_rejected_on_the_runner(self):
        for name in (shards.ALL, *shards.STAND):
            blocks, passes = self.planned(name)
            label = next(iter(passes), None)
            broken = [(blocks[:-1], passes), (blocks + ['unit'] if 'unit' not in blocks else blocks + ['rollback'], passes)]
            if label:
                broken.append((blocks, dict(passes, **{label: passes[label][1:]})))
            for b, p in broken:
                with self.subTest(part=name, blocks=b), self.assertRaises(ValueError):
                    self.finish(name, b, p)


class TimingTests(unittest.TestCase):
    def test_stage_clock_measures_from_start_lines_only(self):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / 'private.log'
            log.write_bytes(b'')
            with ci.StageClock(log) as clock:
                with log.open('ab') as out:
                    out.write(b'START fresh-installation\nsecret output 123\n'); out.flush()
                    time.sleep(1.2)
                    out.write(b'START module-cycles\nSTART Bad Name\npartial START unfinished'); out.flush()
                    time.sleep(0.8)
            report = clock.report()
        self.assertEqual([s[0] for s in report['stages']], ['fresh-installation', 'module-cycles'])
        self.assertGreaterEqual(report['stages'][0][1], 1)
        self.assertTrue(ci.valid_timings(report))

    def test_only_names_and_whole_seconds_are_published(self):
        good = {'total': 9, 'stages': [['unit-php85', 4]], 'cases': {'native-before-restore': [['dnstt', 3]]}}
        self.assertTrue(ci.valid_timings(good))
        for bad in ({'total': 9, 'stages': [['Bad Name', 4]]}, {'total': 9, 'stages': [['unit', 4.5]]},
                    {'total': '9', 'stages': []}, {'total': 9, 'stages': [], 'cases': {'x': [['A B', 1]]}},
                    {'total': 9, 'stages': [], 'extra': 1}, None):
            with self.subTest(bad=bad):
                self.assertFalse(ci.valid_timings(bad))

    def test_case_seconds_come_from_pass_copies(self):
        with tempfile.TemporaryDirectory() as directory:
            results = Path(directory)
            (results / 'native-before-restore.json').write_text(json.dumps([{'case': 'dnstt', 'seconds': 12.6, 'exit': 0}]))
            (results / 'counts.json').write_text(json.dumps({'native': 1}))
            (results / 'Weird Name.json').write_text(json.dumps([{'case': 'dnstt', 'seconds': 1}]))
            self.assertEqual(ci.case_timings(results), {'native-before-restore': [['dnstt', 13]]})


class IsolatedCaseTests(unittest.TestCase):
    def context(self, directory, run):
        counted = dict.fromkeys(ci.GROUPS, 0)
        passed = []

        def check(group, name, ok):
            if not ok:
                raise RuntimeError(name)
            counted[group] += 1; passed.append(name)
        retried = []

        def twice(name, attempt):
            try:
                return attempt()
            except RuntimeError:
                retried.append(name)
            return attempt()
        return dict(candidate=BUNDLE, manifest=directory / 'bundle.json', checkout=directory, results=directory, run=run, check=check,
                    counts=counted, twice=twice), counted, passed, retried

    def test_counts_match_the_former_sequential_checks(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)

            def run(name, cmd, timeout=180):
                rows = [{'passed': True}] * {'mieru-idle': 11, 'naive-upgrade': 15, 'ocserv-upgrade': 15}[name]
                (directory / name).mkdir(exist_ok=True)
                (directory / name / 'results.json').write_text(json.dumps(rows))
            ctx, counted, passed, _ = self.context(directory, run)
            for name in ('naive-upgrade', 'mieru-idle', 'ocserv-upgrade'):
                cases.run_case(name, ctx)
            self.assertEqual(counted['native'], 15 + 11 + 15 + 3)
            self.assertEqual(passed, ['Naive-H2-H3-auth-idle', 'Mieru-idle-old-client', 'ocserv-TLS13-DTLS-strict-config'])

    def test_short_or_failed_results_fail(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)

            def run(name, cmd, timeout=180):
                (directory / name).mkdir(exist_ok=True)
                (directory / name / 'results.json').write_text(json.dumps([{'passed': True}] * 8 + [{'passed': False}]))
            ctx, *_ = self.context(directory, run)
            with self.assertRaises(RuntimeError):
                cases.run_case('mieru-idle', ctx)

    def test_native_mini_stand_is_retried_once_and_copied(self):
        with tempfile.TemporaryDirectory() as directory, patch.object(cases, 'ROOT', Path(directory) / 'opt'):
            directory = Path(directory)
            (directory / 'opt/hysteria-native').mkdir(parents=True)
            attempts = []

            def run(name, cmd, timeout=180):
                attempts.append(cmd)
                good = len(attempts) > 1
                (directory / 'opt/hysteria-native/results.json').write_text(json.dumps(
                    [{'exit': 0, 'total': 4, 'passed': 4 if good else 3}]))
            ctx, counted, passed, retried = self.context(directory, run)
            cases.run_case('hysteria-native', ctx)
            self.assertEqual((retried, len(attempts), counted['native']), (['hysteria-native'], 2, 4 + 1))
            self.assertTrue((directory / 'hysteria-native.json').is_file())
            self.assertEqual(attempts[0][2:], [str(directory), BUNDLE['images']['hysteria'], BUNDLE['images']['php']])

    def test_node_suite_runs_once_with_the_candidate_manifest(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = Path(directory)
            commands = []

            def run(name, cmd, timeout=180):
                commands.append((name, cmd, timeout))
                (directory / name).mkdir(exist_ok=True)
                (directory / name / 'results.json').write_text(json.dumps([{'passed': True}] * 1501))
            ctx, counted, passed, _ = self.context(directory, run)
            cases.run_case('managed-node', ctx)
            self.assertEqual((counted['native'], passed), (1501 + 1, ['managed-node-complete']))
            name, cmd, timeout = commands[0]
            self.assertEqual((name, timeout), ('managed-node', 2400))
            self.assertEqual(cmd[-2:], ['--manifest', str(directory / 'bundle.json')])
            self.assertEqual(cmd[3], str(directory))

    def test_node_suite_with_too_few_or_failed_checks_fails(self):
        for rows in ([{'passed': True}] * 1500, [{'passed': True}] * 1600 + [{'passed': False}]):
            with tempfile.TemporaryDirectory() as directory:
                directory = Path(directory)

                def run(name, cmd, timeout=180):
                    (directory / name).mkdir(exist_ok=True)
                    (directory / name / 'results.json').write_text(json.dumps(rows))
                ctx, *_ = self.context(directory, run)
                with self.assertRaises(RuntimeError):
                    cases.run_case('managed-node', ctx)

    def test_unknown_case_is_rejected(self):
        with self.assertRaises(ValueError):
            cases.run_case('other', dict(candidate=BUNDLE, results=Path('.'), run=None, check=None,
                                         counts={}, twice=None, checkout=Path('.')))


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.jobs = yaml.safe_load((ROOT / '.github/workflows/images.yml').read_text())['jobs']

    def test_native_matrix_comes_from_the_plan(self):
        native = self.jobs['native']
        self.assertEqual(native['strategy']['matrix'], '${{ fromJSON(needs.native-order.outputs.matrix) }}')
        self.assertFalse(native['strategy']['fail-fast'])
        self.assertNotIn('native-isolated', self.jobs)
        order = self.jobs['native-order']
        self.assertEqual(order['outputs']['matrix'], '${{ steps.plan.outputs.matrix }}')
        plan = next(s for s in order['steps'] if s.get('id') == 'plan')
        self.assertNotIn('if', plan)
        self.assertIn('ci_hosted_test.py plan --runner "$RUNNER_ENVIRONMENT" >> "$GITHUB_OUTPUT"', plan['run'])
        checkout = order['steps'][0]
        self.assertTrue(checkout['uses'].startswith('actions/checkout@') and 'if' not in checkout)

    def test_admission_comes_from_one_place_per_runner_kind(self):
        native = self.jobs['native']['steps']
        uploads = {s['with']['name']: s.get('if') for s in native if 'upload-artifact' in s.get('uses', '')}
        self.assertEqual(uploads, {'native-admission': "matrix.part == 'all'",
                                   'native-part-${{ matrix.part }}': "matrix.part != 'all'",
                                   'native-diagnostics-encrypted-${{ matrix.part }}': "failure() && steps.diagnostics.outputs.produced == 'true'"})
        step = next(s for s in native if 'ci_hosted_test.py test' in s.get('run', ''))
        self.assertIn('--part "$NATIVE_PART"', step['run'])
        self.assertEqual(step['env']['NATIVE_PART'], '${{ matrix.part }}')
        self.assertIn("matrix.part == 'all' && 'native.json'", step['env']['NATIVE_OUTPUT'])
        self.assertTrue(step['name'].startswith('Стенд native '))
        gate = self.jobs['native-gate']
        self.assertEqual(set(gate['needs']), {'bundle', 'native'})
        self.assertNotIn('always()', gate['if'])
        for s in gate['steps']:
            self.assertIn("runner.environment == 'github-hosted'", s.get('if', ''))
        self.assertIn('native-gate', self.jobs['publish']['needs'])
        checks = next(s['env']['CHECKS'] for s in self.jobs['publish']['steps'] if 'CHECKS' in s.get('env', {}))
        self.assertIn('"native":"${{ needs.native-gate.result }}"', checks)

    def test_native_jobs_share_conditions_and_host_preparation(self):
        for name in ('native-gate',):
            self.assertEqual(self.jobs[name]['if'], self.jobs['native']['if'])
            self.assertEqual(self.jobs[name]['runs-on'], self.jobs['native']['runs-on'])
        self.assertEqual(self.jobs['native-order']['runs-on'], self.jobs['native']['runs-on'])
        self.assertTrue(any(s.get('uses') == './.github/actions/prepare-native-host' for s in self.jobs['native']['steps']))


if __name__ == '__main__':
    unittest.main()
