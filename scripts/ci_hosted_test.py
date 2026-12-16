#!/usr/bin/env python3
"""Ephemeral GitHub VM tests. Only synthetic state; publish identifiers only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time

import ci_retry
from ci_retry import retrying
from image_bundle import BUNDLE_REPO, atomic, canonical, command, fingerprint, read


def network(*args):
    return retrying(command, *args)

ROOT = Path('/opt/vpnbot-hosted-ci')
GROUPS = {'unit', 'native', 'modules', 'backup_restore', 'update_rollback', 'faults', 'telegram_http'}
CLIENT_IMAGE = 'vpnbot-hosted-clients:current'


def download_client(url, archive):
    # The shared downloader owns the bounded retries and GitHub API fallback.
    # Do not multiply its attempts by wrapping it in another retry loop.
    helper = Path(__file__).resolve().parents[1] / 'dockerfile/download-file.sh'
    subprocess.run(['sh', str(helper), url, str(archive)], check=True, timeout=900)


def client_releases():
    # Public upstream releases; pinned archives, no copied VPS executables.
    return [
        # -5: блокировка скомпрометированных промежуточных eMudhra; файлы прежних
        # выпусков автор удалил 2026-10-22, поэтому -2 больше не скачивается.
        ('https://github.com/klzgrad/naiveproxy/releases/download/v154.0.8037.49-5/naiveproxy-v154.0.8037.49-5-linux-x64.tar.xz',
         '80214dfea1767f6ecf63a3a79dc9f48b203460f51abc609357fff48dd5844c7d', {'naive': 'naive'}),
        ('https://github.com/TrustTunnel/TrustTunnelClient/releases/download/v1.3.0/trusttunnel_client-v1.3.0-linux-x86_64.tar.gz',
         '99e764bb2c080f7a60c441b51ad75fa7ec00e6c8a80afe36030af37201ba32f7', {'trusttunnel_client': 'trusttunnel'}),
        ('https://github.com/TrustTunnel/TrustTunnelClient/releases/download/v1.1.11/trusttunnel_client-v1.1.11-linux-x86_64.tar.gz',
         '00e0546a6b35840dbb92b741dff3da6732a74bf2d6c581e044bb4567c0d96825',
         {'trusttunnel_client': 'trusttunnel-previous', 'setup_wizard': 'setup_wizard-previous'}),
        # Проверка уже выданных профилей и клиента до обновления сервера Mieru.
        ('https://github.com/enfein/mieru/releases/download/v3.40.0/mieru_3.40.0_linux_amd64.tar.gz',
         'f08a4fd67eaa2819a30dda62ad6c2955dfd898563da133040f800b9ad3e2401f', {'mieru': 'mieru-previous'}),
        ('https://github.com/enfein/mieru/releases/download/v3.39.0/mieru_3.39.0_linux_amd64.tar.gz',
         '81f549ffd7be2df6958b1051aad10e58884889d92e691c1e43822c42091d1dfe', {'mieru': 'mieru-3.39.0'}),
        ('https://github.com/enfein/mieru/releases/download/v3.38.1/mieru_3.38.1_linux_amd64.tar.gz',
         'f7ec3b1c2caf338803426d2b3ff32d85654ce585b391556ebe5d2ea55d72d34f', {'mieru': 'mieru-3.38.1'}),
    ]


def client_downloads(destination):
    destination.mkdir(mode=0o700)
    for url, digest, names in client_releases():
        with tempfile.TemporaryDirectory() as directory:
            archive = Path(directory) / 'client.tar'
            download_client(url, archive)
            if hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
                raise ValueError('client archive checksum mismatch')
            with tarfile.open(archive) as tar:
                for name, target in names.items():
                    members = [m for m in tar.getmembers() if m.isfile() and Path(m.name).name == name]
                    if len(members) != 1:
                        raise ValueError('unexpected client archive layout')
                    # No extractall: ignore config.json, links and archive paths.
                    (destination / target).write_bytes(tar.extractfile(members[0]).read())
                    (destination / target).chmod(0o700)


def identity(checkout):
    digest = hashlib.sha256()
    files = list((checkout / 'tests/integration').rglob('*')) + [checkout / 'dockerfile' / name
                                                            for name in ('download-file.sh', 'go-retry.sh')]
    for p in sorted(files):
        if p.is_file() and '__pycache__' not in p.parts:
            digest.update(str(p.relative_to(checkout)).encode() + b'\0' + p.read_bytes())
    return digest.hexdigest()


def evidence(bundle, checks, suite, warnings=None, allow_test_failures=False):
    if set(checks) != GROUPS or any(type(n) is not int or n <= 0 for n in checks.values()):
        raise ValueError('incomplete native matrix')
    from ci_release_policy import validate_warnings
    rows = validate_warnings(warnings if warnings is not None else [], {'allow_test_failures': allow_test_failures})
    result = dict(source=bundle['source'], bundle=fingerprint(bundle), suite=suite,
                  status='success_with_warnings' if rows else 'success', checks=sum(checks.values()))
    if rows:
        result['warnings'] = rows
    return result


def load_suite_module(name):
    """Модули плана из tests/integration/suite: тот же файл, что исполняет стенд."""
    import importlib.util
    path = Path(__file__).resolve().parents[1] / 'tests/integration/suite' / (name + '.py')
    spec = importlib.util.spec_from_file_location('ci_plan_' + name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


SHARDS = load_suite_module('native_shards')


def plan_errors():
    errors = SHARDS.validate(SHARDS.published_cases(Path(__file__).resolve().parents[1]))
    isolated = [case for cases in SHARDS.ISOLATED.values() for case in cases]
    if sorted(isolated) != sorted(load_suite_module('isolated_cases').CASES) or not all(SHARDS.ISOLATED.values()):
        errors.append('isolated parts must cover every self-contained suite once')
    return errors


def part(bundle, counts, suite, split, name, warnings=None, blocks=(), passes=None, cases=()):
    """Счётчики одной части; merge() собирает из всех частей один допуск."""
    if set(counts) != GROUPS or any(type(n) is not int or n < 0 for n in counts.values()):
        raise ValueError('malformed native counters')
    return dict(source=bundle['source'], bundle=fingerprint(bundle), suite=suite, split=split, part=name,
                cases=sorted(cases), blocks=list(blocks), passes={k: list(v) for k, v in (passes or {}).items()},
                counts=counts, warnings=warnings or [])


def merge(bundle, parts, allow_test_failures=False):
    """Один допуск из всех частей этого прогона, и ничего меньше.

    Каждая часть описывает этот самый кандидат и набор тестов; каждая часть
    плана (native_shards.py) есть ровно один раз; часть стенда выполнила ровно
    свои блоки и наборы проходов, самостоятельная — ровно свои наборы.
    """
    errors = plan_errors()
    if errors:
        raise ValueError('inconsistent native plan: ' + '; '.join(errors))
    if any(p.get('source') != bundle['source'] or p.get('bundle') != fingerprint(bundle) for p in parts):
        raise ValueError('native share of another candidate')
    suites = {p.get('suite') for p in parts}
    if len(suites) != 1 or not re.fullmatch('[0-9a-f]{64}', next(iter(suites)) or ''):
        raise ValueError('native shares of different test suites')
    names = [p.get('part') for p in parts]
    if sorted(names, key=str) != sorted(SHARDS.parts()):
        raise ValueError('native parts missing, repeated or unknown')
    cases = SHARDS.published_cases(Path(__file__).resolve().parents[1])
    for p in parts:
        name = p['part']
        if name in SHARDS.STAND:
            if (p.get('split') != 'stand' or p.get('cases') != [] or p.get('blocks') != list(SHARDS.blocks(name))
                    or p.get('passes') != {k: list(v) for k, v in SHARDS.passes(name, cases).items()}):
                raise ValueError('stand part did not run exactly its blocks: ' + name)
        elif (p.get('split') != 'isolated' or p.get('cases') != sorted(SHARDS.ISOLATED[name])
              or p.get('blocks') != [] or p.get('passes') != {} or p.get('warnings')):
            raise ValueError('isolated part did not run exactly its suites: ' + name)
    counts = dict.fromkeys(GROUPS, 0)
    for p in parts:
        if set(p['counts']) != GROUPS or any(type(n) is not int or n < 0 for n in p['counts'].values()):
            raise ValueError('malformed native counters')
        for group, n in p['counts'].items():
            counts[group] += n
    if not all(sum(p['counts'].values()) > 0 for p in parts):
        raise ValueError('native part without checks')
    warnings = [w for p in parts for w in p['warnings']]
    return evidence(bundle, counts, parts[0]['suite'], warnings, allow_test_failures)


STAGE_LINE = re.compile(r'START ([a-z][a-z0-9-]{0,70})')
CASE_NAME = re.compile(r'[a-z][a-z0-9_]{0,63}')


class StageClock:
    """Время этапов по строкам START закрытого журнала: только имена и секунды.

    Поток читает тот же файл, куда стенд пишет вывод, и отмечает момент
    появления каждой строки START. Этап длится до следующего START, поэтому
    учитывается и работа между командами (проверки, ожидания, вызовы бота).
    """

    def __init__(self, log):
        self.log, self.offset, self.marks, self.total = log, 0, [], None
        self.started = time.monotonic()
        self.done = threading.Event()
        self.thread = threading.Thread(target=self.loop, daemon=True)

    def poll(self):
        try:
            with self.log.open('rb') as stream:
                stream.seek(self.offset)
                data = stream.read()
        except OSError:
            return
        end = data.rfind(b'\n') + 1
        self.offset += end
        now = time.monotonic() - self.started
        for line in data[:end].splitlines():
            match = STAGE_LINE.fullmatch(line.decode(errors='replace'))
            if match:
                self.marks.append((match.group(1), now))

    def loop(self):
        while not self.done.wait(0.5):
            self.poll()

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.done.set()
        self.thread.join()
        self.poll()
        self.total = time.monotonic() - self.started

    def report(self):
        ends = [at for _, at in self.marks[1:]] + [self.total]
        return {'total': round(self.total), 'stages': [[name, round(end - at)] for (name, at), end in zip(self.marks, ends)]}


def case_timings(results):
    """Секунды наборов published-main из копий results.json каждого прохода."""
    passes = {}
    for path in sorted(results.glob('*.json')):
        try:
            rows = json.loads(path.read_text())
        except (OSError, ValueError):
            continue
        if isinstance(rows, list) and rows and all(
                isinstance(r, dict) and isinstance(r.get('case'), str) and CASE_NAME.fullmatch(r['case'])
                and type(r.get('seconds')) in (int, float) for r in rows) and STAGE_LINE.fullmatch('START ' + path.stem):
            passes[path.stem] = [[r['case'], round(r['seconds'])] for r in rows]
    return passes


def valid_timings(value):
    """Принимает в журнал и допуск только имена этапов и целые секунды."""
    return (isinstance(value, dict) and set(value) <= {'total', 'stages', 'cases'}
            and type(value.get('total')) is int and value['total'] >= 0
            and isinstance(value.get('stages'), list) and all(
                isinstance(s, list) and len(s) == 2 and isinstance(s[0], str) and STAGE_LINE.fullmatch('START ' + s[0])
                and type(s[1]) is int and s[1] >= 0 for s in value['stages'])
            and isinstance(value.get('cases', {}), dict) and all(
                STAGE_LINE.fullmatch('START ' + k) and isinstance(v, list) and all(
                    isinstance(c, list) and len(c) == 2 and isinstance(c[0], str) and CASE_NAME.fullmatch(c[0])
                    and type(c[1]) is int and c[1] >= 0 for c in v) for k, v in value.get('cases', {}).items()))


def print_timings(timings, title, minimum=15, out=None):
    if not valid_timings(timings):
        return
    write = (lambda line: print(line, file=out)) if out else print
    write('%s: %d s' % (title, timings['total']))
    for name, seconds in timings['stages']:
        if seconds >= minimum:
            write('  %-48s %5d s' % (name, seconds))
    for label, rows in timings.get('cases', {}).items():
        slow = sorted(rows, key=lambda r: -r[1])
        write('  %s: ' % label + ', '.join('%s %d s' % (c, s) for c, s in slow if s >= minimum))


def failed_checks(group, limit=10):
    """Names (only) of failed checks in a failed group, and the last check run."""
    directory = ROOT / 'stand/results' / ('protocol-regressions' if group == 'protocol_regressions' else group)
    try:
        rows = json.loads((directory / 'results.json').read_text())
    except (OSError, ValueError):
        return [], None
    if not isinstance(rows, list):
        return [], None
    rows = [r for r in rows if isinstance(r, dict)]
    if group == 'protocol_regressions':
        rows = [r for r in rows if r.get('name') in ('DNS-01', 'TLS-01', 'ROUTE-01', 'XD-01', 'XD-02')]
    names = [r.get('name') for r in rows]
    safe = [n if isinstance(n, str) and re.fullmatch(r'[A-Za-z0-9 ._:/-]{1,80}', n) else '<unnamed>' for n in names]
    failed = [n for n, r in zip(safe, rows) if isinstance(r, dict) and r.get('passed') is False]
    if group == 'protocol_regressions' and 'TLS-01' in failed:
        try:
            report = json.loads((directory / 'dns.json').read_text())
        except (OSError, ValueError):
            report = {}
        errors = report.get('infrastructure_errors') if isinstance(report, dict) else None
        if isinstance(errors, list) and 'scheduler_control_failed' in errors:
            failed[failed.index('TLS-01')] = 'TLS-01 (scheduler_control_failed)'
    return failed[:limit], (safe[-1] if safe else None)


def failed_protocols(checkout):
    """Only reviewed test names may enter the public failure log."""
    results = ROOT / 'tests/published-main/results.json'
    if not results.is_file():
        return []
    try:
        rows = json.loads(results.read_text())
    except (OSError, ValueError):
        return []
    allowed = {p.stem for p in (checkout / 'tests/integration/fixtures/tests/published-main').glob('*.py')}
    if not isinstance(rows, list):
        return []
    return sorted({r['case'] for r in rows if isinstance(r, dict)
                   and isinstance(r.get('case'), str) and r['case'] in allowed
                   and (r.get('exit') == 'timeout' or type(r.get('exit')) is int and r['exit'] != 0)})


def retried_suites(results):
    """Наборы стенда, прошедшие со второй попытки; в журнал — только имена наборов."""
    try:
        names = json.loads((results / 'retries.json').read_text())
    except (OSError, ValueError):
        return []
    if not isinstance(names, list):
        return []
    return [n for n in names if isinstance(n, str) and re.fullmatch(r'[a-z0-9_-]{1,40}(/[a-z0-9_-]{1,40})?', n)]


def host(local):
    if local:
        if Path('/etc/vpnbot-ci-test-host').read_text().strip() != 'home-build':
            raise ValueError('local proof requires the designated disposable test host')
    elif not (os.environ.get('GITHUB_ACTIONS') == 'true'
              and os.environ.get('RUNNER_ENVIRONMENT') == 'github-hosted'):
        raise ValueError('a fresh GitHub-hosted VM is required')


def rollback_reference(branch):
    channel = 'dev' if branch == 'dev' else 'latest'
    ref = BUNDLE_REPO + ':bundle-' + channel
    # Сбой сети повторяем; «манифеста нет» — окончательный ответ реестра.
    for delay in (*ci_retry.DELAYS, None):
        probe = subprocess.run(['docker', 'manifest', 'inspect', ref], capture_output=True,
                               text=True, timeout=90)
        if probe.returncode == 0:
            return ref
        if delay is None or re.search(r'\b(?:manifest unknown|no such manifest)\b', probe.stderr, re.I):
            break
        time.sleep(delay)
    # The first master publication has no stable bundle yet. Use a previously
    # admitted dev release, never the untested candidate. An authentication or
    # network error must not silently select a different rollback release.
    if channel == 'latest' and re.search(r'\b(?:manifest unknown|no such manifest)\b', probe.stderr, re.I):
        print('First stable publication: rollback uses the admitted dev bundle')
        return BUNDLE_REPO + ':bundle-dev'
    raise RuntimeError('cannot resolve the previous admitted release')


def assets(checkout, manifest, client_pack=None, client_sha=None):
    bundle = read(manifest, exact=True)
    for image in bundle['images'].values():
        network('docker', 'pull', image)
    # The former complete release is a rollback input, never an admission report.
    # Only the previous PHP and NGINX images are pulled, even for a larger legacy set.
    if os.environ.get('CI_FIRST_RELEASE') == '1':
        # Явный флажок первой публикации в новом реестре: прежнего допущенного
        # комплекта ещё нет, откат проверяется на сам кандидат.
        print('First release: no admitted release yet; rollback checks use the candidate itself')
        previous = read(manifest, previous=True)
    else:
        ref = rollback_reference(os.environ.get('GITHUB_REF_NAME'))
        network('docker', 'pull', ref)
        image = command('docker', 'image', 'inspect', '--format', '{{.Id}}', ref)
        container = command('docker', 'create', '--network', 'none', image, '/bundle.json')
        try:
            with tempfile.TemporaryDirectory() as directory:
                previous = Path(directory) / 'bundle.json'
                command('docker', 'cp', container + ':/bundle.json', str(previous))
                previous = read(previous, previous=True)
        finally:
            command('docker', 'rm', container)
    # The pair changes together; current protocol data is never replaced by an
    # old backup during rollback. No mutable tag is used to select these images.
    atomic(manifest.with_name('rollback-bundle.json'), canonical(previous))
    previous = {name: previous['images'][name] for name in ('php', 'ng')}
    for image in previous.values():
        network('docker', 'pull', image)
    atomic(manifest.with_name('rollback-images.json'), canonical(previous))
    destination = manifest.with_name('client-tools')
    if client_pack is not None:
        from ci_native_clients import restore
        restore(client_pack, client_sha, bundle, destination)
    else:
        build_clients(checkout, bundle)
        client_downloads(destination)
    print('Candidate images, rollback pair and disposable clients prepared')


def build_clients(checkout, bundle):
    values = dict(line.split('=', 1) for line in (checkout / '.env').read_text().splitlines()
                  if line and not line.startswith('#') and '=' in line)
    args = ['docker', 'build', '--pull', '--build-context', 'download-tools=' + str(checkout / 'dockerfile'),
            '-t', CLIENT_IMAGE, '-f', str(checkout / 'tests/integration/clients.dockerfile')]
    inputs = {name.upper() + '_IMAGE': bundle['images'][name] for name in ('wg', 'php', 'ss', 'ipsec')}
    inputs['GO_IMAGE'] = 'golang:' + values['PROTOCOL_GO_VERSION'] + '-alpine'
    inputs.update({name: values[name] for name in ('MIERU_VERSION', 'MIERU_SOURCE_SHA256', 'DNSTT_REF',
                                                'SINGBOX_VERSION', 'SINGBOX_SHA256')})
    for name, value in inputs.items():
        args += ['--build-arg', name + '=' + value]
    # This context contains test code only, never the checkout's .git or state.
    args.append(str(checkout / 'tests/integration'))
    # Сборка скачивает базовые образы и исходники клиентов: сетевой сбой — не
    # повод перезапускать всё задание.
    retrying(lambda: subprocess.run(args, check=True, timeout=1200), errors=(subprocess.CalledProcessError,))


def test(checkout, manifest, output, allow_test_failures=False, name=None):
    name = name or SHARDS.ALL
    if os.geteuid() != 0:
        raise ValueError('network namespace tests require root on the disposable VM')
    if ROOT.exists():
        raise ValueError('an old test directory exists; refusing to reuse state')
    bundle = read(manifest, exact=True)
    if command('git', '-c', 'safe.directory=' + str(checkout), '-C', str(checkout), 'rev-parse', 'HEAD') != bundle['source']:
        raise ValueError('candidate does not match checkout')
    previous = read(manifest.with_name('rollback-bundle.json'), previous=True)
    baseline = json.loads(manifest.with_name('rollback-images.json').read_text())
    if baseline != {name: previous['images'][name] for name in ('php', 'ng')}:
        raise ValueError('rollback images do not match the previous PHP and NGINX pair')
    output.unlink(missing_ok=True)
    suite = identity(checkout)
    ROOT.mkdir(mode=0o700)
    (ROOT / 'home').mkdir(mode=0o700)
    (ROOT / 'owner').write_text('vpnbot-hosted-ci\n')
    sys.path.insert(0, str(checkout / 'tests/integration'))
    import bootstrap
    # Whitelist, rather than blacklist: Actions runtime/registry credentials and
    # SSH_AUTH_SOCK must not be inherited by the stand or test subprocesses.
    os.environ.clear()
    os.environ.update(bootstrap.ENV)
    command('git', 'config', '--global', '--add', 'safe.directory', str(checkout))
    atomic(ROOT / 'rollback-images.json', canonical(baseline))
    atomic(ROOT / 'rollback-bundle.json', canonical(previous))
    results = ROOT / 'results'
    results.mkdir(mode=0o700)
    clock = StageClock(ROOT / 'private.log')
    try:
        stand(checkout, manifest, bundle, results, clock, allow_test_failures, name)
    finally:
        if clock.total is not None:
            atomic(results / 'timings.json', canonical(clock.report() | {'cases': case_timings(results)}))
    timings = json.loads((results / 'timings.json').read_text())
    finish(checkout, manifest, bundle, output, suite, results, timings, name, allow_test_failures)


def stand(checkout, manifest, bundle, results, clock, allow_test_failures, name):
    import bootstrap
    cases = SHARDS.ISOLATED.get(name)
    with (ROOT / 'private.log').open('wb') as log, clock:
        # Redirect Python and child process output, including tracebacks, away
        # from the Actions log. The public result is an allowlist of counters.
        original_out, original_err = os.dup(1), os.dup(2)
        try:
            sys.stdout.flush(); sys.stderr.flush()
            os.dup2(log.fileno(), 1); os.dup2(log.fileno(), 2)
            shutil.copytree(manifest.with_name('client-tools'), ROOT / 'stand/bin')
            if cases:
                # No stand: only what the self-contained suites read.
                if command('docker', 'ps', '-aq'):
                    raise RuntimeError('isolated suites require a Docker host without containers')
                source = checkout / 'tests/integration'
                shutil.copytree(source / 'fixtures', ROOT, dirs_exist_ok=True)
                shutil.copytree(source / 'suite', ROOT / 'suite', dirs_exist_ok=True)
                bootstrap.docker_file(bundle['images']['masque'], '/usr/local/bin/xray', ROOT / 'tests/xray')
                run = subprocess.run([sys.executable, str(ROOT / 'suite/isolated.py'), '--checkout', str(checkout),
                                      '--manifest', str(manifest), '--results', str(results),
                                      '--cases', ','.join(cases)], timeout=6600)  # 2 suites x 2 attempts x 1500 s
            else:
                bootstrap.bootstrap(checkout, bundle, CLIENT_IMAGE)
                os.environ['VPNBOT_NATIVE_PART'] = name
                run = subprocess.run([sys.executable, str(ROOT / 'suite/run.py'), '--checkout', str(checkout),
                                      '--manifest', str(manifest), '--results', str(results)] +
                                     (['--allow-test-failures'] if allow_test_failures else []),
                                     # Монолит home-build проходит все блоки и наборы подряд (~2,5 ч).
                                     timeout=13500 if name == SHARDS.ALL else 9000)
        finally:
            sys.stdout.flush(); sys.stderr.flush()
            os.dup2(original_out, 1); os.dup2(original_err, 2)
            os.close(original_out); os.close(original_err)
    if run.returncode in (os.EX_TEMPFAIL, -signal.SIGKILL, -signal.SIGTERM, 137, 143):
        raise InterruptedError('ephemeral VPN matrix interrupted')
    if run.returncode:
        raise RuntimeError('ephemeral VPN matrix failed')


def finish(checkout, manifest, bundle, output, suite, results, timings, name, allow_test_failures):
    checks = json.loads((results / 'summary.json').read_text())
    warnings = json.loads((results / 'warnings.json').read_text())
    if name in SHARDS.ISOLATED:
        if warnings:
            raise ValueError('isolated suites produce no warnings')
        result = part(bundle, checks, suite, 'isolated', name, cases=SHARDS.ISOLATED[name])
    else:
        # Стенд сам отчитывается, какие блоки и наборы проходов выполнил:
        # пропуск из-за ошибки в условиях виден здесь, а не только в merge().
        blocks = json.loads((results / 'blocks.json').read_text())
        passes = json.loads((results / 'passes.json').read_text())
        cases = SHARDS.published_cases(checkout)
        if blocks != list(SHARDS.blocks(name)) or passes != {k: list(v) for k, v in SHARDS.passes(name, cases).items()}:
            raise ValueError('native stand skipped or repeated planned work')
        if name == SHARDS.ALL:
            result = evidence(bundle, checks, suite, warnings, allow_test_failures)
        else:
            result = part(bundle, checks, suite, 'stand', name, warnings, blocks, passes)
    if name != SHARDS.ALL:
        result['timings'] = timings
    if identity(checkout) != suite or bundle != read(manifest, exact=True):
        raise ValueError('test inputs changed')
    if command('git', '-C', str(checkout), 'rev-parse', 'HEAD') != bundle['source']:
        raise ValueError('checkout changed during tests')
    atomic(output, canonical(result))
    output.chmod(0o644)  # Only public identifiers; uploader runs without sudo.
    print('Ephemeral VPN stand: all required groups passed; checks:',
          result['checks'] if 'checks' in result else sum(result['counts'].values()))
    from ci_release_policy import announce
    announce(warnings, 'native')
    retried = retried_suites(results)
    if retried:
        print('Passed on the second attempt:', ', '.join(retried))
    print_timings(timings, 'Stage timings')


def cleanup():
    if not (ROOT / 'owner').is_file() or (ROOT / 'owner').read_text() != 'vpnbot-hosted-ci\n':
        raise ValueError('refusing to clean an unowned directory')
    bot = ROOT / 'stand/bot'
    if (bot / 'scripts/stop_update.sh').is_file():
        subprocess.run(['sh', 'scripts/stop_update.sh', 'update/update_pid'], cwd=bot, capture_output=True)
    # Cleanup only the disposable installation/clients, never a global prune.
    ids = command('docker', 'ps', '-aq').split()
    for ident in ids:
        data = json.loads(command('docker', 'inspect', ident))[0]
        labels = data['Config'].get('Labels') or {}
        name = data['Name'].removeprefix('/')
        owned_probe = name.startswith(('vpnbot-ci-retain-', 'vpnbot-warp-udp-', 'vpnbot-warp-modules-')) or name == 'vpnbot-ci-unit'
        if labels.get('com.docker.compose.project') == 'vpnbot-audit' or labels.get('vpnbot.hosted-ci') == 'true' or owned_probe:
            command('docker', 'rm', '-f', ident)
    for network in command('docker', 'network', 'ls', '-q', '--filter', 'label=vpnbot.hosted-ci=true').split():
        command('docker', 'network', 'rm', network)
    for network in ('vpnbot-audit_default', 'vpnbot-audit_xray', 'vpnbot-protocol-test', 'vpnbot-warp-udp-test'):
        subprocess.run(['docker', 'network', 'rm', network], capture_output=True)
    for volume in ('vpnbot-audit_adguard', 'vpnbot-audit_warp'):
        subprocess.run(['docker', 'volume', 'rm', volume], capture_output=True)
    shutil.rmtree(ROOT)
    print('Disposable data and one-run keys removed')


def print_plan(runner):
    """Матрица задания native для GITHUB_OUTPUT: план целиком из native_shards.py."""
    errors = plan_errors()
    if errors:
        raise ValueError('inconsistent native plan: ' + '; '.join(errors))
    if runner not in ('github-hosted', 'self-hosted'):
        raise ValueError('unknown runner environment')
    print('matrix=' + json.dumps({'include': SHARDS.matrix(runner == 'self-hosted')}, separators=(',', ':')))


def summarize(parts):
    """Время частей в журнал и в сводку задания: только имена и секунды."""
    summary = os.environ.get('GITHUB_STEP_SUMMARY')
    rows = sorted(((p.get('timings') or {}).get('total', 0), p.get('part')) for p in parts
                  if valid_timings(p.get('timings')) and p.get('part') in SHARDS.parts())
    lines = ['| Часть native | Время |', '|---|---|'] + ['| %s | %d мин |' % (n, t // 60) for t, n in reversed(rows)]
    for p in sorted(parts, key=lambda p: -((p.get('timings') or {}).get('total', 0))):
        if p.get('part') in SHARDS.parts():
            print_timings(p.get('timings'), 'Part ' + p['part'], minimum=30)
    if summary:
        with open(summary, 'a') as out:
            out.write('\n'.join(lines) + '\n')


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('action', choices=('assets', 'test', 'cleanup', 'merge', 'plan'))
    parser.add_argument('--manifest', type=Path)
    parser.add_argument('--client-pack', type=Path)
    parser.add_argument('--client-sha')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--local-test', action='store_true')
    parser.add_argument('--allow-test-failures', action='store_true')
    # Часть native-проверки (native_shards.py): 'all' — полный стенд с
    # самостоятельными наборами; остальные части — только на серверах GitHub.
    parser.add_argument('--part', default=SHARDS.ALL)
    parser.add_argument('--parts', type=Path)
    parser.add_argument('--runner')
    args = parser.parse_args()
    if (args.client_pack is None) != (args.client_sha is None) or (args.client_pack is not None and args.action != 'assets'):
        parser.error('client pack and digest are required together for assets')
    if args.part != SHARDS.ALL and args.part not in SHARDS.parts():
        raise ValueError('unknown native part')
    if args.part != SHARDS.ALL and (args.local_test or args.action != 'test'):
        raise ValueError('split native testing runs on GitHub-hosted runners only')
    if args.action == 'plan':
        print_plan(args.runner)
        return
    if args.action == 'merge':
        # Only reads shares already produced by the runners of this run.
        bundle = read(args.manifest.resolve(), exact=True)
        parts = [json.loads(path.read_text()) for path in sorted(args.parts.glob('*.json'))]
        atomic(args.output.resolve(), canonical(merge(bundle, parts, args.allow_test_failures)))
        print('Native admission merged from', len(parts), 'shares')
        summarize(parts)
        return
    host(args.local_test)
    checkout = Path(__file__).resolve().parents[1]
    if args.action == 'assets': assets(checkout, args.manifest.resolve(), args.client_pack, args.client_sha)
    elif args.action == 'test': test(checkout, args.manifest.resolve(), args.output.resolve(), args.allow_test_failures,
                                     args.part)
    else: cleanup()


FINALLY_STAGES = {'stop-worker', 'final-pause-cron', 'restore-baseline'}


if __name__ == '__main__':
    try:
        main()
    except Exception as error:
        # Do not serialize command arguments, generated data or raw exceptions.
        print('Ephemeral test rejected: ' + type(error).__name__, file=sys.stderr)
        failed = failed_protocols(Path(__file__).resolve().parents[1])
        if failed:
            print('Failed protocol groups: ' + ', '.join(failed), file=sys.stderr)
            for group in failed:
                checks, last = failed_checks(group)
                print('  ' + group + ': failed checks: ' + (', '.join(checks) or 'none recorded')
                      + '; last check: ' + (last or 'none'), file=sys.stderr)
        log = ROOT / 'private.log'
        if log.is_file():
            stages = re.findall(r'^START ([a-z][a-z0-9-]{0,70})$', log.read_text(errors='replace'), re.M)
            if stages:
                print('Last test stage: ' + stages[-1], file=sys.stderr)
            # After a failure the suite still runs its finally stages; name the
            # stage that failed before them (names only, no output).
            work = [stage for stage in stages if stage not in FINALLY_STAGES]
            if work and work[-1] != stages[-1]:
                print('Failed test stage: ' + work[-1], file=sys.stderr)
        try:
            print_timings(json.loads((ROOT / 'results/timings.json').read_text()), 'Stage timings', out=sys.stderr)
        except (OSError, ValueError):
            pass
        sys.exit(os.EX_TEMPFAIL if isinstance(error, (InterruptedError, subprocess.TimeoutExpired)) else 1)
