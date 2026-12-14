"""Данные шага проверяются локально. В консоль выходят только счётчики."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
import ci_scan_layers as layers


def policy():
    private = layers.markers()
    if not private and (os.environ.get('RUNNER_ENVIRONMENT') == 'self-hosted' or os.environ.get('VPNBOT_PRIVATE_MARKERS')):
        raise ValueError('marker list unavailable')
    return layers.known(), private


def inspect_stream(stream, rules):
    return any(layers.scan_bytes('', block, 'output', *rules) for block in layers.pieces(stream))


def unit_indices(log):
    """Only ordinals and source line numbers from the checked tree, never log text."""
    tests = sorted(p for p in (Path(__file__).resolve().parents[1]/'tests').glob('*_test.*')
                   if p.suffix in {'.php', '.py'} and not p.is_symlink())
    known = {p.name.encode(): (i, p) for i,p in enumerate(tests, 1)}
    found = set()
    log.seek(0)
    while len(found) < 10 and (line := log.readline(4096)):
        py = re.match(rb'(?:FAIL|ERROR): (test_\w+) \((\w+_test)\.', line)
        php = re.fullmatch(rb'BLOCK (?:timeout )?(\w+_test\.php)\s*', line)
        name = py[2]+b'.py' if py else php[1] if php else None
        if name not in known:
            continue
        index, path = known[name]
        number = 0
        if py:
            with path.open('rb') as source:
                number = next((n for n,row in enumerate(source, 1)
                               if row.lstrip().startswith(b'def '+py[1]+b'(')), 0)
        found.add((index, number))
    return sorted(found)


def run(script):
    rules = policy()
    env = os.environ.copy()
    # Bash не получает прямой доступ к файлам вывода runner через эти переменные.
    with tempfile.TemporaryDirectory(dir=env['RUNNER_TEMP']) as directory, tempfile.TemporaryFile(dir=directory) as log:
        files = {}
        for key in ('GITHUB_STEP_SUMMARY','GITHUB_OUTPUT','GITHUB_ENV','GITHUB_PATH','GITHUB_STATE'):
            if env.get(key):
                path = Path(directory) / key
                path.touch(mode=0o600)
                files[key] = path
                env[key] = str(path)
        result = subprocess.run(['bash','--noprofile','--norc','-eo','pipefail',script],
                                env=env, stdout=log, stderr=subprocess.STDOUT)
        log.seek(0)
        # Не воспроизводим произвольный текст и команды ::...:: из сборки.
        # Срабатывание на скрытом журнале не превращает сбой теста в успех.
        hidden = int(inspect_stream(log, rules))
        approved = {}
        for key, path in files.items():
            if path.is_symlink() or not path.is_file() or path.stat().st_size > 1024*1024:
                raise ValueError('invalid command file')
            data = path.read_bytes()
            if layers.scan_bytes('', data, 'output', *rules):
                if key != 'GITHUB_STEP_SUMMARY':
                    raise ValueError('unsafe step output')
                hidden += 1
            else:
                approved[key] = data
        for key, data in approved.items():
            if data:
                with open(os.environ[key], 'ab') as out:
                    out.write(data)
        if result.returncode and not hidden:
            for index, line in unit_indices(log):
                print('Unit index', index, 'line', line)
        print('Step exit:', result.returncode, 'blocked log or summary:', hidden)
        return result.returncode


def check_pack(path, rules):
    # docker save содержит также файлы вне графа OCI. Каждый слой и каждый
    # служебный файл проверяем до загрузки даже при отсутствии ссылки в index.
    import json
    with tarfile.open(path, 'r:') as archive:
        listing = archive.extractfile('manifest.json').read(1024*1024)
        images = json.loads(listing, object_pairs_hook=layers.unique_object)
        if len(images)!=1 or not images[0]['Layers']:
            raise ValueError('unexpected client pack')
        pending = set(images[0]['Layers'])
        seen = set()
        for item in archive:
            if item.name in seen or not (item.isdir() or item.isfile()):
                raise ValueError('invalid member')
            seen.add(item.name)
            name, hits = layers.entry_name(item.name, 'artifact', *rules, not item.isdir())
            if hits:
                raise ValueError('unsafe name')
            if not item.isfile():
                continue
            with archive.extractfile(item) as stream:
                if item.name in pending:
                    pending.remove(item.name)
                    hits = layers.scan_layer(stream, len(seen), *rules)
                else:
                    hits = layers.scan_file(stream, name, 'artifact', *rules)
                if hits:
                    raise ValueError('unsafe client pack')
        if pending:
            raise ValueError('missing layer')


def check_file(path, name, rules):
    label, hits = layers.entry_name(name, 'artifact', *rules)
    if hits:
        raise ValueError('unsafe name')
    if name == 'client-image.tar':
        check_pack(path, rules)
    else:
        with path.open('rb') as stream:
            if layers.scan_file(stream, label, 'artifact', *rules):
                raise ValueError('unsafe artifact')


def stage():
    rules = policy()
    temp = Path(os.environ['RUNNER_TEMP']).resolve()
    name = os.environ['ARTIFACT_NAME']
    if layers.scan_bytes('', name.encode(), 'artifact', *rules):
        raise ValueError('unsafe artifact name')
    source = Path(os.environ['ARTIFACT_PATH'])
    pattern = source.name == '*.json'
    if pattern:
        source = source.parent
    if source == temp or not source.is_relative_to(temp) or source.resolve(strict=True) != source:
        raise ValueError('unsafe source')
    files = list(source.glob('*.json' if pattern else '**/*')) if source.is_dir() else [source]
    target = Path(tempfile.mkdtemp(prefix='checked-', dir=temp))
    count = 0
    try:
        for path in files:
            if path.is_symlink() or path.resolve(strict=True) != path:
                raise ValueError('unsafe link')
            if path.is_dir():
                continue
            if not path.is_file() or path.stat().st_nlink != 1:
                raise ValueError('unexpected file')
            rel = path.relative_to(source) if source.is_dir() else Path(path.name)
            checked = target / rel
            checked.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(path, checked)
            check_file(checked, rel.as_posix(), rules)
            count += 1
        if not count:
            raise ValueError('empty artifact')
        with open(os.environ['GITHUB_OUTPUT'],'a') as out:
            print('path='+str(target),file=out)
    except BaseException:
        shutil.rmtree(target)
        raise
    print('Verified artifact files:',count)
    return 0


if __name__=='__main__':
    try:
        if len(sys.argv)==3 and sys.argv[1]=='run':
            sys.exit(run(sys.argv[2]))
        if sys.argv[1:]==['stage']:
            sys.exit(stage())
        raise ValueError('invalid arguments')
    except Exception:
        print('Publication blocked. Data withheld.',file=sys.stderr)
        sys.exit(2)
