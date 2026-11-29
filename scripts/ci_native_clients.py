"""Prepare the disposable CI clients once and verify them on each native runner."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile

from ci_hosted_test import CLIENT_IMAGE, build_clients, client_downloads, client_releases, host
from image_bundle import atomic, canonical, command, fingerprint, read


def digest(path):
    result = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b''):
            result.update(chunk)
    return result.hexdigest()


def tool_names():
    return {name for _, _, names in client_releases() for name in names.values()}


def valid_image(value):
    return (isinstance(value, dict) and set(value) == {'id', 'layers'} and isinstance(value['layers'], list)
            and bool(value['layers']) and all(isinstance(s, str) and re.fullmatch(r'sha256:[0-9a-f]{64}', s)
                                              for s in [value['id'], *value['layers']]))


def image_identity():
    identity, layers = command('docker', 'image', 'inspect', '--format', '{{.Id}} {{json .RootFS.Layers}}',
                               CLIENT_IMAGE).split(' ', 1)
    value = {'id': identity, 'layers': json.loads(layers)}
    if not valid_image(value):
        raise ValueError('invalid Docker image identity')
    return value


def files(pack):
    tools = pack / 'tools'
    if tools.is_symlink() or not tools.is_dir() or {f.name for f in tools.iterdir()} != tool_names():
        raise ValueError('unexpected client tool inventory')
    items = [pack / 'client-image.tar', *(tools / name for name in sorted(tool_names()))]
    if any(p.is_symlink() or not p.is_file() for p in items):
        raise ValueError('client pack must contain regular files')
    return {str(p.relative_to(pack)): digest(p) for p in items}


def prepare(checkout, bundle, output):
    if output.exists() or output.is_symlink():
        raise ValueError('client pack output already exists')
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        pack = Path(temp) / 'clients'
        pack.mkdir(mode=0o700)
        build_clients(checkout, bundle)
        client_downloads(pack / 'tools')
        command('docker', 'image', 'save', '--output', str(pack / 'client-image.tar'), CLIENT_IMAGE)
        metadata = {'schema': 1, 'bundle': fingerprint(bundle), 'image': image_identity(), 'files': files(pack)}
        atomic(pack / 'receipt.json', canonical(metadata))
        pack.rename(output)


def restore(pack, expected, bundle, destination):
    receipt = pack / 'receipt.json'
    if (not re.fullmatch(r'[0-9a-f]{64}', expected or '') or pack.is_symlink() or not pack.is_dir()
            or {p.name for p in pack.iterdir()} != {'client-image.tar', 'receipt.json', 'tools'}
            or receipt.is_symlink() or not receipt.is_file() or receipt.stat().st_size > 64 * 1024
            or digest(receipt) != expected):
        raise ValueError('client pack receipt does not match this job')
    meta = json.loads(receipt.read_bytes())
    if (not isinstance(meta, dict) or set(meta) != {'schema', 'bundle', 'image', 'files'}
            or type(meta['schema']) is not int or meta['schema'] != 1 or meta['bundle'] != fingerprint(bundle)
            or not valid_image(meta['image']) or meta['files'] != files(pack)):
        raise ValueError('client pack does not match the candidate or file checksums')
    if destination.exists() or destination.is_symlink():
        raise ValueError('client tool directory already exists')
    command('docker', 'image', 'load', '--input', str(pack / 'client-image.tar'))
    if image_identity() != meta['image']:
        raise ValueError('loaded client image differs from prepared image')
    with tempfile.TemporaryDirectory(dir=destination.parent) as temp:
        tools = Path(temp) / 'tools'
        tools.mkdir(mode=0o700)
        for name in tool_names():
            target = tools / name
            shutil.copyfile(pack / 'tools' / name, target)
            target.chmod(0o700)
        tools.rename(destination)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--manifest', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--local-test', action='store_true')
    args = parser.parse_args()
    host(args.local_test)
    try:
        prepare(Path(__file__).resolve().parents[1], read(args.manifest), args.output)
    except (InterruptedError, subprocess.TimeoutExpired):
        raise SystemExit(os.EX_TEMPFAIL) from None
