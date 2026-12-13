#!/usr/bin/env python3
"""Аудит 09.12, М02: кандидат проверяется в локальном OCI-архиве и только потом
публикуется — ровно тем же digest. Подменный реестр, без сети."""
import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))
import ci_push_oci as pusher  # noqa: E402
import ci_retry  # noqa: E402
import ci_scan_layers as layers  # noqa: E402

KEY = ('-' * 5 + 'BEGIN OPENSSH PRIVATE KEY' + '-' * 5 + '\n' + base64.b64encode(bytes(range(200))).decode()
       + '\n' + '-' * 5 + 'END OPENSSH PRIVATE KEY' + '-' * 5 + '\n').encode()


def digest(data):
    return 'sha256:' + hashlib.sha256(data).hexdigest()


def layer(files):
    stream = io.BytesIO()
    with tarfile.open(fileobj=stream, mode='w:gz') as archive:
        for name, data in files.items():
            info = tarfile.TarInfo(name.lstrip('/'))
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return stream.getvalue()


def oci_archive(path, layer_files, manifests=1, tamper=False):
    """OCI-архив как у buildx output type=oci; blobs/sha256/<hex>, index.json."""
    blobs = {}

    def blob(data):
        blobs[digest(data)] = data
        return {'mediaType': 'application/octet-stream', 'digest': digest(data), 'size': len(data)}
    config = blob(json.dumps({'architecture': 'amd64', 'os': 'linux', 'config': {}, 'history': []}).encode())
    image = {'schemaVersion': 2, 'mediaType': 'application/vnd.oci.image.manifest.v1+json', 'config': config,
             'layers': [blob(layer(files)) for files in layer_files]}
    top = blob(json.dumps(image).encode())
    top['mediaType'] = image['mediaType']
    index = {'schemaVersion': 2, 'manifests': [top] * manifests}
    with tarfile.open(path, 'w') as archive:
        entries = {'oci-layout': b'{"imageLayoutVersion":"1.0.0"}', 'index.json': json.dumps(index).encode()}
        entries.update({'blobs/sha256/' + d.split(':')[1]: data for d, data in blobs.items()})
        if tamper:
            name = 'blobs/sha256/' + image['layers'][0]['digest'].split(':')[1]
            entries[name] = layer({'/bin/sh': b'replaced'})
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return top['digest'], image


class Response(io.BytesIO):
    def __init__(self, status=200, body=b'', headers=None):
        super().__init__(body)
        self.status, self.headers = status, headers or {}


class Registry:
    def __init__(self, present=(), wrong_digest=False):
        self.blobs, self.manifests, self.present, self.wrong, self.calls = {}, {}, set(present), wrong_digest, []

    def __call__(self, url, method='GET', headers=None, data=None):
        headers = headers or {}
        self.calls.append((method, url.split('?')[0], headers.get('Authorization', '').split(' ')[0]))
        if '/token?' in url:
            assert 'pull,push' in url
            return Response(body=b'{"token": "push-t0ken"}')
        if method == 'HEAD':
            name = url.rsplit('/', 1)[1]
            if name in self.present or name in self.blobs:
                return Response()
            raise urllib.error.HTTPError(url, 404, 'missing', {}, None)
        if method == 'POST':
            return Response(202, headers={'Location': '/v2/owner/vpnbot-demo/blobs/uploads/u1?state=s'})
        if method == 'PUT' and '/blobs/uploads/' in url:
            body = data.read() if hasattr(data, 'read') else data
            expected = url.split('digest=')[1].replace('%3A', ':')
            assert digest(body) == expected and int(headers['Content-Length']) == len(body)
            self.blobs[expected] = body
            return Response(201)
        if method == 'PUT' and '/manifests/' in url:
            self.manifests[url.rsplit('/', 1)[1]] = data
            value = digest(data + (b' ' if self.wrong else b''))
            return Response(201, headers={'Docker-Content-Digest': value})
        raise AssertionError((method, url))


class PushTest(unittest.TestCase):
    REF = 'ghcr.io/owner/vpnbot-demo:candidate-1-1'

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = self.dir.name + '/image.tar'
        self.env = patch.dict(os.environ, {'REGISTRY_USERNAME': 'actor', 'REGISTRY_PASSWORD': 'registry-s3cret'})
        self.env.start()
        self.addCleanup(self.env.stop)
        sleep = patch.object(ci_retry.time, 'sleep')
        sleep.start()
        self.addCleanup(sleep.stop)

    def push(self, registry):
        with patch.object(pusher, 'request', registry):
            return pusher.push(self.path, self.REF)

    def scan(self, expected):
        receipt = {}
        self.assertFalse(layers.scan_archive(self.path, set(), receipt=receipt)[0])
        os.environ.update(OCI_SCAN_RECEIPT=json.dumps(receipt), OCI_BUILD_DIGEST=expected)

    def test_push_rejects_replaced_file_and_unverified_build_before_any_request(self):
        sink = Registry()
        top, _ = oci_archive(self.path, [{'sample': b'first'}])
        with patch.dict(os.environ, OCI_SCAN_RECEIPT=''), self.assertRaises(ValueError):
            self.push(sink)
        self.scan(digest(b'different build'))
        with self.assertRaises(ValueError):
            self.push(sink)
        self.scan(top)
        with open(self.path, 'ab') as f:
            f.write(b'changed padding')
        with self.assertRaises(ValueError):
            self.push(sink)
        oci_archive(self.path, [{'sample': b'second'}])
        with self.assertRaises(ValueError):
            self.push(sink)
        self.assertEqual(sink.calls, [])

    def test_foreign_upload_host_or_port_never_receives_registry_authorization(self):
        top, _ = oci_archive(self.path, [{'sample': b'first'}])
        self.scan(top)
        for host in ('storage.example.invalid', 'ghcr.io:444', 'ghcr.io:443'):
            received = []
            class Storage(Registry):
                def __call__(self, url, method='GET', headers=None, data=None):
                    if method == 'POST':
                        return Response(202, headers={'Location': 'https://' + host + '/upload'})
                    if method == 'PUT' and '/upload?' in url:
                        received.append('Authorization' in headers)
                        data.read()
                        return Response(201)
                    return super().__call__(url, method, headers, data)
            self.assertEqual(self.push(Storage()), top)
            self.assertEqual(received, [host == 'ghcr.io:443'] * 2)

    def test_the_scanned_bytes_are_published_under_the_same_digest(self):
        top, image = oci_archive(self.path, [{'/bin/sh': b'\x7fELF'}, {'/etc/motd': b'hi'}])
        self.scan(top)
        registry = Registry(present=[image['layers'][0]['digest']])
        self.assertEqual(self.push(registry), top)
        self.assertEqual(set(registry.blobs), {image['config']['digest'], image['layers'][1]['digest']}, 'an existing blob is not uploaded again')
        self.assertEqual(digest(registry.manifests['candidate-1-1']), top)
        self.assertTrue(all(kind == 'Bearer' for method, url, kind in registry.calls if '/token' not in url))
        self.assertEqual([kind for method, url, kind in registry.calls if '/token' in url], ['Basic'])

    def test_a_registry_digest_mismatch_or_a_damaged_archive_fails(self):
        top, _ = oci_archive(self.path, [{'/bin/sh': b'x'}])
        self.scan(top)
        with self.assertRaisesRegex(ValueError, 'registry digest'):
            self.push(Registry(wrong_digest=True))
        oci_archive(self.path, [{'/bin/sh': b'x'}], tamper=True)
        with self.assertRaisesRegex(ValueError, 'digest|descriptor'):
            self.push(Registry())
        oci_archive(self.path, [{'/bin/sh': b'x'}], manifests=2)
        with self.assertRaisesRegex(ValueError, 'exactly one manifest'):
            self.scan(top)

    def test_credentials_and_reference_are_required(self):
        oci_archive(self.path, [{'/bin/sh': b'x'}])
        with patch.dict(os.environ, {'REGISTRY_PASSWORD': ''}), self.assertRaisesRegex(ValueError, 'credentials'):
            self.push(Registry())
        with patch.object(pusher, 'request', Registry()), self.assertRaisesRegex(ValueError, 'reference'):
            pusher.push(self.path, 'ghcr.io/owner/vpnbot-demo')

    def test_command_line_never_prints_the_upload_address(self):
        oci_archive(self.path, [{'/bin/sh': b'x'}], tamper=True)
        result = subprocess.run([sys.executable, str(ROOT / 'scripts/ci_push_oci.py'), self.path, 'ghcr.invalid/o/n:t'],
                                capture_output=True, text=True, env=os.environ | {'REGISTRY_USERNAME': '', 'REGISTRY_PASSWORD': ''})
        self.assertEqual((result.returncode, result.stderr.strip()), (2, 'OCI push failed: ValueError'))


class ArchiveScanTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.path = self.dir.name + '/image.tar'

    def test_archive_is_scanned_layer_by_layer_before_publication(self):
        oci_archive(self.path, [{'/opt/app/id_ed25519': KEY}, {'/bin/sh': b'x'}])
        found, count = layers.scan_archive(self.path, set())
        self.assertEqual(count, 2)
        self.assertEqual(sorted(row[0] for row in found), ['SSH identity', 'private key'])
        oci_archive(self.path, [{'/bin/sh': b'x'}])
        self.assertEqual(layers.scan_archive(self.path, set()), ([], 1))

    def test_a_blob_that_does_not_match_its_descriptor_stops_the_gate(self):
        oci_archive(self.path, [{'/bin/sh': b'x'}], tamper=True)
        with self.assertRaisesRegex(ValueError, 'digest|descriptor'):
            layers.scan_archive(self.path, set())

    def test_no_receipt_on_index_leak_or_duplicate(self):
        oci_archive(self.path, [{'/opt/clean': b'x'}])
        with tarfile.open(self.path) as src:
            files = [(item.name, src.extractfile(item).read()) for item in src]
        for repeated in (True, False):
            with tarfile.open(self.path, 'w') as dst:
                for name, data in files:
                    if name == 'index.json' and not repeated:
                        index = json.loads(data)
                        index['annotations'] = {'note':'ghp_'+'x'*36}
                        data = json.dumps(index).encode()
                    item = tarfile.TarInfo(name)
                    item.size = len(data)
                    dst.addfile(item,io.BytesIO(data))
                    if name == 'index.json' and repeated:
                        dst.addfile(item,io.BytesIO(data))
            receipt = {'stale': True}
            if repeated:
                with self.assertRaises(ValueError):
                    layers.scan_archive(self.path,set(),receipt=receipt)
            else:
                self.assertTrue(layers.scan_archive(self.path,set(),receipt=receipt)[0])
            self.assertFalse(receipt)

    def test_command_line_exit_codes(self):
        with tempfile.NamedTemporaryFile('w', delete=False) as f:
            f.write('fixture-marker.invalid\\n')
        self.addCleanup(os.unlink, f.name)
        env = os.environ | {'VPNBOT_PRIVATE_MARKERS': f.name}
        run = lambda: subprocess.run([sys.executable, str(ROOT / 'scripts/ci_scan_layers.py'), '--oci-archive', self.path],
                                     capture_output=True, text=True, env=env)
        oci_archive(self.path, [{'/bin/sh': b'x'}])
        clean = run()
        self.assertEqual(clean.returncode, 0)
        self.assertIn('Layer gate: 0 findings in 1 layers of the local archive', clean.stdout)
        oci_archive(self.path, [{'/opt/app/id_ed25519': KEY}])
        self.assertEqual(run().returncode, 1)
        Path(self.path).write_bytes(b'not a tar')
        self.assertEqual(run().returncode, 2)


if __name__ == '__main__':
    unittest.main()
