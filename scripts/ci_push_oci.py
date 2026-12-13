#!/usr/bin/env python3
"""Публикация проверенного OCI-архива в реестр без пересборки.

Образ собирается в локальный архив (buildx output type=oci), проверяется
ci_scan_layers.py --oci-archive и только потом попадает в открытый реестр:
байты, не прошедшие проверку, наружу не уходят. Публикуются ровно манифест и
blob из архива, поэтому digest в реестре совпадает с проверенным. Реестр
отвечает Docker-Content-Digest — он сверяется с ожидаемым.

  ci_push_oci.py АРХИВ ghcr.io/владелец/имя:тег

OCI_SCAN_RECEIPT — квитанция сканера, OCI_BUILD_DIGEST — digest сборки.
Учётные данные — REGISTRY_USERNAME и REGISTRY_PASSWORD из окружения. Значения
и адреса загрузки не печатаются: в них подпись и токен.
"""
import base64
import http.client
import io
import json
import os
import re
import sys
import tarfile
import urllib.error
import urllib.parse
import urllib.request

from ci_retry import retrying
from ci_scan_layers import OPENER, Verified, archive_snapshot

NETWORK = (OSError, http.client.HTTPException)


def request(url, method='GET', headers=None, data=None):
    req = urllib.request.Request(url, method=method, headers=headers or {}, data=data)
    return OPENER.open(req, timeout=600)


def archive_image(archive):
    """Единственный манифест образа из index.json архива."""
    with archive.extractfile(archive.getmember('index.json')) as stream:
        index = json.load(stream)
    manifests = index.get('manifests') or []
    if index.get('schemaVersion') != 2 or len(manifests) != 1:
        raise ValueError('expected an OCI archive with exactly one manifest')
    return manifests[0]


def blob_member(archive, digest):
    algorithm, _, value = digest.partition(':')
    if algorithm != 'sha256' or not re.fullmatch('[0-9a-f]{64}', value):
        raise ValueError('unsupported digest')
    item = archive.getmember(f'blobs/sha256/{value}')
    if not item.isfile():
        raise ValueError('unexpected archive entry')
    return item


def push(path, ref):
    host, _, rest = ref.partition('/')
    repo, _, tag = rest.rpartition(':')
    if host != 'ghcr.io' or not re.fullmatch(r'[A-Za-z0-9_-]+/[A-Za-z0-9_-]+',repo) or not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}', tag or ''):
        raise ValueError('reference must be host/repository:tag')
    user, password = os.environ.get('REGISTRY_USERNAME'), os.environ.get('REGISTRY_PASSWORD')
    if not user or not password:
        raise ValueError('registry credentials are not set')
    basic = 'Basic ' + base64.b64encode(f'{user}:{password}'.encode()).decode()

    def token():
        with request(f'https://{host}/token?scope=repository:{repo}:pull,push&service={host}', headers={'Authorization': basic}) as r:
            return json.load(r)['token']
    base = f'https://{host}/v2/{repo}'
    origin = urllib.parse.urlsplit(base)
    receipt = json.loads(os.environ.get('OCI_SCAN_RECEIPT') or '{}')
    expected = os.environ.get('OCI_BUILD_DIGEST', '')
    if not re.fullmatch('sha256:[0-9a-f]{64}', expected) or not isinstance(receipt, dict) or receipt.get('digest') != expected:
        raise ValueError('missing receipt or different build digest')
    with archive_snapshot(path) as (archive, checksum):
        if checksum != receipt.get('sha256'):
            raise ValueError('archive digest differs from scan receipt')
        top = archive_image(archive)
        if top['digest'] != expected:
            raise ValueError('manifest digest differs from build')
        with archive.extractfile(blob_member(archive, top['digest'])) as stream:
            raw = stream.read()
        Verified(io.BytesIO(raw), top['digest'], top.get('size')).check()
        manifest = json.loads(raw)
        if 'manifests' in manifest or not manifest.get('layers'):
            raise ValueError('expected a single-platform image manifest')
        auth = {'Authorization': 'Bearer ' + retrying(token, errors=NETWORK + (ValueError,))}
        for descriptor in [manifest['config'], *manifest['layers']]:
            item = blob_member(archive, descriptor['digest'])
            if descriptor.get('size') is not None and item.size != descriptor['size']:
                raise ValueError('blob size does not match its descriptor')

            def exists():
                try:
                    with request(f'{base}/blobs/{descriptor["digest"]}', 'HEAD', auth):
                        return True
                except urllib.error.HTTPError as error:
                    if error.code == 404:
                        return False
                    raise
            if retrying(exists, errors=NETWORK):
                continue

            def upload():
                with request(f'{base}/blobs/uploads/', 'POST', auth | {'Content-Length': '0'}, b'') as r:
                    if r.status != 202 or not r.headers.get('Location'):
                        raise ValueError('upload was not started')
                    location = urllib.parse.urljoin(base + '/', r.headers['Location'])
                dest = urllib.parse.urlsplit(location)
                if dest.scheme != 'https' or not dest.hostname or dest.username is not None or dest.fragment or dest.port == 0:
                    raise ValueError('invalid HTTPS upload location')
                same = (dest.hostname, dest.port or 443) == (origin.hostname, origin.port or 443)
                headers = auth if same else {}
                target = location + ('&' if '?' in location else '?') + 'digest=' + urllib.parse.quote(descriptor['digest'])
                with archive.extractfile(item) as data:
                    stream = Verified(data, descriptor['digest'], item.size)
                    with request(target, 'PUT', headers | {'Content-Type': 'application/octet-stream', 'Content-Length': str(item.size)}, stream) as r:
                        if r.status != 201:
                            raise ValueError('blob was not accepted')
                    stream.check()
            retrying(upload, errors=NETWORK)

        media = manifest.get('mediaType') or top.get('mediaType') or 'application/vnd.oci.image.manifest.v1+json'

        def put_manifest():
            with request(f'{base}/manifests/{tag}', 'PUT', auth | {'Content-Type': media}, raw) as r:
                return r.headers.get('Docker-Content-Digest')
        published = retrying(put_manifest, errors=NETWORK)
        if published != top['digest']:
            raise ValueError('registry digest differs from the scanned archive')
        return top['digest']


if __name__ == '__main__':
    try:
        print('Published scanned image', push(sys.argv[1], sys.argv[2]))
    except (OSError, ValueError, KeyError, IndexError, tarfile.TarError, http.client.HTTPException) as error:
        # Текст ошибки может содержать адрес загрузки с подписью.
        print('OCI push failed:', type(error).__name__, file=sys.stderr)
        sys.exit(2)
