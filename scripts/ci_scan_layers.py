#!/usr/bin/env python3
"""Секреты и конфиденциальные данные в слоях образа и в файлах репозитория.

Образ скачивается из реестра так, как его видит посторонний, и разбирается по
слоям: файл, удалённый более поздним слоем, в раннем всё равно остаётся.
Проверяются закрытые ключи, токены, ссылки с паролем, файлы с учётными данными
и настройками бота, остатки сборки в домашних и временных каталогах, пароли в
/etc/shadow, переменные окружения, история сборки и аттестации образа.

Адреса боевых серверов, домены и прочие приметы конкретной установки не
хранятся ни в репозитории, ни в секретах GitHub: их список лежит только на
своём runner в файле $VPNBOT_PRIVATE_MARKERS (по одной строке) и ищется во
всех слоях. Прогоны на серверах GitHub идут без этого правила.

В журнале остаются категория, номер слоя и отпечаток пути. Значения скрыты. Тестовые ключи
из состава чужих пакетов перечислены по отпечаткам в ci_known_test_keys.txt:
неизвестный ключ по тому же пути блокирует.

  ci_scan_layers.py ghcr.io/…@sha256:… [ещё образы]
  ci_scan_layers.py --tree КАТАЛОГ      файлы репозитория
  ci_scan_layers.py --oci-archive ФАЙЛ  образ сборки до публикации
"""
import base64
import gzip
import hashlib
import io
import posixpath
import zipfile
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
from contextlib import contextmanager
import urllib.error
import urllib.parse
import urllib.request

from ci_retry import retrying
from ci_publication_rules import PUBLIC_ADDRESSES, PUBLIC_LABELS, marker_expression, negative_test, variants, risks

KNOWN = Path(__file__).with_name('ci_known_test_keys.txt')
MARKERS = Path(os.environ.get('VPNBOT_PRIVATE_MARKERS') or '/etc/vpnbot-ci-private-markers')
# Большие файлы читаются частями с перекрытием: находка на стыке не теряется.
CHUNK, OVERLAP = 32 * 1024 * 1024, 256 * 1024

# Тело ключа обязательно: одна строка-маркер встречается в любой библиотеке TLS.
CONTENT = [
    ('private key', rb'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\\rn]+(?:[A-Za-z-]+: [^\n]+\s+)*[A-Za-z0-9+/=\s\\]{32,}?-----END'),
    ('OpenVPN static key', rb'-----BEGIN OpenVPN (?:Static key V1|tls-crypt-v2 (?:server|client) key)-----\s+[0-9A-Za-z+/=\s]{100,}?-----END'),
    ('PuTTY private key', rb'PuTTY-User-Key-File-\d: [^\n]+\n(?:[^\n]+\n){2,}?Private-Lines: \d+\s+[A-Za-z0-9+/=\s]{40,}'),
    ('age secret key', rb'AGE-SECRET-KEY-(?:PQ-)?1[0-9A-Z]{58}'),
    ('WireGuard key in a config', rb'(?m:^[ \t]*(?:PrivateKey|PresharedKey)[ \t]*=[ \t]*[A-Za-z0-9+/]{43}=)'),
    ('GitHub token', rb'\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}'),
    ('GitLab token', rb'\bgl(?:pat|dt|rt|cbt|ptt)-[A-Za-z0-9_-]{20,}'),
    ('Telegram bot token', rb'(?<![0-9A-Za-z_-])\d{8,10}:AA[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])'),
    ('AWS access key', rb'\b(?:AKIA|ASIA)[A-Z2-7]{16}\b'),
    ('Slack token', rb'\bxox[abeoprs]-[A-Za-z0-9-]{20,}|hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,}'),
    ('Discord webhook', rb'discord(?:app)?\.com/api/webhooks/\d{15,}/[A-Za-z0-9_-]{50,}'),
    ('Google API key', rb'\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])'),
    ('Stripe key', rb'\b[sr]k_live_[0-9a-zA-Z]{24,}'),
    ('AI provider key', rb'\bsk-(?:ant|proj|or)-[A-Za-z0-9_-]{40,}'),
    ('npm token', rb'\bnpm_[A-Za-z0-9]{36}\b'),
    ('PyPI token', rb'\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,}'),
    ('Docker Hub token', rb'\bdckr_pat_[A-Za-z0-9_-]{27,}'),
    ('SendGrid key', rb'\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}'),
    ('Cloudflare token in a config', rb'(?im:^[ \t]*(?:dns_cloudflare_api_token|CF_(?:API_)?TOKEN|CLOUDFLARE_API_TOKEN)[ \t]*[=:][ \t]*["\']?[A-Za-z0-9_-]{35,})'),
    ('JSON Web Token', rb'\beyJ[A-Za-z0-9_-]{16,}\.eyJ[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}'),
    ('URL with a password', rb'\b[a-z][a-z0-9+.-]{1,15}://[A-Za-z0-9._%+-]{1,64}:[A-Za-z0-9._%+!*-]{6,}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+'),
    ('proxy share link', rb'\b(?:vless|trojan|hysteria2|hy2|tuic)://[A-Za-z0-9._%:-]{8,}@[A-Za-z0-9.-]+:\d{2,5}'),
]
PATTERN = re.compile(b'|'.join(b'(?P<r%d>%s)' % (index, body) for index, (_, body) in enumerate(CONTENT)))

PATHS = [(label, re.compile(pattern)) for label, pattern in [
    ('SSH host key', r'/etc/ssh/ssh_host_[a-z0-9_]+_key$'),
    ('SSH identity', r'/(?:id_(?:rsa|dsa|ecdsa|ed25519)(?:[-_.][\w.-]+)?|[^/]+\.ppk)$(?<!\.pub)'),
    ('SSH key file', r'/(?:ssh_host_[a-z0-9_]+_key\.pub|id_(?:rsa|dsa|ecdsa|ed25519)(?:_[\w.-]+)?\.pub|dropbear_[a-z0-9_]+_host_key|identity\.pub|identity\.pem)$'),
    ('mounted secret', r'^/(?:run|var/run)/(?:secrets|credentials)/.+$'),
    ('SSH client state', r'/\.ssh/[^/]+$|/authorized_keys2?$|/ssh/key(?:\.pub)?$'),
    ('credentials file', r'/(?:\.netrc|\.npmrc|\.pypirc|\.git-credentials|\.docker/config\.json|\.aws/credentials|\.kube/config|\.config/gh/hosts\.yml|\.cargo/credentials(?:\.toml)?|\.htpasswd|ipsec\.secrets|chap-secrets)$'),
    # Одноимённые программы лежат в …/bin/ и файлами паролей не являются.
    ('password file', r'(?<!bin)/(?:htpasswd|ocpasswd|passwd\.txt)$'),
    ('key store', r'\.(?:p12|pfx|jks|keystore|kdbx|ovpn|mobileconfig)$'),
    ('environment file', r'/(?:\.env(?:\.[\w-]+)?|override\.env|secrets\.env)$'),
    ('shell or tool history', r'/\.(?:[a-z]+_history|viminfo|lesshst|wget-hsts)$'),
    ('git metadata', r'/\.git/(?:config|HEAD|packed-refs)$'),
    ('database or dump', r'\.(?:sqlite3?|sql|sql\.gz|dump|bak|backup|old|orig|swp)$'),
    ('vpnbot runtime data', r'^/(?:app/config\.php|config/[^/]+\.(?:json|conf|yaml|yml|toml|key)|config/(?:hysteria|trusttunnel|telemt|mieru|masque|protocols)/.+|certs/.+|ssh/.+|logs/.+|update/.+)$'),
    ('leftover in a home or temporary directory', r'^/(?:root|home/[^/]+|tmp|var/tmp)/.+$'),
]]
# .env в репозитории — закреплённые версии, а не секреты; каталоги и дампы там свои.
TREE_PATHS = {'SSH key file', 'SSH client state', 'SSH host key', 'SSH identity', 'credentials file', 'key store', 'shell or tool history'}
SECRET_NAME = re.compile(r'TOKEN|SECRET|PASSW|PRIVATE|CREDENTIAL|API_?KEY|AUTH', re.I)
# Заполнители из документации: «scheme://user:password@host» секретом не является.
PLACEHOLDER = re.compile(
    rb'://(?:(?i:user(?:name)?|login|foo)|[A-Z_]+|%s|\$\{?\w+\}?)[:@]'
    rb'|:(?:(?i:pass(?:word|wd)?|secret|token|pwd)|[A-Z_]+|%s|\$\{?\w+\}?|x+|\*+)@'
    rb'|@(?:[\w.-]*\.)?(?:example(?:\.[a-z]+)?|localhost(?:\.localdomain)?|[\w-]+\.(?:test|invalid|local|tld)|host|server|proxy)(?![\w-])')


def known():
    return {line.split()[0] for line in KNOWN.read_text().splitlines() if line and not line.startswith('#')}


class MarkerSet:
    """Отсекаем блоки без буквальных совпадений до проверки границ маркеров."""
    def __init__(self, values):
        self.groups = len(values)
        self.terms = tuple(v.encode().lower() for v in values)
        self.pattern = re.compile('|'.join(marker_expression(i,v) for i,v in enumerate(values)).encode(), re.I)

    def finditer(self, data):
        lower = data.lower()
        if any(term in lower for term in self.terms):
            return self.pattern.finditer(data)
        return iter(())


def markers(path=None):
    """Приметы конкретной установки: адреса серверов, домены, учётные записи."""
    path = Path(path or MARKERS)
    if not path.is_file():
        return None
    values = [v for v in map(str.strip, path.read_text().splitlines())
              if v and not v.startswith('#') and v.lower() not in PUBLIC_LABELS]
    if not values:
        return None
    if any(len(v.encode()) > 2048 or '\0' in v for v in values):
        raise ValueError('invalid marker')
    return MarkerSet(values)


def fingerprint(value):
    return hashlib.sha256(re.sub(rb'\\[rn]|[\s\\]', b'', value)).hexdigest()


# Отпечатки файлов из официальных пакетов. Не импортируем правила из образа.
PUBLIC_COMPONENTS = {}
PUBLIC_LITERALS = set()
for line in Path(__file__).with_name('ci_public_components.txt').read_text().splitlines():
    if not line or line.startswith('#'):
        continue
    digest, name = line.split()
    if not re.fullmatch('[0-9a-f]{64}', digest):
        raise ValueError('invalid public component fingerprint')
    if name.startswith('literal:'):
        PUBLIC_LITERALS.add(digest)
    else:
        PUBLIC_COMPONENTS[digest] = name


def scan_bytes(path, data, where, allowed, private=None, *, compiled=False):
    found = set()
    component = ''
    if where.startswith('layer ') or where == 'artifact':
        component = PUBLIC_COMPONENTS.get(hashlib.sha256(data).hexdigest(), '')
    for body in variants(data):
        if private:
            for match in private.finditer(body):
                if where != 'repository' or not negative_test(body, match):
                    found.add((f'private marker #{int(match.lastgroup[1:]) + 1}', path, where))
        # Исключения для известных примеров применяются только к самому совпадению.
        masked = None
        for match in PATTERN.finditer(body):
            label = CONTENT[int(match.lastgroup[1:])][0]
            value = match.group()
            if label in ('URL with a password', 'proxy share link') and PLACEHOLDER.search(value):
                continue
            digest = fingerprint(value)
            if digest not in allowed:
                found.add((label, path, f'{where}, fingerprint {digest}'))
            if masked is None:
                masked = bytearray(body)
            masked[match.start():match.end()] = b' ' * len(value)
        if where != 'repository':
            for rule in risks(bytes(masked) if masked is not None else body, binary=b'\x00' in data[:8192],
                              component=component, compiled=compiled, literals=PUBLIC_LITERALS):
                found.add((rule, path, where))
    return sorted(found)


def pieces(stream):
    tail = b''
    while block := stream.read(CHUNK):
        yield tail + block
        tail = block[-OVERLAP:]


def public_addresses(data):
    """Публичные IPv4 в текстовом файле: адрес настоящего сервера в образе не нужен."""
    if b'\0' in data[:8192]:
        return set()
    found = set()
    for raw in re.findall(rb'(?<![0-9A-Za-z.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9A-Za-z]|\.\d)', data):
        try:
            address = ipaddress.ip_address(raw.decode())
        except ValueError:
            continue
        if address.is_global:
            found.add(str(address))
    return found


def shadow(path, data, where):
    found = []
    for line in data.decode(errors='replace').splitlines():
        user, _, rest = line.partition(':')
        password = rest.split(':')[0]
        if password and password[0] not in '*!':
            found.append(('password hash in ' + path, user, where))
    return found


def entry_name(name, where, allowed, private, content=True):
    """Не терять точку у .ssh и .env в корне. Имя ссылки и её цель проверяются отдельно."""
    path = posixpath.normpath('/' + name.lstrip('/'))
    rows = scan_bytes(path, name.encode(errors='surrogateescape'), where, allowed, private)
    found = [(label + ' in a name', path, source) for label, _, source in rows]
    if content:
        for label, pattern in PATHS:
            if pattern.search(path.lower()):
                found.append((label, path, where))
    return path, found


# Ограничиваем распаковку внутри слоя. При превышении лимита нет допуска к публикации.
MAX_UNPACKED = 64 * 1024 * 1024
MAX_NESTED_FILES = 4096


def scan_file(stream, path, where, allowed, private, depth=0, budget=None):
    found = []
    budget = budget if budget is not None else [MAX_UNPACKED, MAX_NESTED_FILES]
    for i, data in enumerate(pieces(stream)):
        if i == 0:
            compiled = data.startswith(b'\x7fELF')
        tar = data[257:262] == b'ustar'
        if i == 0 and (tar or data.startswith((b'PK\x03\x04', b'\x1f\x8b\x08'))):
            if depth >= 3:
                raise ValueError('archive nesting limit')
            def child(reader, name):
                budget[1] -= 1
                if budget[1] < 0:
                    raise ValueError('too many archive entries')
                body = reader.read(budget[0] + 1)
                budget[0] -= len(body)
                if budget[0] < 0:
                    raise ValueError('archive expansion limit')
                found.extend(scan_file(io.BytesIO(body), name, where, allowed, private, depth+1, budget))

            packed = data + stream.read(MAX_UNPACKED + 1 - len(data))
            if len(packed) > MAX_UNPACKED:
                raise ValueError('archive size limit')
            found.extend(scan_bytes(path, packed, where, allowed, private))
            if tar:
                with tarfile.open(fileobj=io.BytesIO(packed), mode='r:') as archive:
                    for item in archive:
                        subpath, rows = entry_name(item.name, where, allowed, private, not item.isdir())
                        found.extend(rows)
                        if item.linkname:
                            target = posixpath.join(posixpath.dirname(subpath), item.linkname) if item.issym() else item.linkname
                            found.extend(entry_name(target, where, allowed, private)[1])
                        if item.isfile():
                            with archive.extractfile(item) as reader:
                                child(reader, subpath)
            elif data.startswith(b'PK'):
                with zipfile.ZipFile(io.BytesIO(packed)) as archive:
                    found.extend(scan_bytes(path, archive.comment, where, allowed, private))
                    for item in archive.infolist():
                        subpath, rows = entry_name(item.filename, where, allowed, private, not item.is_dir())
                        found.extend(rows)
                        found.extend(scan_bytes(subpath, item.comment + item.extra, where, allowed, private))
                        with archive.open(item) as reader:
                            child(reader, subpath)
            else:
                with gzip.GzipFile(fileobj=io.BytesIO(packed)) as reader:
                    child(reader, path)
            break
        if re.fullmatch(r'/etc/g?shadow-?', path):
            found.extend(shadow(path, data, where))
        found.extend(scan_bytes(path, data, where, allowed, private, compiled=compiled))
    return found


def scan_layer(stream, layer, allowed, private=None):
    """Находки одного слоя, включая данные, закрытые более поздними whiteout."""
    found, where = [], f'layer {layer}'
    with tarfile.open(fileobj=stream, mode='r|*') as archive:
        for member in archive:
            path, rows = entry_name(member.name, where, allowed, private,
                                    member.islnk() or member.issym() or (member.isfile() and member.size > 0))
            found.extend(rows)
            if member.linkname:
                target = posixpath.join(posixpath.dirname(path), member.linkname) if member.issym() else member.linkname
                found.extend(entry_name(target, where, allowed, private)[1])
            for owner in (member.uname, member.gname):
                if owner:
                    found.extend(scan_bytes(path, owner.encode(errors='surrogateescape'), where, allowed, private))
            if member.pax_headers:
                found.extend(scan_bytes(path, json.dumps(member.pax_headers, ensure_ascii=False).encode(), where, allowed, private))
            if member.isfile() and member.size:
                with archive.extractfile(member) as reader:
                    found.extend(scan_file(reader, path, where, allowed, private))
    return sorted(set(found))


def scan_config(config, allowed, private=None):
    """Переменные окружения, метки и история сборки из конфигурации образа."""
    found = []
    settings = config.get('config') or {}
    for entry in settings.get('Env') or []:
        name, _, value = entry.partition('=')
        if SECRET_NAME.search(name) and value:
            found.append(('secret-like environment variable', name, 'image config'))
    history = '\n'.join(item.get('created_by', '') for item in config.get('history') or [])
    for match in re.finditer(r'\b(\w*(?:TOKEN|SECRET|PASSW|PRIVATE|CREDENTIAL|API_?KEY)\w*)=(?!\$)["\']?[^\s"\']', history, re.I):
        found.append(('secret-like value in the build history', match.group(1), 'image config'))
    # Вся конфигурация: комментарии истории, метки, rootfs и прочие поля тоже публикуются.
    rows = scan_bytes('', (history + '\n' + json.dumps(config, ensure_ascii=False)).encode(), 'image config or build history', allowed, private)
    # Для известных переменных уже есть более точная категория.
    return found + [row for row in rows if not found or row[0] != 'credential assignment']


def tracked(root):
    """Файлы под управлением git; в распакованном архиве без .git — все файлы."""
    root = Path(root)
    if (root / '.git').exists():
        listing = subprocess.run(['git', '-c', 'safe.directory=*', '-C', str(root), 'ls-files', '-z'], check=True, capture_output=True)
        return sorted(filter(None, listing.stdout.decode().split('\0')))
    return sorted(str(path.relative_to(root)) for path in root.rglob('*') if path.is_file() and '__pycache__' not in path.parts)


def scan_tree(root, allowed, private=None, addresses=None):
    """Файлы репозитория под управлением git: из них собираются образы.

    addresses — общеизвестные публичные адреса; без списка адреса не проверяются.
    """
    found = []
    for name in tracked(root):
        path = Path(root) / name
        if private:
            found += [(f'private marker #{int(m.lastgroup[1:]) + 1} in a name', name, 'repository') for m in private.finditer(name.encode())]
        if path.is_symlink():
            target = posixpath.join(posixpath.dirname(name), os.readlink(path))
            found.extend(entry_name(target, 'repository', allowed, private)[1])
            continue
        if not path.is_file():
            raise ValueError('missing tracked file')
        data = path.read_bytes()
        found += scan_bytes(name, data, 'repository', allowed, private)
        for label, pattern in PATHS:
            if label in TREE_PATHS and pattern.search('/' + name.lower()):
                found.append((label, name, 'repository'))
        if addresses is not None:
            found += [('unrecognized public address', name, 'repository') for address in sorted(public_addresses(data) - addresses)]
    return sorted(set(found))


class Redirect(urllib.request.HTTPRedirectHandler):
    """Переадресация только на HTTPS; другому узлу (хранилищу слоёв) авторизация не передаётся."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new is not None:
            target, source = urllib.parse.urlsplit(new.full_url), urllib.parse.urlsplit(req.full_url)
            if target.scheme != 'https':
                raise urllib.error.HTTPError(req.full_url, code, 'redirect away from HTTPS', headers, fp)
            if (target.hostname, target.port) != (source.hostname, source.port):
                new.remove_header('Authorization')
        return new


OPENER = urllib.request.build_opener(Redirect)


def open_url(url, headers):
    return OPENER.open(urllib.request.Request(url, headers=headers), timeout=180)


class Verified:
    """Поток с проверкой: полученные байты совпадают с digest и size дескриптора OCI."""

    def __init__(self, stream, digest, size=None):
        algorithm, _, value = (digest or '').partition(':')
        if algorithm != 'sha256' or not re.fullmatch('[0-9a-f]{64}', value):
            raise ValueError('unsupported digest')
        self.stream, self.digest, self.size, self.hash, self.count = stream, value, size, hashlib.sha256(), 0

    def read(self, size=-1):
        data = self.stream.read(size)
        self.hash.update(data)
        self.count += len(data)
        if self.size is not None and self.count > self.size:
            raise ValueError('blob is larger than its descriptor')
        return data

    def check(self):
        while self.read(CHUNK):
            pass
        if (self.size is not None and self.count != self.size) or self.hash.hexdigest() != self.digest:
            raise ValueError('blob does not match its digest')


def verified_bytes(stream, digest, size=None):
    reader = Verified(stream, digest, size)
    data = reader.read()
    reader.check()
    return data


def registry(ref):
    """Доступ к реестру по ссылке «host/repo@sha256:…»; учётные данные — из окружения."""
    host, _, rest = ref.partition('/')
    repo, _, digest = rest.partition('@')
    if not re.fullmatch('sha256:[0-9a-f]{64}', digest) or not re.fullmatch(r'[a-zA-Z0-9._-]+(?:/[a-zA-Z0-9._-]+)*', repo) or '..' in repo:
        raise ValueError('image must be addressed by digest')
    headers = {}
    user, password = os.environ.get('REGISTRY_USERNAME'), os.environ.get('REGISTRY_PASSWORD')
    if user and password:
        if host.lower() != 'ghcr.io':
            raise ValueError('unexpected registry for CI credentials')
        headers['Authorization'] = 'Basic ' + base64.b64encode(f'{user}:{password}'.encode()).decode()
    def token():
        with open_url(f'https://{host}/token?scope=repository:{repo}:pull&service={host}', headers) as response:
            return json.load(response)['token']
    # Обрыв при чтении ответа повторяется так же, как при открытии.
    token = retrying(token, errors=(OSError, ValueError, http.client.HTTPException))
    return f'https://{host}/v2/{repo}', {'Authorization': 'Bearer ' + token}, digest


ACCEPT = ', '.join(['application/vnd.oci.image.index.v1+json', 'application/vnd.docker.distribution.manifest.list.v2+json',
                    'application/vnd.oci.image.manifest.v1+json', 'application/vnd.docker.distribution.manifest.v2+json'])


def attestation(descriptor):
    return (descriptor.get('annotations') or {}).get('vnd.docker.reference.type') == 'attestation-manifest' \
        or descriptor.get('artifactType') == 'application/vnd.in-toto+json'


def unique_object(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate field in image metadata')
    return result


def scan_descriptors(tops, open_blob, allowed, private=None, retry=()):
    """Все дескрипторы: каждая платформа индекса — как образ, аттестации — по байтам.
    Каждый манифест, конфигурация и слой сверяются с digest и size.
    open_blob(kind, descriptor) — поток байтов манифеста ('manifests') или blob ('blobs');
    retry — ошибки, при которых чтение повторяется целиком (сеть)."""
    def fetch(kind, descriptor):
        def read():
            with open_blob(kind, descriptor) as response:
                return verified_bytes(response, descriptor['digest'], descriptor.get('size'))
        return retrying(read, errors=retry)

    def checked(descriptor, scan):
        with open_blob('blobs', descriptor) as stream:
            reader = Verified(stream, descriptor['digest'], descriptor.get('size'))
            found = scan(reader)
            reader.check()
            return found

    found, layers, images = [], 0, 0

    def walk(descriptor, as_attestation=False):
        nonlocal layers, images
        raw = fetch('manifests', descriptor)
        manifest = json.loads(raw, object_pairs_hook=unique_object)
        # Аннотации и прочие поля манифеста тоже публикуются.
        found.extend(scan_bytes('', raw, 'manifest', allowed, private))
        if 'manifests' in manifest:
            if not manifest['manifests'] or 'layers' in manifest or 'config' in manifest:
                raise ValueError('ambiguous manifest')
            for child in manifest['manifests']:
                walk(child, as_attestation or attestation(child))
            return
        if as_attestation:
            # Аттестации (происхождение, SBOM) несут параметры сборки.
            for blob in [manifest['config'], *manifest['layers']]:
                found.extend(retrying(checked, blob, lambda r: scan_file(r, '', 'attestation', allowed, private), errors=retry))
            return
        if not manifest.get('layers'):
            raise ValueError('image has no layers')
        images += 1
        raw_config = fetch('blobs', manifest['config'])
        found.extend(scan_config(json.loads(raw_config, object_pairs_hook=unique_object), allowed, private))
        for layer in manifest['layers']:
            layers += 1
            number = layers
            # Обрыв посреди слоя: читаем слой заново целиком.
            found.extend(retrying(checked, layer, lambda r: scan_layer(r, number, allowed, private), errors=retry + (EOFError, tarfile.TarError) if retry else ()))

    for top in tops:
        walk(top, attestation(top))
    if not images:
        raise ValueError('image has no layers')
    return sorted(set(found)), layers


def scan_image(ref, allowed, private=None):
    """Образ из реестра — так, как его видит посторонний."""
    base, auth, digest = registry(ref)

    def open_blob(kind, descriptor):
        return open_url(f'{base}/{kind}/{descriptor["digest"]}', auth | ({'Accept': ACCEPT} if kind == 'manifests' else {}))
    return scan_descriptors([{'digest': digest}], open_blob, allowed, private, retry=(OSError, http.client.HTTPException))


@contextmanager
def archive_snapshot(path):
    """Read the same private copy that was hashed even if the input is replaced."""
    digest = hashlib.sha256()
    with tempfile.TemporaryFile(dir=os.environ.get('RUNNER_TEMP')) as copy:
        with open(path, 'rb') as source:
            while block := source.read(1024 * 1024):
                digest.update(block)
                copy.write(block)
        copy.seek(0)
        with tarfile.open(fileobj=copy, mode='r:') as archive:
            yield archive, digest.hexdigest()


def scan_archive(path, allowed, private=None, receipt=None):
    """Образ из локального OCI-архива (buildx output type=oci) — до публикации в реестре."""
    if receipt is not None:
        receipt.clear()
    with archive_snapshot(path) as (archive, checksum):
        def member(name):
            item = archive.getmember(name)
            if not item.isfile():
                raise ValueError('unexpected archive entry')
            return archive.extractfile(item)

        names = set()
        for item in archive:
            if item.name in names or not (item.isfile() or item.isdir()):
                raise ValueError('ambiguous archive member')
            names.add(item.name)
        with member('index.json') as stream:
            raw_index = stream.read()
            index = json.loads(raw_index, object_pairs_hook=unique_object)
        if index.get('schemaVersion') != 2 or not index.get('manifests'):
            raise ValueError('not an OCI image archive')

        def open_blob(kind, descriptor):
            algorithm, _, value = descriptor['digest'].partition(':')
            if algorithm != 'sha256' or not re.fullmatch('[0-9a-f]{64}', value):
                raise ValueError('unsupported digest')
            return member(f'blobs/sha256/{value}')
        if receipt is not None and len(index['manifests']) != 1:
            raise ValueError('expected exactly one manifest')
        found, count = scan_descriptors(index['manifests'], open_blob, allowed, private)
        found.extend(scan_bytes('', raw_index, 'index', allowed, private))
        if receipt is not None and not found:
            receipt.update(sha256=checksum, digest=index['manifests'][0]['digest'])
        return found, count


def report(findings):
    for kind, path, where in findings:
        # Имя, имя переменной, имя пользователя и отпечаток пароля не выходят в журнал.
        location = 'path sha256:' + hashlib.sha256(path.encode(errors='surrogateescape')).hexdigest()[:16] if path else 'metadata'
        print('BLOCK', kind + ':', location, '(' + where.split(',')[0] + ')')


def main(arguments):
    if arguments[:1] in (['--tree'], ['--oci-archive']) and len(arguments) != 2:
        raise ValueError('invalid arguments')
    allowed, private, total = known(), markers(), 0
    if not arguments or ((os.environ.get('RUNNER_ENVIRONMENT') == 'self-hosted' or os.environ.get('VPNBOT_PRIVATE_MARKERS')) and not private):
        raise ValueError('missing input or required markers')
    print('Private markers:', f'loaded ({private.groups})' if private else 'not configured on this runner')
    if arguments[:1] == ['--tree']:
        found = scan_tree(arguments[1], allowed, private, PUBLIC_ADDRESSES)
        report(found)
        print(f'Repository gate: {len(found)} findings')
        return 1 if found else 0
    if arguments[:1] == ['--oci-archive']:
        # Проверка до публикации: архив сборки, а не тег в реестре.
        receipt = {}
        found, layers = scan_archive(arguments[1], allowed, private, receipt)
        if not found:
            line = 'receipt=' + json.dumps(receipt, separators=(',', ':'))
            if os.environ.get('GITHUB_OUTPUT'):
                with open(os.environ['GITHUB_OUTPUT'], 'a') as output:
                    print(line, file=output)
            else:
                print(line)
        report(found)
        print(f'Layer gate: {len(found)} findings in {layers} layers of the local archive')
        return 1 if found else 0
    for ref in arguments:
        found, layers = scan_image(ref, allowed, private)
        total += len(found)
        report(found)
        print(f'Layer gate: {len(found)} findings in {layers} layers of the image')
    return 1 if total else 0


if __name__ == '__main__':
    try:
        sys.exit(main(sys.argv[1:]))
    except Exception as error:
        # Текст ошибки может содержать адрес с учётными данными.
        print('Layer gate failed:', type(error).__name__, file=sys.stderr)
        sys.exit(2)
