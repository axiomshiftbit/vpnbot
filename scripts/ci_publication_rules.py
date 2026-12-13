"""Правила без словаря конкретной установки. Не возвращают найденные значения."""
import base64
import hashlib
import ipaddress
import re
from urllib.parse import unquote_to_bytes

# Общеизвестные адреса из тестов, справки и настроек по умолчанию: открытые
# DNS-серверы, учебные значения, идентификаторы OID и границы диапазонов.
# Новый публичный адрес в репозитории — повод убедиться, что это не сервер.
PUBLIC_ADDRESSES = frozenset('''
1.0.0.0 1.0.0.1 1.0.0.3 1.0.0.4 1.1.1.1 1.2.3.0 1.2.3.4 2.2.2.2 3.3.3.3 4.4.4.4 5.6.7.8 8.8.8.8 9.9.9.9 94.140.14.14
11.77.78.0 11.77.78.2 11.77.78.10 11.77.78.53
11.77.0.1 11.77.0.10 11.77.0.11
11.77.0.0 11.77.0.2 11.77.0.3 11.77.0.4 11.77.0.5 11.77.0.6 11.77.0.7 11.77.0.8 11.77.0.9 11.77.0.128 11.77.0.200 11.77.0.201 11.77.0.202 11.77.1.0 2.5.4.3 2.5.4.11 93.184.216.34 104.16.132.229 142.250.80.46
100.63.255.255 100.128.0.0 172.32.0.1 192.88.99.0 192.169.0.1 198.51.101.8 224.0.0.0 224.0.0.1 224.0.0.5
162.159.198.1 162.159.198.2
91.105.192.0 91.108.0.0 91.108.4.0 91.108.8.0 91.108.16.0 91.108.56.0 91.108.58.0 95.161.64.0 149.154.160.0 185.76.151.0
8.8.4.4 149.112.112.112 208.67.222.222 208.67.220.220 94.140.15.15 77.88.8.8
155.212.192.0
'''.split())
# 11.77.0.{1,10,11} — локальные veth-адреса nft-security, без внешней маршрутизации.
# 11.77.78.{0,2,10,53} — изолированный Docker-стенд Xdrive DNS rebinding.
# 11.77.0.x и 11.77.1.0 — синтетические адреса нод, администраторов, источников
# и тестового ACME-сервера
# в изолированных network namespaces; внешняя сеть в этих тестах отключена.
# Вторая строка снизу — публичные резолверы (Google, Quad9, OpenDNS, AdGuard,
# Яндекс) из шаблонов подписок по умолчанию config/templates/.
# 91.105/91.108/95.161/149.154/185.76 — опубликованные Telegram сети его серверов
# (список tg шаблонов nftables/), а не адрес чьей-либо установки.
# 162.159.198.x — общие узлы Cloudflare для WARP через MASQUE (их отдаёт API
# Cloudflare любому устройству), а не адрес чьей-либо установки.
# 155.212.192.0/20 — опубликованный диапазон серверов звонков VK (README
# vk-turn-proxy): его исключают из AllowedIPs профиля TURN «без VK».
RESOLVERS_V6 = frozenset('2606:4700:4700::1111 2606:4700:4700::1001 2001:4860:4860::8888 '
                         '2001:4860:4860::8844 2620:fe::fe 2620:fe::9'.split())
# Ярлыки испытательных машин публикуются. Адреса остаются закрытыми.
PUBLIC_LABELS = {'home-build', 'homebuild', 'home-win', 'homewin'}


def marker_expression(index, value):
    # Не принимаем точку в IP за любой символ, не теряем адрес внутри имени.
    edge = '0-9' if re.fullmatch(r'(?:\d{1,3}\.){3}\d{1,3}', value) else 'a-zA-Z0-9'
    return f'(?P<m{index}>(?<![{edge}]){re.escape(value)}(?![{edge}]))'


def negative_test(data, match):
    # Имя технологии в отрицательной проверке содержимого. Исключение не
    # распространяется на адреса, URL, параметры подключения или соседние строки.
    if not re.fullmatch(rb'[a-zA-Z]{4}', match[0]):
        return False
    prefix = data[max(0,match.start()-150):match.start()]
    return bool(re.search(rb'''self\.assertNotRegex\([^\n]+, r[\x27"]\(\?i\)(?:[0-9]+\|)?$''',prefix))


V4 = re.compile(rb'(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9A-Za-z]|\.[0-9])')
V6 = re.compile(rb'(?:[0-9a-fA-F]{0,4}:){2,8}[0-9a-fA-F]{0,4}(?![0-9a-fA-F:])')
SERVER = re.compile(rb'(?i)(?:\b(?:ssh|sftp|scp|rsync)[ \t]+(?:-[^\s]+[ \t]+(?:[^\s-]+[ \t]+)?){0,6}(?:[a-z0-9_-]+@)?'
                    rb'|\b(?:root|admin)@|(?:^|[\s+])hostname[ \t]+)([a-z0-9][a-z0-9.-]{1,252})(?=[:\s/\x00]|$)')
ENDPOINT = re.compile(rb'(?i)(?://|@|(?:host|server|endpoint|upstream|address|remote|listen|ip)["\x27]?\s*[:= \t]\s*["\x27]?)\[?$')
# Не принимаем строки-заголовки из библиотек TLS за ключи без тела.
STRONG = re.compile(
    rb'-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----[\s\\rn]{1,16}[A-Za-z0-9+/]{40}'
    rb'|openssh-key-v1\x00\x00\x00\x00[\x01-\x40]|(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp\d+|sk-ssh-ed25519@openssh\.com)[ \t]+AAAA[A-Za-z0-9+/]{36}'
    rb'|(?:gh[pousr]_[a-zA-Z0-9]{36}|github_pat_[\w]{60}|glpat-[\w-]{20}|(?<![A-Z])(?:AKIA|ASIA)[A-Z0-9]{16}(?![A-Z]))'
    rb'|(?<![0-9])[0-9]{7,12}:[A-Za-z0-9_-]{35}(?![A-Za-z0-9_-])'
    rb'|(?i:\bauthorization["\x27]?\s*[:=]\s*["\x27]?(?:Basic|Bearer)\s+[A-Za-z0-9._+/=-]{12,})'
    rb'|(?i:\bxox[baprs]-[\w-]{20}|age-secret-key-(?:pq-)?1[0-9a-z]{58}|(?<![a-z])sk-(?:proj-|ant-)?[a-z0-9_-]{40})')
ASSIGNMENT = re.compile(rb'(?i)(?:password|passwd|passphrase|pwd|(?:api|access|secret|private|auth|signing|preshared)[_-]?key|'
                        rb'(?:access|auth|bot|api|refresh|session|client|github|gitlab|ci)?[_-]?token|secret|client_secret)'
                        rb'["\x27]?[ \t]*[:=][ \t]*["\x27]?([A-Za-z0-9_@.+/!~%=-]{6,})(?![\w(])')
PLACEHOLDERS = {b'password', b'passwd', b'secret', b'example', b'placeholder', b'undefined', b'changeme', b'false', b'function',
                b'string', b'base64', b'private', b'public', b'process.env', b'process.env.token', b'hidden', b'redacted'}
ENCODED = re.compile(rb'(?:^|[^A-Za-z0-9_+/-])([A-Za-z0-9+/]{16,65536}={0,2})(?![A-Za-z0-9+/])')
ESCAPED = re.compile(rb'\\(?:u00|x)([0-9A-Fa-f]{2})')


def variants(data):
    """Один уровень декодирования, без рекурсии и выполнения кода."""
    yield data
    if b'\0' in data:
        for m in re.finditer(rb'(?:[\x20-\x7e]\0){4,}',data):
            yield m[0][::2]
        for m in re.finditer(rb'(?:\0[\x20-\x7e]){4,}',data):
            yield m[0][1::2]
    if b'%' in data or b'\\' in data:
        # Преобразуем только фрагменты с экранированием. Не разбираем гигабайты
        # произвольных байтов повторно из-за одного случайного процента.
        partial = len(data) >= 65536 and b'\0' in data
        end = 0
        for m in re.finditer(rb'%[0-9a-fA-F]{2}|\\(?:u00|x)[a-f0-9A-F]{2}|\\[/"]',data):
            if not partial:
                yield ESCAPED.sub(lambda x: bytes([int(x[1],16)]), unquote_to_bytes(data)).replace(b'\\/',b'/').replace(b'\\"',b'"')
                break
            if m.start() < end:
                continue
            end = m.start() + 4096
            block = data[max(0,m.start()-4096):end+4096]
            yield ESCAPED.sub(lambda x: bytes([int(x[1],16)]), unquote_to_bytes(block)).replace(b'\\/',b'/').replace(b'\\"',b'"')
    if len(data) >= 24:
        for match in ENCODED.finditer(data):
            try:
                raw = base64.b64decode(match[1] + b'==')
            except ValueError:
                continue
            if raw.startswith(b'openssh-key-v1\0') or (len(raw) >= 12 and re.fullmatch(rb'[\x09\x0a\x0d\x20-\x7e]+', raw[:24])):
                yield raw


def compiled_record(data, match, address=False):
    """Строка параметра, а не фрагмент таблицы строк внутри ELF."""
    before = data[max(0,match.start()-256):match.start()]
    after = data[match.end():match.end()+96]
    if address and re.search(rb'(?i)\b(?:host|server|endpoint|upstream|address|remote|listen|ip)["\x27]?\s*[:=]\s*["\x27]?\[?$', before):
        return True
    if not address:
        # Заголовок команды или параметр в конфигурации, JSON, URL, argv.
        if b'@' in match[0] or re.search(rb'(?:[{\[,]\s*["\x27]|^["\x27]|(?:^|[\x00\r\n])[ \t]*(?:--?|export )?(?:[\w-]+_)?)$', before):
            return True
        if re.search(rb'[?&;]\s*$',before) and re.search(rb'[a-zA-Z]',match[0]) and re.search(rb'[0-9]', match[0]):
            return True
        if not (before and before[-1:].isalnum()) and re.search(rb'=[ \t]*["\x27]?[a-z0-9_+.!@/-]{6,}',match[0],re.I):
            return re.search(rb'[0-9]',match[0]) is not None
        return False
    # Адрес, занимающий отдельную строку, адрес с портом либо URL.
    if not before or before[-1:] in b'\x00\r\n':
        return not after or after[:1] in b' \x00\r\n:'
    if re.search(rb'(?i)(?:https?|socks5|ssh|tcp|udp|tls)://\[?$',before):
        return True
    return re.match(rb':\d{1,5}(?:[ \r\n\x00/]|$)',after) is not None


def risks(data, binary=False, component='', compiled=False, literals=()):
    """Без словаря ищем реквизиты и реальные узлы. Частные подсети допустимы в примерах."""
    lower = data.lower()
    if (re.search(rb'-----begin |openssh-key|ssh-|ecdsa-|gh[pousr]_|github_pat_|glpat-|akia|asia|[0-9]{7}:|authorization|xox|age-secret-key-|sk-',lower)
            and STRONG.search(data)):
        yield 'key or token'
    # В openssl speed встроены эталонные RSA. Только исходный файл из
    # проверенного пакета, любое изменение байтов отменяет распознавание.
    if component != 'openssl' and b'\x30\x82' in data and re.search(rb'\x30\x82..\x02\x01\x00(?:\x02\x82..\x00|\x30[\x0d-\x16]\x06)', data, re.S):
        yield 'DER private key'
    if b'://' in data:
        for match in re.finditer(rb'(?i)://[^:/\s@]{1,64}:([A-Za-z0-9.!_%+~-]{6,})@', data):
            if match[1].lower() not in PLACEHOLDERS and len(set(match[1]))>2:
                yield 'URL credential'
                break
    if component:
        # Ключи, токены, пароли в URL и маркеры установки проверяются для
        # всех файлов. В известных зависимостях остаются примеры и строки кода.
        return
    if b'pass' in lower or b'token' in lower or b'api_key' in lower:
        for short in re.finditer(
                rb'(?i)(?<![a-z0-9])(?:password|db_pass|passwd|auth_token|api_key)[\x22\x27]?[ \t]*[:=][ \t]*[\x22\x27]?[a-z0-9@!_+.-]{1,5}(?=[\x22\x27\s,}\x00]|$)', data):
            if compiled and not compiled_record(data, short):
                continue
            yield 'credential assignment'
            break
    if (b'=' in data or b':' in data) and any(word in lower for word in (b'pass',b'pwd',b'key',b'token',b'secret')):
        for m in ASSIGNMENT.finditer(data):
            value = m[1]
            if data.startswith((b'.token_urlsafe(', b'.partition('), m.end(1)) and value in (b'secrets', b'credential'):
                continue
            if value == b'identity' and data.startswith(b'["ssh_password"]', m.end(1)):
                continue
            if compiled and (not compiled_record(data, m)
                             or hashlib.sha256(data[max(0, m.start()-12):m.end()+12]).hexdigest() in literals):
                continue
            if binary and re.fullmatch(rb'%[-+0-9.]*[a-zA-Z]', value):
                continue
            if re.search(rb'(?:^|\s)cmd:[\w.-]*$', data[max(0,m.start()-80):m.start()]) and re.fullmatch(rb'\d+(?:\.\d+)*-r\d+', value):
                continue
            # apk-tools/src/app_upgrade.c — публичные константы сравнения версии.
            start = m.start() - (15 if data.endswith(b'APK_SELFUPGRADE', 0, m.start()) else 14)
            if start >= 0 and data.startswith((b'APK_PREUPGRADE_TOKEN=', b'APK_SELFUPGRADE_TOKEN='),start):
                if hashlib.sha256(data[start:m.end()]).hexdigest() in {
                    # alpinelinux/apk-tools v3.0.x.
                    '3e0d5a4bfb0b38e6840562dc92e8f07b94880363f484a8425c6d152f65b28be4',
                    '3d9df8af1be84a1092c8b9c7a038ee4cdf42c9abaa412963da53dd819fa43503',
                    # Две константы подписанного apk-tools 3.0.11-r0 (Alpine 3.25).
                    '37fb11b5bbaf50b46e7010f4b4ad908687bdb1c406c19ed50a82138b471b2e96',
                    'b7b44488291a655a752fe3e87980b56f89a0df6947f5a829e54e49cb0eef928f',
                }:
                    continue
            # В старом сообщении cron подстрока passwd совпадает с концом имени метода.
            # Сверяем всю константу, не исключая соседние реквизиты и другие значения.
            if (value == b'fake-page' and data.endswith(b"error_log('ensureHtpasswd: ", 0, m.start(1))
                    and data.startswith(b" password file created');", m.end(1))):
                continue
            if value.startswith(b'/') and value.endswith(b'/.env') and m[0].lower().startswith(b'token: '):
                continue
            if value.lower() in PLACEHOLDERS or value.startswith((b'example', b'process.env.', b'getenv', b'self.', b'os.environ')):
                continue
            yield 'credential assignment'
            break
    if any(s in lower for s in (b'ssh\t', b'ssh ', b'scp ', b'sftp ', b'rsync ', b'root@', b'admin@', b'hostname ')):
        for m in SERVER.finditer(lower):
            host = m[1].rstrip(b'.')
            if b'@' not in m[0] and b'.' not in host and lower[m.end():m.end()+1] == b' ':
                if compiled or not re.search(rb'(?:^|[\\n\\x00;|&$>])[ \\t]*$',lower[max(0,m.start()-64):m.start()]):
                    continue
            if compiled and not compiled_record(data, m):
                continue
            if re.search(rb'(?:^|\n)T:[^\n]{0,256}$',data[max(0,m.start()-260):m.start()]) and host.isalpha() and b'@' not in m[0]:
                continue
            if re.fullmatch(rb'\d+(?:\.\d+){1,4}(?:-r\d+)?', host) and host.count(b'.') != 3:
                continue
            if host.decode() in PUBLIC_LABELS:
                continue
            if host in (b'localhost', b'127.0.0.1', b'example', b'git', b'github.com', b'client', b'server', b'key', b'host', b'config', b'keys') or host.endswith((b'.example',b'.invalid',b'.test',b'example.com',b'example.org')):
                continue
            short_alias = (host.isalpha() and len(host) <= 3 and m[0].startswith((b'ssh ', b'scp ', b'sftp ')))
            if (b'@' in m[0] or b'.' in host or lower[m.end():m.end()+1] == b':' or short_alias
                    or not lower[m.end():].partition(b'\n')[0].strip()):
                yield 'remote server'
                break
    for regex, required in ((V4, b'.'), (V6, b':')):
        if data.count(required) < 2:
            continue
        for m in regex.finditer(data):
            if m.start() and (data[m.start()-1:m.start()].isalnum() or data[m.start()-1:m.start()] == (b':' if regex is V6 else b'.')):
                continue
            try:
                ip = ipaddress.ip_address(m[0].decode())
            except ValueError:
                continue
            if isinstance(ip, ipaddress.IPv6Address):
                ip = ip.ipv4_mapped or ip
                if ip.version == 6 and ip.is_reserved:
                    continue
            if ip.is_loopback or ip.is_unspecified or ip.is_multicast or str(ip) in PUBLIC_ADDRESSES or str(ip) in RESOLVERS_V6:
                continue
            if re.match(rb'-r[0-9]+\b', data[m.end():m.end()+18]) and data[max(0,m.start()-2):m.start()].endswith((b'V:',b'-',b'(')):
                continue
            endpoint = ENDPOINT.search(data[max(0, m.start()-64):m.start()])
            if compiled and (not compiled_record(data, m, address=True)
                             or hashlib.sha256(data[max(0, m.start()-12):m.end()+12]).hexdigest() in literals):
                continue
            if re.search(rb'(?:^|\n)p:(?:cmd:|so:)[^\n]{0,300}=$',data[max(0,m.start()-310):m.start()]):
                continue
            # Деревья OID в криптографических библиотеках похожи на IPv4.
            # Адреса из словаря и адреса подключения проверяются независимо.
            if binary and not endpoint and str(ip).startswith(('1.2.', '1.3.', '2.5.', '2.16.', '2.23.')):
                continue
            if endpoint and not ip.is_global:
                # Один комментарий из upstream openssl/apps/openssl.cnf.
                begin = max(0, m.start()-256)
                prefix = data[begin:m.start()].rsplit(b'\n',1)[-1]
                sample = (prefix + data[m.start():m.end()+256].split(b'\n',1)[0]).strip()
                if hashlib.sha256(sample).hexdigest() == 'bf9b2a333177323e54a802b31b0e952e1cda0d275879af726ece442eb66e3afd':
                    continue
            if ip.is_global or endpoint:
                if not str(ip).startswith(('192.0.2.', '198.51.100.', '203.0.113.', '2001:db8:')):
                    yield 'server address'
                    break
