#!/usr/bin/env python3
"""Compose entry point and bounded host worker for optional protocol containers."""
import errno
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys
import time
import uuid

DEFAULTS = {"oc": True, "ovpn": True, "tt": True, "hy": True, "ss": True, "dnstt": True, "telemt": True, "ipsec": True, "ikev2": True, "l2tp": True, "anytls": False, "mieru": False, "tuic": False, "shadowtls": False, "masque": False, "turn": False, "call": False}
# Новая установка (init.sh): только TeleMT, остальные контейнеры протоколов
# включает администратор в боте. Без файла настроек (установки до появления
# модулей) по-прежнему действуют DEFAULTS, поэтому работающие серверы это не меняет.
FRESH = {name: name == "telemt" for name in DEFAULTS}
SERVICES = ("oc", "ovpn", "tt", "hy", "ss", "dnstt", "telemt", "ipsec", "anytls", "mieru", "tuic", "shadowtls", "masque",
            "turn", "call")
# turn и call работают от nobody: каталоги нужны с этим владельцем до того, как
# Docker создаст отсутствующие от root. cookies call читают только контейнер
# (0600, nobody) и root.
NOBODY = 65534
SYSTEMD_UNIT = Path('/etc/systemd/system/vpnbot.service')


def migrate_systemd_stop(root):
    """Upgrade the stock stop command of this installation, retaining custom unit data."""
    unit = SYSTEMD_UNIT
    if unit.is_symlink() or not unit.is_file(): return False
    with open(root / 'update/systemd-unit.lock', 'a') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        before = unit.read_bytes()
        directories = re.findall(rb'^WorkingDirectory=(.*)$', before, re.M)
        if not directories or Path(os.fsdecode(directories[-1].rstrip(b'\r'))).resolve() != root.resolve():
            return False
        stock = (b'ExecStop=/bin/sh -c "docker compose down --remove-orphans"',
                 b'ExecStop=/bin/sh -c "docker compose --profile \'*\' down --remove-orphans"')
        matching = [line for line in before.splitlines() if line in stock]
        if len(matching) != 1: return False
        old = matching[0]
        new = b'ExecStop=/bin/sh -c "sh ./scripts/stop_update.sh ./update/update_pid && docker compose --profile \'*\' down --remove-orphans"'
        after = re.sub(rb'^' + re.escape(old) + rb'(?=\r?$)', lambda match: new, before, count=1, flags=re.M)
        original = unit.stat()

        def write(path, data, mode):
            temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
            try:
                with open(temporary, 'xb') as stream:
                    os.fchmod(stream.fileno(), mode)
                    if path == unit: os.fchown(stream.fileno(), original.st_uid, original.st_gid)
                    stream.write(data); stream.flush(); os.fsync(stream.fileno())
                os.replace(temporary, path)
                directory = os.open(path.parent, os.O_DIRECTORY)
                try: os.fsync(directory)
                finally: os.close(directory)
            finally: temporary.unlink(missing_ok=True)

        write(root / 'update/vpnbot.service.before-protocols', before, 0o600)
        if unit.is_symlink() or unit.read_bytes() != before:
            raise RuntimeError('systemd unit changed during migration')
        try:
            write(unit, after, original.st_mode & 0o777)
            subprocess.run(['systemctl', 'daemon-reload'], capture_output=True, check=True, timeout=30)
        except Exception:
            if unit.read_bytes() == after:
                write(unit, before, original.st_mode & 0o777)
                subprocess.run(['systemctl', 'daemon-reload'], capture_output=True, timeout=30)
            raise
        return True


def migrate_upstream(text):
    """Keep optional backends usable without DNS records and retain the TLS bridge."""
    if not re.search(r'\bresolver\s', text):
        text = text.replace('stream {', 'stream {\n    resolver 127.0.0.11 valid=10s ipv6=off;', 1)
    if 'upstream anytls_bridge' not in text:
        block = '''
    upstream anytls_backend {
        zone anytls_backend 64k;
        server anytls:8443 resolve;
    }
    upstream anytls_bridge { server 127.0.0.1:10444; }
    server {
        listen 127.0.0.1:10444 proxy_protocol;
        proxy_pass anytls_backend;
        proxy_protocol off;
    }
'''
        position = text.rfind('}')
        if position < 0: raise ValueError('invalid upstream configuration')
        text = text[:position] + block + text[position:]
    if not re.search(r'^\s*#anytls\s*$', text, re.M):
        text = re.sub(r'(map\s+\$ssl_preread_server_name\s+\$sni_name\s*\{)',
                      r'\1\n        #anytls\n        # disabled\n        #anytls\n', text, count=1)
    # Optional containers have no Docker DNS record while disabled. Periodic
    # resolution then fills upstream_error even without client traffic. Compose
    # fixes these addresses; preserve custom hosts, ports and upstream options.
    for name, host, port, address in (("ocserv", "oc", 443, "10.10.0.11"),
                                      ("openvpn", "ovpn", 1194, "10.10.0.19"),
                                      ("trusttunnel", "tt", 8443, "10.10.0.18"),
                                      ("anytls_backend", "anytls", 8443, "10.10.0.22")):
        pattern = (r'(upstream\s+' + name + r'\s*\{[^{}]*?\bserver\s+)'
                   + host + ':' + str(port) + r'(?:\s+resolve)?(\s*;)')
        text = re.sub(pattern, r'\g<1>' + address + ':' + str(port) + r'\g<2>', text)
    return text


def migrate_nginx(text):
    # The fixed Compose address keeps NGINX bootable when optional SS is absent.
    # Preserve custom backends and the trailing URI used by the v2ray plugin.
    # Include commented template directives: cloakNginx activates them when a
    # domain and its certificate are restored, after this migration has run.
    return re.sub(r'(?m)^(\s*(?:#[ \t]*)?proxy_pass\s+)http://ss:8388/;',
                  r'\g<1>http://10.10.0.6:8388/;', text)


NGINX_XRAY_H1, NGINX_XHTTP_H2 = 'vpnbot-xray-h1', 'vpnbot-xhttp-h2'
# Same lines as Bot::NGINX_XHTTP_LINES: /ws carries both handlers, one active.
NGINX_XHTTP_LINES = (
    'proxy_pass http://xr_backend; # vpnbot-xray-h1',
    '# grpc_pass grpc://xr:443; # vpnbot-xhttp-h2',
    'grpc_set_header Host $host;',
    'grpc_set_header X-Real-IP $remote_addr;',
    'grpc_set_header X-Forwarded-For $remote_addr;',
    'grpc_socket_keepalive on;',
    'grpc_read_timeout 5d;',
    'grpc_send_timeout 5d;',
    'client_body_timeout 5d;',
    '# location ~ ^/[^/]+/[^/]+/[^/]+ { grpc_pass grpc://xr_backend; client_body_timeout 60s; } # vpnbot-xhttp-packet-timeout',
)


def xray_nginx_handler(body, commented, h2):
    # Counterpart of Bot::xrayNginxHandler: WebSocket via proxy_pass, XHTTP via
    # grpc_pass (HTTP/2 to Xray, needed by stream-up behind nginx).
    body = body.replace('grpc_pass grpc://xr_backend; # vpnbot-xhttp-h2', 'grpc_pass grpc://xr:443; # vpnbot-xhttp-h2')
    lead = r'[ \t]*#[ \t]*' if commented else r'[ \t]*'
    body = re.sub(r'(?m)^(' + lead + r')proxy_pass\s+http://xr_backend\s*;[ \t]*$',
                  lambda l: '\n'.join(l[1] + line for line in NGINX_XHTTP_LINES), body, count=1)
    if 'vpnbot-xhttp-packet-timeout' not in body:
        body = re.sub(r'(?m)^(' + lead + r')(?:#[ \t]*)?grpc_pass[^\n]*# ' + NGINX_XHTTP_H2 + r'[ \t]*$',
                      lambda l: l[0] + '\n' + l[1] + NGINX_XHTTP_LINES[-1], body, count=1)
    body = re.sub(r'(?m)^(' + lead + r')(?:#[ \t]*)?(location[^\n]*# vpnbot-xhttp-packet-timeout)[ \t]*$',
                  lambda l: l[1] + ('' if h2 else '# ') + l[2], body)
    want = NGINX_XHTTP_H2 if h2 else NGINX_XRAY_H1
    return re.sub(r'(?m)^(' + lead + r')(?:#[ \t]*)?((?:proxy|grpc)_pass\s[^\n]*?# (' + NGINX_XRAY_H1 + '|' + NGINX_XHTTP_H2 + r'))[ \t]*$',
                  lambda l: l[1] + ('' if l[3] == want else '# ') + l[2], body)


def xray_nginx_grpc_body(body):
    # Counterpart of Bot::xrayNginxGrpcBody: by default nginx closed a gRPC
    # stream whose client had sent nothing for 60 s.
    if 'client_body_timeout' in body: return body
    return re.sub(r'(?m)^([ \t]*(?:#[ \t]*)?)grpc_pass\s+grpc://xr:443\s*;[ \t]*$', r'\g<0>\n\1client_body_timeout 5d;', body, count=1)


def xray_nginx_routes(text, xray):
    # Cold update counterpart of Bot::xrayNginxRoutes. Keep the route enabled
    # only for the actual inbound on xr:443; preserve custom backends.
    networks = []
    for inbound in xray.get('inbounds', []):
        stream = inbound.get('streamSettings', {})
        listen = str(inbound.get('listen', ''))
        if str(inbound.get('port', '')) == '443' and stream.get('security', '') in ('', 'none') and listen != '::1' and not listen.startswith('127.'):
            networks.append(stream.get('network', ''))
    text = re.sub(r'(?m)^[ \t]*(?:#[ \t]*)?return 404; # vpnbot-inactive-xray-route\r?\n', '', text)
    def route(m):
        backend = r'\bgrpc_pass\s+grpc://xr:443\s*;' if m[2] == 'grpc' else r'\bproxy_pass\s+http://xr_backend\s*;'
        if not re.search(backend, m[3]): return m[0]
        prefix = re.match(r'^([ \t]*(?:#[ \t]*)?)location', m[1])[1]
        body = xray_nginx_handler(m[3], '#' in prefix, 'xhttp' in networks) if m[2] == 'ws' else xray_nginx_grpc_body(m[3])
        active = 'grpc' in networks if m[2] == 'grpc' else bool(set(networks) & {'ws', 'xhttp'})
        if active: return m[1] + body
        return m[1] + '\n' + prefix + '    return 404; # vpnbot-inactive-xray-route' + body
    return re.sub(r'(^[ \t]*(?:#[ \t]*)?location[ \t]+/(ws|grpc)[A-Za-z0-9_-]*[ \t]*\{)(.*?^[ \t]*(?:#[ \t]*)?\})', route, text, flags=re.M | re.S)


def prepare_upstream(root, filename='upstream.conf'):
    path = root / 'config' / filename
    if not path.exists(): return
    service = 'up' if filename == 'upstream.conf' else 'ng'
    # Preserve the inode: existing installations bind-mount this individual file.
    with open(path.with_suffix('.lock'), 'a') as lock:
        for _ in range(4):
            fcntl.flock(lock, fcntl.LOCK_EX)
            before = path.read_text()
            fcntl.flock(lock, fcntl.LOCK_UN)
            after = migrate_upstream(before) if service == 'up' else migrate_nginx(before)
            if service == 'ng':
                xray_path = root / 'config/xray.json'
                xray_text = xray_path.read_text() if xray_path.exists() else ''
                after = xray_nginx_routes(after, (json.loads(xray_text) or {}) if xray_text.strip() else {})
            if before == after: return
            validate_upstream(root, after, service)
            fcntl.flock(lock, fcntl.LOCK_EX)
            if path.read_text() != before:
                fcntl.flock(lock, fcntl.LOCK_UN)
                continue
            backup = root / 'update' / (path.stem + '.before-protocols.conf')
            if not backup.exists():
                with open(backup, 'x') as stream:
                    stream.write(before); stream.flush(); os.fsync(stream.fileno())
            try:
                with open(path, 'r+') as stream:
                    stream.write(after); stream.truncate(); stream.flush(); os.fsync(stream.fileno())
            except OSError:
                with open(path, 'r+') as stream:
                    stream.write(before); stream.truncate(); stream.flush(); os.fsync(stream.fileno())
                raise
            return
        raise RuntimeError('upstream changed during migration')


XRAY_NESTED = {'vless': 'vnext', 'vmess': 'vnext', 'trojan': 'servers', 'shadowsocks': 'servers', 'socks': 'servers', 'http': 'servers'}


XDRIVE_S3_NESTED = ('origin3', 'fork')


def migrate_xdrive(settings, core):
    """Двойник Bot::xdriveCoreSettings: 26.12.31 не запускается с прежним именем
    Google Drive и с S3, где бакет указан отдельно от адреса."""
    before = dict(settings)
    if settings.get('service') == 'Google Drive': settings['service'] = 'google-drive'
    s3 = settings.get('s3')
    if settings.get('service') == 's3' and core not in XDRIVE_S3_NESTED and isinstance(s3, dict) and s3.get('bucket') is not None:
        scheme, _, rest = str(s3.get('endpoint', '')).rstrip('/').partition('://')
        bucket = str(s3['bucket'])
        if scheme.lower() in ('http', 'https') and rest and bucket:
            address = f'{rest}/{bucket}' if s3.get('pathStyle', True) else f'{bucket}.{rest}'
            settings['endpoint'] = f'{scheme}://{address}'
            settings['s3'] = {'prefix': str(settings.pop('remoteFolder', ''))} | {k: s3[k] for k in ('region',) if k in s3}
    return settings != before


def migrate_xray(config, core='origin'):
    """Двойник Bot::ensureCoreFormat для сохранённого xray.json. Ядро стартует раньше
    бота, а 26.12.22 с settings.vnext и settings.servers не запускается и с блоком
    dns без servers не разрешает имена; форк 26.12.23 не запускается и с включённым
    mux: переносим его в settings.multiplex. Меняет config; True — есть что записать."""
    changed, fork = False, core == 'fork'
    for side in ('inbounds', 'outbounds'):
        for handler in config[side] if isinstance(config.get(side), list) else []:
            stream = handler.get('streamSettings') if isinstance(handler, dict) else None
            settings = stream.get('xdriveSettings') if isinstance(stream, dict) else None
            if isinstance(settings, dict) and migrate_xdrive(settings, core): changed = True
    outbounds = config.get('outbounds')
    for outbound in outbounds if isinstance(outbounds, list) else []:
        if not isinstance(outbound, dict): continue
        settings = outbound.get('settings')
        key = XRAY_NESTED.get(str(outbound.get('protocol', '')).lower())
        mux = outbound.pop('mux', None) if fork else None
        if mux is not None: changed = True
        if isinstance(mux, dict) and mux.get('enabled') and key == 'vnext' and isinstance(settings, dict) and 'multiplex' not in settings:
            inner, xudp = max(0, int(mux.get('concurrency') or 8)), max(0, int(mux.get('xudpConcurrency') or 0))
            if inner + xudp:
                settings['multiplex'] = {'maxInnerConns': inner, 'xudpMaxInnerConns': xudp} \
                    | {name: mux[name] for name in ('xudpProxyUDP443',) if mux.get(name) is not None}
        nested = settings.get(key) if key and isinstance(settings, dict) else None
        if not isinstance(nested, list) or len(nested) != 1 or not isinstance(nested[0], dict): continue
        server = dict(nested[0])
        users = server.pop('users', None) or [{}]
        if not isinstance(users, list) or len(users) != 1 or not isinstance(users[0], dict): continue
        user = {name: value for name, value in users[0].items() if name != 'alterId'}
        del settings[key]
        outbound['settings'] = user | server | settings
        changed = True
    dns = config.get('dns')
    if dns is not None and not (isinstance(dns, dict) and dns.get('servers')) and isinstance(dns, (dict, list)):
        config['dns'] = (dns if isinstance(dns, dict) else {}) | {'servers': ['localhost']}
        changed = True
    return changed


def prepare_xray(root):
    path, core = root / 'config/xray.json', root / 'logs/core/xray_core'
    if not path.is_file(): return
    selected = core.read_text(errors='replace').strip() if core.is_file() else ''
    # Слот 3 (26.7.28) читает прежний вид сам, а VLESS и Trojan без TLS на внешний
    # адрес принимает только в нём: после переноса ядро не запустилось бы.
    if selected == 'origin3': return
    # Тот же inode и та же блокировка, что у бота: файл смонтирован отдельно.
    with open(path, 'r+') as stream:
        fcntl.flock(stream, fcntl.LOCK_EX)
        before = stream.read()
        try:
            config = json.loads(before)
            if not isinstance(config, dict) or not migrate_xray(config, selected): return
        except (ValueError, TypeError): return  # Испорченный файл запуск остальных служб не держит.
        def write(text):
            stream.seek(0); stream.write(text); stream.truncate(); stream.flush(); os.fsync(stream.fileno())
        try: write(json.dumps(config, indent=4, ensure_ascii=False))
        except OSError:
            write(before)
            raise


def ensure_self_certificate(root):
    """nginx -t и сам nginx требуют /certs/self_*, а на свежей установке их ещё
    нет: start_php.sh создаёт пару только при первом запуске php, позже этой
    проверки. Создаём ту же пару той же командой; php её затем сохраняет."""
    # Compose runs with umask 077. nginx workers must be able to traverse the
    # HTTP-01 webroot, while TLS key files remain readable only by root.
    for directory, mode in ((root / 'certs', 0o711),
                            (root / 'certs/.well-known', 0o755),
                            (root / 'certs/.well-known/acme-challenge', 0o755)):
        if directory.is_symlink():
            raise ValueError('ACME webroot must not contain symlinks')
        directory.mkdir(exist_ok=True)
        directory.chmod(mode)
    public, private = root / 'certs/self_public', root / 'certs/self_private'
    if all(path.is_file() and path.stat().st_size for path in (public, private)): return
    public.parent.mkdir(parents=True, exist_ok=True)
    tmp_public, tmp_private = public.with_name('.self_public.new'), private.with_name('.self_private.new')
    try:
        subprocess.run(['openssl', 'req', '-newkey', 'rsa:2048', '-sha256', '-nodes', '-x509', '-days', '365',
                        '-keyout', str(tmp_private), '-out', str(tmp_public),
                        '-subj', '/C=NN/ST=N/L=N/O=N/CN=' + os.environ.get('IP', '')],
                       capture_output=True, check=True, timeout=60)
        os.chmod(tmp_private, 0o600); os.chmod(tmp_public, 0o644)
        os.replace(tmp_private, private); os.replace(tmp_public, public)
    finally:
        for path in (tmp_public, tmp_private): path.unlink(missing_ok=True)


def validate_upstream(root, candidate, service='up'):
    # No live service, public port, or SSH is needed during a cold update.
    # Use the exact selected NGINX image and its bind mounts. Static upstream
    # names get dummy addresses solely for syntax validation, without traffic.
    current = settings(root)
    # docker run -v creates directories for absent files even during nginx -t.
    prepare_mounts(root)
    result = compose(current, ['config', '--format', 'json'], capture=True)
    result.check_returncode()
    services = json.loads(result.stdout)['services']
    image_bundle().reject_retired_services(services)
    upstream = services[service]
    image = upstream['image']
    exists = subprocess.run(['docker', 'image', 'inspect', image], capture_output=True)
    if exists.returncode:
        if '@sha256:' in image:
            subprocess.run(['docker', 'pull', image], capture_output=True, check=True)
        else:
            compose(current, ['build', service], capture=True).check_returncode()
    command = ['docker', 'run', '--rm', '-i', '--network', 'none', '--log-driver', 'none',
               '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges:true', '--entrypoint', '/bin/sh']
    if service == 'ng':
        # nginx -t also checks cache ownership and binds configured addresses.
        # This sysctl affects only the network-isolated validation container.
        command += ['--cap-add', 'CHOWN', '--cap-add', 'DAC_OVERRIDE', '--cap-add', 'NET_BIND_SERVICE',
                    '--sysctl', 'net.ipv4.ip_nonlocal_bind=1']
    for volume in upstream.get('volumes', []):
        if volume['type'] != 'bind': raise ValueError('unsupported upstream validation mount')
        command += ['--volume', volume['source'] + ':' + volume['target'] + (':ro' if volume.get('read_only') else '')]
    for host in sorted(set(re.findall(r'\b(?:server\s+|(?:proxy|grpc)_pass\s+\w+://)([a-zA-Z][a-zA-Z0-9.-]*)(?=[:/;\s])', candidate))):
        command += ['--add-host', host + ':127.0.0.1']
    # Relative includes must resolve beside the installed nginx.conf.
    temporary = '/etc/nginx/protocol-migration.conf' if service == 'ng' else '/tmp/protocol-migration.conf'
    command += [image, '-c', f'umask 077; cat > {temporary} && nginx -t -c {temporary}']
    subprocess.run(command, input=candidate.encode(), capture_output=True, check=True, timeout=30)


def settings(root):
    path = root / "config/protocol-services.json"
    if not path.exists():
        return DEFAULTS.copy()
    value = json.loads(path.read_text())
    if not isinstance(value, dict) or any(type(v) is not bool for v in value.values()):
        raise ValueError("invalid module settings")
    value.pop('snolc', None)  # Настройки прежней версии на диске остаются для отката.
    if value.keys() - DEFAULTS.keys():
        raise ValueError("invalid module settings")
    return DEFAULTS | value


def fresh_minimal(root):
    """Write the minimal module set for a brand-new installation; never overwrite."""
    path = root / "config/protocol-services.json"
    if path.exists() or path.is_symlink():
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    # Only init.sh's new-install path calls this. Existing overrides, including
    # an intentionally empty file, retain their exposure policy and custom ports.
    override = root / 'docker-compose.override.yml'
    ports_tmp = override.with_name(override.name + '.' + uuid.uuid4().hex + '.tmp')
    try:
        with open(ports_tmp, 'x') as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write('services:\n'
                         '  wg:\n    ports: ["51820:51820/udp"]\n'
                         '  wg1:\n    ports: ["51821:51820/udp"]\n'
                         '  telemt:\n    ports: ["9443:443/tcp"]\n'
                         '  hy:\n    ports: ["5443:443/udp"]\n')
            stream.flush()
            os.fsync(stream.fileno())
        try:
            os.link(ports_tmp, override)
        except FileExistsError:
            pass
    finally:
        ports_tmp.unlink(missing_ok=True)
    temporary = path.with_name(path.name + "." + uuid.uuid4().hex + ".tmp")
    try:
        with open(temporary, "x") as stream:
            os.fchmod(stream.fileno(), 0o600)
            stream.write(json.dumps(FRESH, indent=4) + "\n")
        os.link(temporary, path)
    except FileExistsError:
        return False
    finally:
        temporary.unlink(missing_ok=True)
    return True


def enabled(s, service):
    return s[service] and (service != "ipsec" or s["ikev2"] or s["l2tp"])


def prepare_mounts(root):
    """Give Docker regular files, not auto-created directories for missing log binds."""
    logs, config = root / 'logs', root / 'config'
    for directory in (logs, config, logs / 'np', logs / 'core', logs / 'geodata', config / 'adguard'):
        directory.mkdir(mode=0o700, exist_ok=True)
        if not stat.S_ISDIR(directory.lstat().st_mode):
            raise RuntimeError('Unexpected service mount directory')

    def regular(path):
        try:
            info = path.lstat()
        except FileNotFoundError:
            return False
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise RuntimeError('Unexpected service mount file')
        return True

    # Move only on the first upgrade. Subsequent starts must never roll back
    # a config edited by AdGuard or a marker already replaced atomically.
    for directory, target, name in ((logs, 'np', 'caddy'), (logs, 'core', 'xray_core'),
                                    (config, 'adguard', 'AdGuardHome.yaml')):
        old, new = directory / name, directory / target / name
        if not regular(new) and regular(old):
            old.rename(new)

    compose = root / 'docker-compose.yml'
    if not regular(config / 'adguard/AdGuardHome.yaml'):
        raise RuntimeError('Missing AdGuard configuration')
    # The only writable flat binds are individual logs and service-specific locks.
    for name in re.findall(r'(?m)^ +- \./logs/([a-zA-Z0-9_.-]+):/logs/[a-zA-Z0-9_.-]+$', compose.read_text()):
        path = logs / name
        if not regular(path):
            try:
                os.close(os.open(path, os.O_WRONLY | os.O_EXCL | os.O_CREAT | os.O_NOFOLLOW, 0o600))
            except FileExistsError:
                if not regular(path):
                    raise


def prepare_dirs(root, service):
    """Каталоги turn и call с нужными владельцем и правами; ссылка вместо каталога — отказ."""
    if service == 'turn':
        paths = ((root / 'config/turn', 0, 0, 0o755), (root / 'config/turn/runtime', NOBODY, NOBODY, 0o700))
    elif service == 'call':
        paths = ((root / 'config/call', 0, NOBODY, 0o750), (root / 'config/call/state', NOBODY, NOBODY, 0o700))
    else:
        return
    for path, owner, group, mode in paths:
        if path.is_symlink(): raise RuntimeError('symlink instead of a directory: ' + str(path))
        path.mkdir(mode=mode, exist_ok=True)
        # Права — независимо от umask (у main он 077); владелец — только от root.
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if os.geteuid() == 0: os.fchown(fd, owner, group)
            os.fchmod(fd, mode)
        finally:
            os.close(fd)


def environment(s):
    env = os.environ.copy()
    env["COMPOSE_PROFILES"] = ",".join(service for service in SERVICES if enabled(s, service))
    env["IPSEC_IKEV2_ENABLED"] = "1" if s["ipsec"] and s["ikev2"] else "0"
    env["IPSEC_L2TP_ENABLED"] = "1" if s["ipsec"] and s["l2tp"] else "0"
    for service, port in bindings(Path.cwd()).items(): env[service.upper() + "_PORT"] = str(port)
    if not env.get("VER"):
        result = subprocess.run(["git", "describe", "--tags", "--always"], capture_output=True, text=True)
        env["VER"] = result.stdout.strip() if result.returncode == 0 else "local"
    return env


def bindings(root):
    ports = {}
    for service in ("mieru", "tuic", "shadowtls", "masque"):
        path = root / "config/protocols" / service / "desired.json"
        if path.exists():
            try: port = json.loads(path.read_text())["settings"]["port"]
            except (OSError, ValueError, KeyError, TypeError): continue
            if type(port) is int and 1024 <= port <= 65535: ports[service] = port
    return ports


def sync_certificates(root, current):
    # Network-facing cores see only their selected TLS pair. In particular,
    # never mount the directory containing the other VPNs' CA/private keys.
    source_root = (root / 'certs').resolve()
    for service in ('anytls', 'tuic', 'masque'):
        desired = root / 'config/protocols' / service / 'desired.json'
        if not current[service] or not desired.exists(): continue
        config = json.loads(desired.read_text())['settings']
        target_root = root / 'update/protocol-certs' / service
        target_root.mkdir(parents=True, exist_ok=True, mode=0o700)
        pair = []
        for key in ('certificate', 'private_key'):
            path = config[key]
            if not isinstance(path, str) or not re.fullmatch(r'/certs/[a-zA-Z0-9_./-]+', path) or '..' in path:
                raise ValueError('invalid certificate path')
            relative = Path(path).relative_to('/certs')
            source = (source_root / relative).resolve()
            target = target_root / relative
            if not source.is_relative_to(source_root) or not target.resolve().is_relative_to(target_root.resolve()):
                raise ValueError('certificate path leaves its directory')
            pair.append((source, target))
        try: material = [(target, source.read_bytes()) for source, target in pair]
        except FileNotFoundError: continue  # Initial SSL setup or a renewal in progress.
        for target, data in material:
            if target.exists() and target.read_bytes() == data: continue
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            temporary = target.with_name(target.name + '.' + uuid.uuid4().hex + '.tmp')
            try:
                with open(temporary, 'xb') as stream:
                    os.chmod(temporary, 0o600)
                    stream.write(data); stream.flush(); os.fsync(stream.fileno())
                os.replace(temporary, target)
            finally: temporary.unlink(missing_ok=True)


def image_bundle():
    # Import by path as tests and host workers can load this module from outside
    # scripts/. The overlay is also used by the off/on supervisor.
    import importlib.util
    spec = importlib.util.spec_from_file_location('image_bundle', Path(__file__).with_name('image_bundle.py'))
    bundle = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bundle)
    return bundle


def host_addresses(primary):
    # The host firewall sees direct connections, but not destinations inside
    # an encrypted exit tunnel. Supply the same local addresses before routing.
    try:
        links = json.loads(subprocess.check_output(
            ['ip', '-j', 'address', 'show', 'scope', 'global'], timeout=5))
    except FileNotFoundError:
        # Без ip допустим только явный отказ от служб в override.env.
        # Обязательная проверка prepare ниже иначе остановит запуск.
        links = []
    # Отфильтрованный адрес (link-local IPv6 того же интерфейса) ip -j выводит пустым объектом.
    values = {ipaddress.ip_address(a['local']) for link in links for a in link['addr_info'] if 'local' in a}
    if primary:
        values.add(ipaddress.ip_address(primary))
    return ' '.join(sorted(str(a) for a in values if a.is_global or str(a) == primary))


def retire_snolc(root, project):
    """Stop only this project's old managed service. Keep all bind-mounted data."""
    if not isinstance(project, str) or not re.fullmatch(r'[a-z0-9][a-z0-9_-]*', project):
        raise ValueError('invalid Compose project')
    labels = ('project', 'project.working_dir', 'service', 'oneoff')
    fmt = '[{{json .ID}},' + ','.join('{{json (.Label "com.docker.compose.' + k + '")}}' for k in labels) + ']'
    result = subprocess.run(['docker', 'ps', '--all', '--no-trunc',
                             '--filter', 'label=com.docker.compose.project.working_dir=' + str(root),
                             '--filter', 'label=com.docker.compose.service=snolc', '--format', fmt],
                            capture_output=True, check=True, text=True, timeout=15)
    for line in result.stdout.splitlines():
        uid, owner, directory, service, oneoff = json.loads(line)
        if (owner, directory, service) != (project, str(root), 'snolc') or oneoff not in ('False', 'false'):
            continue
        if not re.fullmatch('[a-f0-9]{64}', uid): raise ValueError('invalid retired container ID')
        subprocess.run(['docker', 'stop', '--time', '20', uid], capture_output=True, check=True, timeout=60)
        subprocess.run(['docker', 'rm', uid], capture_output=True, check=True, timeout=30)


def check_compose_services(bundle, command, env, starting):
    # Resolve the exact files and interpolation used below, including disabled
    # profiles that Compose can start by service name. Never log resolved data.
    resolved = subprocess.run(command + ['--profile', '*', 'config', '--format', 'json'],
                              env=env, capture_output=True, check=True)
    project = json.loads(resolved.stdout)
    bundle.reject_retired_services(project['services'])
    if starting:
        retire_snolc(Path.cwd(), project['name'])


def compose(s, arguments, capture=False, input_data=None, port_overrides=None, extra_files=()):
    env = environment(s)
    for service, port in (port_overrides or {}).items(): env[service.upper() + '_PORT'] = str(port)
    bundle = image_bundle()
    files = bundle.compose_files(Path.cwd(), env)
    if extra_files:
        # Явный -f отключает поиск файлов по умолчанию: перечисляем их сами.
        if not files:
            files = ['-f', 'docker-compose.yml']
            if Path('docker-compose.override.yml').is_file(): files += ['-f', 'docker-compose.override.yml']
        files = files + [part for f in extra_files for part in ('-f', str(f))]
    if files and arguments and arguments[0] == 'up' and '--no-build' not in arguments:
        arguments = [arguments[0], '--no-build'] + arguments[1:]
    command = ["docker", "compose"] + files + ["--env-file", ".env", "--env-file", "override.env"]
    starting = bool(arguments and arguments[0] == 'up')
    active = ('up', 'build', 'pull', 'start', 'restart', 'run', 'create', 'watch', 'scale', 'publish')
    if arguments and arguments[0].startswith('-') and any(a in active for a in arguments):
        raise ValueError('use project Compose settings')
    if arguments and arguments[0] in active:
        if 'snolc' in arguments[1:]:
            raise ValueError('retired service')
        check_compose_services(bundle, command, env, starting)
    host_setup = Path(__file__).with_name('host_services.py')
    if starting:
        prepare_mounts(Path.cwd())
        if env.get('VPNBOT_HOST_SERVICES') != 'off':
            env['VPNBOT_HOST_ADDRS'] = host_addresses(env.get('IP'))
        subprocess.run([sys.executable, str(host_setup), 'prepare', '--bot-dir', str(Path.cwd())], check=True)
        # Каталоги только тех сервисов, что поднимаются: подложенная ссылка у
        # call не должна мешать пересозданию другого контейнера.
        named = [item for item in arguments[1:] if item in SERVICES]
        for service in named or SERVICES:
            if enabled(s, service): prepare_dirs(Path.cwd(), service)
    result = subprocess.run(command + arguments,
                            env=env, capture_output=capture, input=input_data, check=False)
    if starting and result.returncode == 0 and env.get('VPNBOT_HOST_SERVICES') != 'off':
        action = 'sync_origin' if '--no-deps' in arguments else 'finalize'
        guard = subprocess.run([sys.executable, str(host_setup), action, '--bot-dir', str(Path.cwd())],
                               capture_output=capture, check=False)
        if guard.returncode:
            return guard  # Включая откат порта при неготовом интерфейсе.
    return result


def running_inventory(current):
    """Быстрая сверка только для полностью работающей установки.

    Любое расхождение перепроверяет Compose до принятия решения об изменениях.
    """
    version = os.environ.get("VER")
    if not version:
        return None
    fmt = ('{{.Names}}\t{{.State}}\t{{.Label "com.docker.compose.project"}}\t'
           '{{.Label "com.docker.compose.service"}}\t{{.Label "com.docker.compose.oneoff"}}')
    try:
        result = subprocess.run(
            ['docker', 'ps', '--all', '--filter', 'label=com.docker.compose.project.working_dir=' + str(Path.cwd()),
             '--format', fmt], capture_output=True, text=True, check=True, timeout=10)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        return None
    project = os.environ.get('COMPOSE_PROJECT_NAME') or Path.cwd().name.lower()
    states = {}
    for line in result.stdout.splitlines():
        row = line.split('\t')
        if len(row) != 5:
            return None
        name, state, owner, service, oneoff = row
        if not service or not project or owner != project or oneoff.lower() != 'false':
            return None
        if service in states or state != 'running' or not name.endswith('-' + version):
            return None
        if service == 'php' and name != 'php-' + version:
            return None
        states[service] = state
    if 'php' not in states or any(enabled(current, name) != (name in states) for name in SERVICES):
        return None
    return states


COMPOSE_INPUTS = (
    'docker-compose.yml', 'docker-compose.override.yml', 'docker-compose.ipv6.yml',
    '.env', 'override.env', 'config/ipv6-egress.json', 'update/image-bundle.json',
)


def compose_inputs(root):
    # После изменения входов и в каждом пятиминутном окне снова разбираем
    # весь проект через Compose. Содержимое env в статус не записываем.
    stamp = [int(time.time() // 300)]
    for name in COMPOSE_INPUTS:
        try:
            stamp.append((root / name).stat().st_ctime_ns)
        except FileNotFoundError:
            stamp.append(None)
    return stamp


def container_states(current, *, allow_fast=False):
    if allow_fast and not os.environ.get('COMPOSE_FILE'):
        states = running_inventory(current)
        if states is not None:
            # Проверка комплекта и его соответствия коду обязательна даже без пересоздания.
            image_bundle().compose_files(Path.cwd(), environment(current))
            return states
    result = compose(current, ['ps', '--all', '--format', 'json'], capture=True)
    result.check_returncode()
    raw = result.stdout.decode() if isinstance(result.stdout, bytes) else result.stdout
    raw = (raw or '').strip()
    rows = json.loads(raw) if raw.startswith('[') else [json.loads(line) for line in raw.splitlines()]
    return {row['Service']: row['State'] for row in rows}


def check_port(s, service, port):
    own = compose(s, ['ps', '-q', service], capture=True)
    own.check_returncode()
    identities = set(own.stdout.split())
    for network in (('tcp', 'udp') if service in ('mieru', 'masque') else ('udp',) if service == 'tuic' else ('tcp',)):
        used = subprocess.run(['docker', 'ps', '--filter', f'publish={port}/{network}', '--format', '{{.ID}}'],
                              capture_output=True, check=True).stdout.split()
        # Docker ps uses short IDs; compose ps uses full IDs.
        if any(not any(identity.startswith(uid) for identity in identities) for uid in used):
            raise RuntimeError('protocol port is already published')
        if not used:
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM if network == 'udp' else socket.SOCK_STREAM) as probe:
                probe.bind(('0.0.0.0', port))


def apply(root):
    lock = open(root / "update/protocol-services.lock", "a")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        failure = None
        # Сбой одного шага не должен останавливать второй: модули и порты
        # независимы, а исключение всё равно вернётся вызвавшему.
        for step in (apply_modules, apply_ports):
            try: step(root)
            except Exception as error: failure = failure or error
        if failure: raise failure
    finally:
        lock.close()


# Код возврата только для update.sh. Обычный apply выполняется один раз.
RETURN_TO_UPDATE = 75


def update_stamp(path):
    try:
        info = path.stat()
    except FileNotFoundError:
        return None
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def apply_once(root):
    # Python и модули уже загружены. Данные сертификатов и память временных
    # объектов остаются только в короткоживущей копии процесса.
    pid = os.fork()
    if not pid:
        try:
            apply(root)
        except BaseException:
            os._exit(1)
        os._exit(0)
    _, status = os.waitpid(pid, 0)
    if status != 0:
        raise RuntimeError("protocol apply failed")


def watch_apply(root, parent, override_stamp):
    """Пока Bash ждёт, используем один интерпретатор для серии проверок."""
    control = [root / name for name in (
        'update/update.sh', 'scripts/protocol_modules.py', 'scripts/image_bundle.py',
        *COMPOSE_INPUTS)]
    settings = [root / name for name in (
        'config/protocol-services.json', 'config/nginx.conf', 'config/nginx_default.conf',
        'config/upstream.conf', PORT_REQUEST)]
    pipe = root / 'update/pipe'
    release = root / 'update/release-check'
    initial = tuple(map(update_stamp, control))
    # VER выбрал Bash. Не держать устаревшую версию до замены обработчика,
    # если override.env изменили между чтением VER и запуском Python.
    stamp = subprocess.run(['stat', '-Lc', '%d:%i:%s:%z', root / 'override.env'],
                           capture_output=True, text=True)
    if stamp.returncode and (root / 'override.env').exists():
        raise RuntimeError("cannot verify override version")
    if stamp.stdout.rstrip() != override_stamp:
        return RETURN_TO_UPDATE
    deadline = time.monotonic() + 300
    previous = None
    due = 0
    # Дочерний процесс держит унаследованный update/.lock. При остановке
    # заканчиваем начатое, но не продолжаем работу без родителя.
    while os.getppid() == parent:
        now = time.monotonic()
        try:
            pending = pipe.stat().st_size
        except FileNotFoundError:
            pending = 0
        if now >= deadline or pending or release.is_file():
            return RETURN_TO_UPDATE
        if tuple(map(update_stamp, control)) != initial:
            return RETURN_TO_UPDATE  # Bash заново выберет VER и загрузит код.
        desired = sorted((root / 'config/protocols').glob('*/desired.json'))
        current = [(p, update_stamp(p)) for p in settings + desired]
        if current != previous or now >= due:
            # Снимок до apply: запрос во время операции увидим на следующем
            # проходе. Блокировка модулей освобождается внутри apply.
            apply_once(root)
            previous = current
            due = now + 10
        # Как в Bash, отсчитываем секунду ожидания от конца прохода. Если
        # обрезать её до точного такта, через три прохода отметке checked_at
        # ещё нет 30 секунд и сверка Docker откладывается до четвёртого.
        remaining = deadline - time.monotonic()
        if remaining > 0:
            time.sleep(min(1, remaining))
    return 0


def module_applied(current, service, actual):
    if enabled(current, service):
        return actual.get(service) == 'running'
    return service not in actual


def confirm_module(current, service):
    if not module_applied(current, service, container_states(current)):
        return False
    if not enabled(current, service):
        return True
    # Сразу после up Docker ещё может показывать running для завершающегося
    # процесса. Повторяем только при запуске, включая откат на прежний порт.
    time.sleep(0.5)
    return module_applied(current, service, container_states(current))


def retire_previous_service(root, current):
    resolved = compose(current, ['config', '--format', 'json'], capture=True)
    resolved.check_returncode()
    retire_snolc(root, json.loads(resolved.stdout)['name'])


def apply_modules(root):
    desired = root / "config/protocol-services.json"
    if not desired.exists():
        return
    current = settings(root)
    if not current['ss']:
        for filename in ('nginx.conf', 'nginx_default.conf'):
            prepare_upstream(root, filename)
    certificate_errors = {}
    for service in ('anytls', 'tuic', 'masque'):
        try: sync_certificates(root, current | {other: False for other in ('anytls', 'tuic', 'masque') if other != service})
        except (OSError, ValueError, KeyError, TypeError): certificate_errors[service] = 'certificate_copy_failed'
    status = root / "config/protocol-services.status.json"
    previous = json.loads(status.read_text()) if status.exists() else {}
    fields = ('settings', 'bindings', 'errors', 'backoff')
    if any('snolc' in previous.get(key, {}) for key in fields) or (
            not previous and (root / 'config/protocols/snolc').exists()):
        retire_previous_service(root, current)
        for key in fields:
            previous.get(key, {}).pop('snolc', None)
        previous['ok'] = False  # Переписать статус даже при недавней сверке.
    ports = bindings(root)
    unchanged = previous.get("settings") == current and previous.get("bindings", {}) == ports and previous.get("ok") and not certificate_errors
    missing = set()
    checked_at = previous.get('checked_at', 0)
    recent = 0 <= time.time() - checked_at < 30
    if unchanged and recent:
        return
    # Пауза повторов действует только для сбойного модуля. Остальные
    # контейнеры сверяем с Docker с прежним интервалом даже во время ошибки.
    backoff = {k: v for k, v in previous.get('backoff', {}).items() if isinstance(v, dict)}
    def target(service):
        return [current[service], ports.get(service)] + ([current['l2tp'], current['ikev2']] if service == 'ipsec' else [])
    cancelled = any(s in SERVICES and held.get('want') != target(s) for s, held in backoff.items())
    if cancelled or (not recent and (unchanged or previous.get('errors') or certificate_errors)):
        inputs = compose_inputs(root)
        actual = container_states(current, allow_fast=previous.get('compose_inputs') == inputs)
        if 'snolc' in actual:
            retire_previous_service(root, current)
        missing = {service for service in SERVICES if not module_applied(current, service, actual)}
        checked_at = time.time()
        if unchanged and not missing:
            write_status(status, previous | {'checked_at': checked_at, 'compose_inputs': inputs})
            return
    old = previous.get("settings", {})
    applied = old.copy()
    applied_ports = previous.get('bindings', {}).copy()
    failures = certificate_errors.copy()
    pending_errors = previous.get('errors', {}).copy()
    # Отказ Docker (нет образа, неверный том, порт занят снаружи) повтором
    # каждые 10 с не лечится, а откат после него пересоздавал службу дважды
    # за проход. Повтор того же желаемого состояния — с растущей паузой;
    # новое значение от администратора и прерванная операция — сразу.
    now = time.time()
    changed = []
    for service in SERVICES:
        same = old.get(service) == current[service]
        same = same and previous.get("bindings", {}).get(service) == ports.get(service)
        if service == "ipsec":
            same = same and all(old.get(k) == current[k] for k in ("l2tp", "ikev2"))
        pending = pending_errors.get(service, '')
        if same and service in old and service not in missing and pending not in ('operation_pending', 'operation_failed', 'operation_failed_rolled_back'):
            backoff.pop(service, None)
            continue
        want = target(service)
        held = backoff.get(service)
        if held and held.get('want') == want and pending in ('operation_failed', 'operation_failed_rolled_back') \
                and now < held.get('retry_at', 0):
            failures[service] = pending
            continue
        if held and held.get('want') != want:
            backoff.pop(service)
        # Persist intent before Docker: an interrupted operation must be retried
        # even if the user has since switched back to the previous settings.
        write_status(status, {"ok": False, "settings": applied, "bindings": applied_ports, "changed": changed,
                              "errors": pending_errors | failures | {service: 'operation_pending'},
                              "failed_service": next(iter(failures), None), 'backoff': backoff})
        if enabled(current, service):
            if service in ('mieru', 'tuic', 'shadowtls', 'masque'):
                if service not in ports:
                    failures[service] = 'invalid_protocol_port'
                    continue
                if previous.get('bindings', {}).get(service) != ports[service]:
                    try: check_port(current, service, ports[service])
                    except (OSError, RuntimeError, subprocess.SubprocessError):
                        failures[service] = 'port_unavailable'
                        continue
            try: prepare_dirs(root, service)
            except (OSError, RuntimeError):
                failures[service] = 'operation_failed'
                continue
            result = compose(current, ["up", "-d", "--no-deps", service], capture=True)
        else:
            # Explicit service names activate profiles for stop/rm, never for a pull.
            result = compose(current, ["stop", "--timeout", "45" if service == 'telemt' else "10", service], capture=True)
            if result.returncode == 0:
                result = compose(current, ["rm", "--force", service], capture=True)
        # Успешный up -d не гарантирует, что процесс остался запущен.
        # После rm ожидаем полного удаления, включая остановленный контейнер.
        if result.returncode != 0 or not confirm_module(current, service):
            prior_port = previous.get('bindings', {}).get(service)
            rolled_back = False
            if enabled(current, service) and old.get(service) and prior_port and prior_port != ports.get(service):
                rollback = compose(current, ['up', '-d', '--no-deps', service], capture=True,
                                   port_overrides={service: prior_port})
                rolled_back = rollback.returncode == 0 and confirm_module(current, service)
            failures[service] = 'operation_failed_rolled_back' if rolled_back else 'operation_failed'
            # Только запуск: повтор stop/rm простоя не даёт, его сбой обычно временный.
            if enabled(current, service):
                attempts = backoff.get(service, {}).get('attempts', 0) + 1
                backoff[service] = {'want': want, 'attempts': attempts,
                                    'retry_at': now + min(1800, 60 * 2 ** (attempts - 1))}
            continue
        backoff.pop(service, None)
        applied[service] = current[service]
        pending_errors.pop(service, None)
        if service == 'ipsec':
            for key in ('ikev2', 'l2tp'): applied[key] = current[key]
        if service in ports: applied_ports[service] = ports[service]
        else: applied_ports.pop(service, None)
        changed.append(service)
    # A disabled OpenConnect may later return with the same address. Refresh the
    # AdGuard route that was absent when AdGuard itself started.
    if "oc" in changed and current["oc"]:
        compose(current, ["exec", "-T", "ad", "sh", "-c", 'address=$(getent hosts oc | awk "{print \\$1}"); [ -z "$address" ] || ip route replace 10.0.2.0/24 via "$address"'], capture=True)
    # Порядок ключей как в DEFAULTS: бот сравнивает статус с настройками.
    applied = {key: applied[key] for key in DEFAULTS if key in applied} | {k: v for k, v in applied.items() if k not in DEFAULTS}
    write_status(status, {"ok": not failures, "settings": applied, "bindings": applied_ports, "changed": changed,
                          "errors": failures, "failed_service": next(iter(failures), None), 'checked_at': checked_at,
                          'backoff': backoff})


# ── Смена порта без перезапуска всего проекта ────────────────────────────────
# Бот пишет config/port-apply.request.json ({"id", "services"}) после правки
# docker-compose.override.yml или портов в .env. Docker не меняет публикацию у
# запущенного контейнера, поэтому пересоздаём только названный сервис тем же
# Compose, что и make start (те же файлы, образы комплекта и окружение). Бот
# Docker API не получает: всё делает этот процесс на хосте.
PORT_SERVICES = ('wg', 'wg1', 'ad', 'telemt', 'hy', 'tt', 'ovpn', 'ss', 'dnstt', 'ipsec', 'turn')
# Порты, которые сервис читает из окружения, а не из публикации Docker.
PORT_ENV = {'ipsec': ('IPSECIKEPORT', 'IPSECNATTPORT')}
PORT_REQUEST = 'config/port-apply.request.json'
PORT_STATUS = 'config/port-apply.status.json'


def published(entries):
    """Публикация в одном виде для compose config и docker inspect.

    Адрес — как записан: Compose и HostConfig.PortBindings хранят «без адреса»,
    0.0.0.0 и :: раздельно (проверено на Docker Compose 5.6). Их слияние
    скрывало смену семейства, а откат терял явный адрес и получал более
    широкую публикацию Docker по умолчанию."""
    result = set()
    for item in entries:
        result.add((item.get('host_ip') or '', str(item['published']), int(item['target']),
                    item.get('protocol') or 'tcp'))
    return result


def hosts_overlap(a, b):
    """Пересекаются ли адреса двух привязок одного порта и протокола."""
    if a == b or '' in (a, b):
        return True
    v6a, v6b = ':' in a, ':' in b
    if v6a != v6b:
        return False
    return (a == '::' or b == '::') if v6a else (a == '0.0.0.0' or b == '0.0.0.0')


def inspect_bindings(bindings):
    entries = []
    for key, values in (bindings or {}).items():
        target, _, protocol = key.partition('/')
        for value in values or []:
            if value.get('HostPort'):
                entries.append({'host_ip': value.get('HostIp') or '', 'published': value['HostPort'],
                                'target': int(target), 'protocol': protocol or 'tcp'})
    return published(entries)


def desired_service(current, service):
    result = compose(current, ['config', '--format', 'json'], capture=True)
    result.check_returncode()
    config = json.loads(result.stdout)['services'].get(service)
    if config is None:
        return None
    environment = config.get('environment') or {}
    return {'ports': published(config.get('ports') or []),
            'env': {key: str(environment.get(key) or '') for key in PORT_ENV.get(service, ())}}


def actual_service(current, service):
    ids = compose(current, ['ps', '--all', '-q', service], capture=True)
    ids.check_returncode()
    ids = ids.stdout.split()
    if len(ids) != 1:
        return None
    raw = subprocess.run(['docker', 'inspect', '--format',
                          '{"running":{{json .State.Running}},"ports":{{json .HostConfig.PortBindings}},"env":{{json .Config.Env}}}',
                          ids[0].decode() if isinstance(ids[0], bytes) else ids[0]],
                         capture_output=True, check=True, text=True).stdout
    value = json.loads(raw)
    env = dict(item.split('=', 1) for item in value.get('env') or [] if '=' in item)
    return {'running': bool(value.get('running')), 'ports': inspect_bindings(value.get('ports')),
            'env': {key: env.get(key, '') for key in PORT_ENV.get(service, ())}}


def ports_free(added, own_ids=()):
    """Новые порты свободны: их не публикует чужой контейнер и не держит процесс хоста."""
    for host, port, _, protocol in added:
        used = subprocess.run(['docker', 'ps', '--filter', f'publish={port}/{protocol}', '--format', '{{.ID}}'],
                              capture_output=True, check=True, text=True).stdout.split()
        foreign = [uid for uid in used if not any(own.startswith(uid) for own in own_ids)]
        first, _, last = port.partition('-')
        numbers = range(int(first), int(last or first) + 1)
        # Фильтр Docker не учитывает адрес: привязка чужого контейнера к другому
        # адресу того же семейства (или к другому семейству) порт не занимает.
        occupied_by_self = False
        for uid in used:
            raw = subprocess.run(['docker', 'inspect', '--format', '{{json .HostConfig.PortBindings}}', uid],
                                 capture_output=True, check=True, text=True).stdout
            for key, values in (json.loads(raw or 'null') or {}).items():
                number, _, proto = key.partition('/')
                for value in values or []:
                    bound = str(value.get('HostPort') or '')
                    if (proto or 'tcp') == protocol and bound.isdigit() and int(bound) in numbers \
                            and hosts_overlap(host, value.get('HostIp') or ''):
                        if uid in foreign:
                            return False
                        occupied_by_self = True
        if occupied_by_self:
            continue  # порт держит свой контейнер: сокетом его не проверить
        # Диапазон (ручная правка override): проверяем сокетом, только если он короткий.
        # Без адреса Docker публикует и 0.0.0.0, и [::]: процесс, занявший порт
        # только на IPv6, иначе прошёл бы проверку и сорвал запуск.
        targets = [(host, socket.AF_INET6 if ':' in host else socket.AF_INET)] if host \
            else [('0.0.0.0', socket.AF_INET), ('::', socket.AF_INET6)]
        for number in numbers if len(numbers) <= 64 else ():
            for address, family in targets:
                try: probe = socket.socket(family, socket.SOCK_DGRAM if protocol == 'udp' else socket.SOCK_STREAM)
                except OSError: continue  # IPv6 в ядре выключен — Docker его тоже не публикует
                with probe:
                    if family == socket.AF_INET6: probe.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                    try: probe.bind((address, number))
                    except OSError as error:
                        # Адреса :: нет (IPv6 отключён в sysctl) — не повод считать порт занятым.
                        if family == socket.AF_INET6 and not host and error.errno == errno.EADDRNOTAVAIL: continue
                        return False
    return True


def rollback_overlay(root, service, ports, env=None):
    """Временный compose-файл с прежней публикацией и прежними портами из окружения (JSON — подмножество YAML)."""
    entries = [{'target': target, 'published': port, 'protocol': protocol} | ({'host_ip': host} if host else {})
               for host, port, target, protocol in sorted(ports)]
    path = root / 'update' / f'port-rollback-{service}.yml'
    body = f'services:\n  {service}:\n    ports: !override {json.dumps(entries)}\n'
    if env:
        body += f'    environment: {json.dumps(env)}\n'
    temporary = path.with_name(path.name + '.' + uuid.uuid4().hex + '.tmp')
    with open(temporary, 'x') as stream:
        stream.write(body)
    os.replace(temporary, path)
    return path


def apply_port_service(root, current, service):
    if service in SERVICES and not enabled(current, service):
        # Выключенный модуль не трогаем: явное имя в `compose up` включило бы
        # его профиль. Новая публикация применится при включении.
        return {'state': 'inactive'}
    want = desired_service(current, service)
    if want is None:
        return {'state': 'inactive'}
    have = actual_service(current, service)
    if have is not None and have['running'] and have['ports'] == want['ports'] and have['env'] == want['env']:
        return {'state': 'unchanged', 'ports': sorted(map(list, want['ports']))}
    own = compose(current, ['ps', '--all', '-q', service], capture=True).stdout.split()
    own = [x.decode() if isinstance(x, bytes) else x for x in own]
    previous = have['ports'] if have else set()
    bound = {(host, port, proto) for host, port, _, proto in previous}
    added = {item for item in want['ports'] if (item[0], item[1], item[3]) not in bound}
    if not ports_free(added, own):
        # Без контейнера прежней публикации нет, и вернуть боту нечего.
        return {'state': 'port_unavailable', 'ports': sorted(map(list, previous))} | ({'want': sorted(map(list, want['ports']))} if have else {})
    result = compose(current, ['up', '-d', '--no-deps', service], capture=True)
    after = actual_service(current, service) if result.returncode == 0 else None
    if after is not None and after['running'] and after['ports'] == want['ports'] and after['env'] == want['env']:
        return {'state': 'applied', 'ports': sorted(map(list, after['ports']))}
    # Не поднялся с новой публикацией — возвращаем прежнюю публикацию и прежние
    # порты окружения (IPsec), пока бот не задаст другие.
    if have is not None and have['running']:
        overlay = rollback_overlay(root, service, previous, have['env'])
        try:
            back = compose(current, ['up', '-d', '--no-deps', service], capture=True, extra_files=(overlay,))
        finally:
            overlay.unlink(missing_ok=True)
        # Успех Compose — ещё не работающий контейнер: сверяем, как и после up.
        restored = actual_service(current, service) if back.returncode == 0 else None
        if restored is not None and restored['running'] and restored['ports'] == previous and restored['env'] == have['env']:
            return {'state': 'rolled_back', 'ports': sorted(map(list, previous)), 'want': sorted(map(list, want['ports']))}
    return {'state': 'failed', 'ports': sorted(map(list, previous))}


# Read-only comparison of the stock manual DNAT profile and current Docker
# bindings. No credentials, host addresses or rule text go into bot status.
# Keep the retired .26 target only to report leftover administrator DNAT.
DNAT_TARGETS = {'ng': 2, 'wg': 4, 'ad': 5, 'ss': 6, 'up': 10, 'wg1': 14, 'dnstt': 16,
                'hy': 17, 'tt': 18, 'ovpn': 19, 'telemt': 20, 'ipsec': 21, 'mieru': 23, 'tuic': 24,
                'shadowtls': 25, 'snolc': 26, 'masque': 27, 'turn': 28}


def ovpn_stream(root):
    # После смены транспорта в боте OVPNPROTO у контейнера может быть старым.
    # Разбираем только стандартные блоки, которые пишет ovpnUpstreamBlock.
    try:
        fd = os.open(root / 'config/upstream.conf', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as stream:
            if not stat.S_ISREG(os.fstat(fd).st_mode): return set()
            text = stream.read(1024 * 1024 + 1)
    except OSError:
        return set()
    if len(text) > 1024 * 1024: return set()
    parts = re.split(r'(?m)^[ \t]*#ovpn-port[ \t]*\r?$', text.decode(errors='replace'))
    if len(parts) != 3: return set()
    server = r'server\s*\{\s*listen\s+([0-9]{1,5})\s+(udp\s+)?reuseport;\s*proxy_pass\s+openvpn;\s*\}'
    if re.sub(server, '', parts[1]).strip(): return set()
    listeners = {(int(port), 'udp' if udp else 'tcp') for port, udp in re.findall(server, parts[1])}
    if any(not 1 <= port <= 65535 for port, _ in listeners): return set()
    return listeners


def dnat_rules(chain, targets):
    rules = {name: set() for name in DNAT_TARGETS}
    unknown = set()
    for entry in chain:
        expr = entry.get('rule', {}).get('expr', [])
        dest = next((x['dnat'] for x in expr if 'dnat' in x), {})
        name = targets.get(str(dest.get('addr')))
        if not name: continue
        host, port, proto = '', None, None
        for part in expr:
            match = part.get('match', {})
            field = match.get('left', {}).get('payload', {})
            value = match.get('right') if match.get('op') == '==' else None
            if field.get('field') == 'dport':
                port, proto = value, field.get('protocol')
            if field.get('field') == 'daddr' and field.get('protocol') == 'ip':
                host = value
        if not (isinstance(host, str) and isinstance(port, int) and isinstance(dest.get('port'), int)
                and proto in ('tcp', 'udp')):
            unknown.add(name)
            continue
        rules[name].add((host, port, proto, dest['port']))
    return rules, unknown


def dnat_differences(chain, running, env=None, listeners=()):
    env = env or {}
    targets = {f'10.10.0.{octet}': name for name, octet in DNAT_TARGETS.items()}
    rules, unknown = dnat_rules(chain, targets)
    # Два штатных пути OpenVPN: прямо на ovpn:1194 или через слушатель
    # nginx stream. Профиль держит обе записи TCP/UDP на порту up, даже
    # если сейчас слушает один транспорт. Проверяем каждый активный.
    if 'ovpn' in running and 'up' in running and '10.10.0.10' in running['up'][0]:
        for host, port, proto, inner in rules['up'].copy():
            if (inner, proto) not in listeners: continue
            rules['ovpn'].add((host, port, proto, 1194))
            if not any(p[2:] == (inner, proto) for p in running['up'][1]):
                rules['up'].discard((host, port, proto, inner))
            other = 'udp' if proto == 'tcp' else 'tcp'
            if (inner, other) not in listeners and not any(p[2:] == (inner, other) for p in running['up'][1]):
                rules['up'].discard((host, port, other, inner))

    rows = []
    for address, name in targets.items():
        addresses, ports = running.get(name, ([], set()))
        if name == 'snolc':
            ports = ()  # Даже старый контейнер не основание требовать новый проброс.
        elif name in running and address not in addresses:
            unknown.add(name)
        elif name == 'ipsec' and name in running:
            # charon принимает IKE и NAT-T порт-в-порт без публикации Docker.
            ports = set(ports)
            for key, default in (('IPSECIKEPORT', '500'), ('IPSECNATTPORT', '4500')):
                value = env.get(key) or default
                if not re.fullmatch('[0-9]{1,5}', value) or not 1 <= int(value) <= 65535:
                    unknown.add(name)
                elif not any(p[2:] == (int(value), 'udp') for p in ports):
                    ports.add(('', value, int(value), 'udp'))
        elif name == 'ovpn' and name in running and not ports:
            if listeners:
                ports = {('', env.get('OVPNPORT') or str(port), 1194, proto) for port, proto in listeners}
            else:
                unknown.add(name)
        # Произвольные диапазоны и селекторы требуют ручной проверки только
        # этой службы. Не объявляем её правила лишними из-за неполной сверки.
        if name in unknown or any(not re.fullmatch('[0-9]{1,5}', str(port)) or not 1 <= int(port) <= 65535
                                  for _, port, _, _ in ports):
            rows.append([name, 'unknown', 0, ''])
            continue
        actual = rules[name]
        expected = {(host, int(port), proto, inner) for host, port, inner, proto in ports if ':' not in host}
        missing = set()
        matched = set()
        for host, port, proto, inner in expected:
            candidates = {r for r in actual if r[1:] == (port, proto, inner)}
            if host not in ('', '0.0.0.0'):
                if any(not r[0] for r in candidates):
                    unknown.add(name)
                    break
                candidates = {r for r in candidates if r[0] == host}
            matched.update(candidates)
            if not candidates: missing.add((port, proto))
        if name in unknown:
            rows.append([name, 'unknown', 0, ''])
            continue
        for port, proto in sorted(missing): rows.append([name, 'missing', port, proto])
        extra = actual - matched
        if extra and name == 'up' and 'ovpn' in running and not listeners:
            # Неизвестная конфигурация stream: возможны ручные входы OpenVPN.
            rows.append([name, 'unknown', 0, ''])
            continue
        for port, proto in sorted({r[1:3] for r in extra}): rows.append([name, 'extra', port, proto])
    return rows


def firewall_report(root, force=False):
    path = root / 'config/port-apply.firewall.json'
    try:
        if not force and not path.is_symlink() and path.is_file() and 0 <= time.time() - path.stat().st_mtime < 60:
            return
        def read(*args):
            return subprocess.run(args, capture_output=True, check=True, text=True, timeout=8).stdout
        chain = json.loads(read('nft', '-j', '-n', 'list', 'chain', 'ip', 'dockernat', 'prerouting'))['nftables']
        ids = read('docker', 'ps', '-q', '--filter', 'label=com.docker.compose.project.working_dir=' + str(root)).split()
        if not ids: raise ValueError
        # Из окружения нужны только три поля портов работающих служб.
        fmt = ('[{{json (index .Config.Labels "com.docker.compose.service")}},'
               '[{{range .NetworkSettings.Networks}}{{json .IPAddress}},{{end}}null],'
               '{{json .HostConfig.PortBindings}},[{{range .Config.Env}}{{$p := split . "="}}'
               '{{if or (eq (index $p 0) "IPSECIKEPORT") (eq (index $p 0) "IPSECNATTPORT") '
               '(eq (index $p 0) "OVPNPORT")}}{{json .}},{{end}}{{end}}null]]')
        running, env = {}, {}
        for line in read('docker', 'inspect', '--format', fmt, *ids).splitlines():
            name, addresses, bindings, values = json.loads(line)
            if name not in DNAT_TARGETS: continue
            if name in running: raise ValueError
            running[name] = addresses, inspect_bindings(bindings)
            for item in values:
                if not item: continue
                key, _, value = item.partition('=')
                if (name == 'ovpn' and key == 'OVPNPORT') or (name == 'ipsec' and key in PORT_ENV['ipsec']):
                    env[key] = value
        listeners = ovpn_stream(root) if 'ovpn' in running and 'up' in running else ()
        report = {'state': 'manual', 'rows': dnat_differences(chain, running, env, listeners)}
    except (OSError, subprocess.SubprocessError, ValueError, TypeError, KeyError, AttributeError):
        report = {'state': 'unknown'}
    write_status(path, report | {'at': int(time.time())})


def apply_ports(root):
    # Пульс для бота: цикл жив, ждать итога смены порта имеет смысл. Проход
    # идёт не реже раза в 10 с; mtime меняется без перезаписи содержимого.
    status_path = root / PORT_STATUS
    if status_path.is_file() and not status_path.is_symlink(): os.utime(status_path, follow_symlinks=False)
    else: write_status(status_path, {})
    request_path = root / PORT_REQUEST
    if not request_path.exists():
        firewall_report(root)
        return
    try:
        request = json.loads(request_path.read_text())
        rid = request['id']
        services = [s for s in request['services'] if s in PORT_SERVICES]
        if not isinstance(rid, str) or not re.fullmatch(r'[0-9a-f]{16,64}', rid) or not isinstance(request['services'], list):
            raise ValueError
    except (OSError, ValueError, KeyError, TypeError):
        return
    try: previous = json.loads(status_path.read_text()) if status_path.exists() else {}
    except (OSError, ValueError): previous = {}
    if previous.get('request') == rid:
        firewall_report(root)
        return
    current = settings(root)
    results = {}
    for service in dict.fromkeys(services):
        try: results[service] = apply_port_service(root, current, service)
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
            results[service] = {'state': 'failed'}
    write_status(status_path, {'request': rid, 'results': results, 'at': int(time.time())})
    firewall_report(root, force=True)


def write_status(path, value):
    # Каталог config/ доступен на запись контейнеру php: постоянное имя *.tmp
    # позволило бы подложить символическую ссылку, и root хоста записал бы по
    # ней. Новое случайное имя, без перехода по ссылкам; rename заменяет саму
    # ссылку на месте статуса, а не её цель.
    temporary = path.with_name(f'.{path.name}.{uuid.uuid4().hex}.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except BaseException:
        try: os.unlink(temporary)
        except OSError: pass
        raise


def filter_ipsec(text, ikev2=True, l2tp=True):
    """Remove only disabled connection blocks; keep the original persistent file intact."""
    tokens = list(re.finditer(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|#[^\n]*|[{}]|[^\s{}"\'#]+', text))
    depth = 0
    connections_depth = None
    remove = []
    i = 0
    while i < len(tokens):
        word = tokens[i].group()
        if word.startswith(("#", '"', "'")):
            i += 1
            continue
        if word == "connections" and i + 1 < len(tokens) and tokens[i + 1].group() == "{":
            connections_depth = depth + 1
        blocked = (word == "ikev2" and not ikev2) or (word == "l2tp" and not l2tp)
        if blocked and depth == connections_depth and i + 1 < len(tokens) and tokens[i + 1].group() == "{":
            end, level = i + 2, 1
            while end < len(tokens) and level:
                if tokens[end].group() == "{": level += 1
                elif tokens[end].group() == "}": level -= 1
                end += 1
            if level:
                raise ValueError("invalid swanctl block")
            remove.append((tokens[i].start(), tokens[end - 1].end()))
            i = end
            continue
        if word == "{": depth += 1
        elif word == "}":
            if depth == connections_depth: connections_depth = None
            depth -= 1
        i += 1
    if depth != 0:
        raise ValueError("unbalanced swanctl configuration")
    for start, end in reversed(remove):
        text = text[:start] + text[end:]
    return text


def main():
    command = sys.argv[1]
    if command == "ipsec-filter":
        text = filter_ipsec(Path(sys.argv[2]).read_text(), os.environ.get("IPSEC_IKEV2_ENABLED", "1") == "1",
                            os.environ.get("IPSEC_L2TP_ENABLED", "1") == "1")
        Path(sys.argv[3]).write_text(text)
        return 0
    root = Path.cwd()
    if command == "apply":
        if len(sys.argv) == 5 and sys.argv[2] == '--watch':
            return watch_apply(root, int(sys.argv[3]), sys.argv[4])
        apply(root)
        return 0
    if command == "fresh-minimal":
        print("protocol modules: TeleMT only" if fresh_minimal(root) else "protocol modules: settings kept")
        return 0
    if command == "compose":
        if sys.argv[2:3] == ["up"]:
            migrate_systemd_stop(root)
            sync_certificates(root, settings(root))
            ensure_self_certificate(root)
            prepare_upstream(root)
            for filename in ('nginx.conf', 'nginx_default.conf'):
                prepare_upstream(root, filename)
            prepare_xray(root)
        return compose(settings(root), sys.argv[2:]).returncode
    raise ValueError("unknown operation")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        sys.exit(main())
    except Exception:
        # Compose stderr may contain interpolated credentials. Keep it out of bot logs.
        print("protocol modules: operation failed; settings and saved credentials retained", file=sys.stderr)
        sys.exit(1)
