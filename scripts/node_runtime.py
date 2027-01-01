#!/usr/bin/env python3
"""Host operations for the minimal node. No caller-supplied commands or paths."""
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import ssl
import ipaddress
import re
import shutil
import subprocess
import sys
import time
import uuid
from email.utils import parsedate_to_datetime

import node_config as config
import node_state as state
import node_xray
import node_cover
import node_wg
import node_awg
import node_warp
import node_policy
import node_counters


CONTAINER = 'vpnbot-node-xray'
COVER_CONTAINER = 'vpnbot-node-cover'
AWG_CONTAINER = 'vpnbot-node-amnezia'
WARP_CONTAINER = 'vpnbot-node-warp'
# AdGuard Home ran on nodes before 23.11.2026; its leftovers are removed on the next apply.
LEGACY_DNS_CONTAINER = 'vpnbot-node-adguard'
LEGACY_DNS_NETWORKS = ('vpnbot-node-adguard-node', 'vpnbot-node-adguard-warp')
LABEL = 'org.vpnbot.managed-node'


HOST_PROGRAMS = {'docker', 'sysctl', 'systemctl', 'nft', 'ip', 'ss', 'sshd',
                 'useradd', 'usermod', 'openssl', 'certbot', 'ssh-keygen', 'visudo'}


def brutal_available(path=Path('/proc/sys/net/ipv4/tcp_available_congestion_control')):
    try:
        return 'brutal' in path.read_text().split()
    except OSError:
        return None


def host_program(value):
    # Never expose a command line, a path or an unknown executable name.
    return value if isinstance(value, str) and value in HOST_PROGRAMS else 'системная команда'


def short_id():
    # Цифры с одной «e» (0e123456…) YAML читает как число: профиль Mihomo
    # с таким short-id не запускается. Такие значения не выдаём.
    while True:
        value = os.urandom(8).hex()
        if not re.fullmatch(r'[0-9]+(?:e[0-9]+)?', value):
            return value


def encryption_consistent(value):
    # Половины разных пар (повреждённое или собранное вручную состояние)
    # проходили проверку длины; такую пару генерируем заново (аудит 07.12.2026, E03).
    try:
        node_xray.encryption_identity(value)
        return True
    except ValueError:
        return False


class HostOperationError(RuntimeError):
    """Only allowlisted metadata survives a failed subprocess."""
    def __init__(self, program, returncode, stderr=b''):
        super().__init__('node host operation failed')
        self.program = host_program(program)
        self.returncode = returncode if type(returncode) is int else None
        self.category = 'command_failed'
        lowered = stderr.lower()
        for category, markers in (
                ('disk_full', (b'no space left on device',)),
                ('permission', (b'permission denied', b'operation not permitted')),
                ('timeout', (b'timed out', b'timeout', b'deadline exceeded')),
                ('dns', (b'could not resolve', b'no such host', b'temporary failure in name resolution')),
                ('tls', (b'certificate verify failed', b'certificate signed by unknown authority', b'tls handshake')),
                ('port_busy', (b'address already in use', b'could not bind'))):
            if any(marker in lowered for marker in markers):
                self.category = category
                break
        if self.category == 'command_failed' and program == 'sysctl' and b'cannot stat' in lowered:
            self.category = 'missing_sysctl'
        if self.category == 'command_failed' and program == 'docker' \
                and any(marker in lowered for marker in (b'unauthorized', b'authentication required', b'pull access denied')):
            self.category = 'registry_auth'
        if self.category == 'command_failed' and program == 'certbot' \
                and any(marker in lowered for marker in (b'challenge failed', b'failed to authenticate', b'some challenges have failed')):
            self.category = 'acme_validation'


def command(args, *, data=None, timeout=30, required=True):
    result = subprocess.run(list(map(str, args)), input=data, capture_output=True, timeout=timeout,
                            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'GODEBUG': 'multipathtcp=0'})
    if required and result.returncode:
        # Commands may mention credentials, certificates or private URLs.
        raise HostOperationError(str(args[0]), result.returncode, result.stderr)
    return result


class Runtime:
    def __init__(self, store, host, guard=Path('/etc/vpnbot-node/guard.nft')):
        self.store, self.host, self.guard = store, config.deployment(host), Path(guard)

    def routed_host(self):
        """Deployment plus the WAN segment: its on-link networks and gateways.

        Public neighbours and the provider's router are a local network of the
        node; VPN clients must not reach them through the core's UID."""
        networks = set()
        for version in (4, 6):
            result = command(['ip', '-j', '-'+str(version), 'route', 'show', 'dev', self.host['interface']], required=False)
            if result.returncode and self.host['public'+str(version)]:
                # An empty answer would silently drop the neighbours and the gateway from
                # both the Xray and the nft blocks: keep the previous policy instead.
                raise ValueError('route snapshot unavailable')
            for route in (json.loads(result.stdout or b'[]') if not result.returncode else []):
                gateway, target = route.get('gateway'), route.get('dst', '')
                if gateway:
                    networks.add(ipaddress.ip_network(gateway))
                elif target != 'default':
                    networks.add(ipaddress.ip_network(target, strict=False))
            # Secondary addresses may belong to a different interface. Even a
            # WARP exit must never route clients back to these local endpoints.
            result = command(['ip', '-j', '-'+str(version), 'address', 'show'], required=False)
            if result.returncode and self.host['public'+str(version)]:
                raise ValueError('address snapshot unavailable')
            for link in (json.loads(result.stdout or b'[]') if not result.returncode else []):
                for address in link.get('addr_info', []):
                    if address['local'] != self.host['public'+str(version)]:
                        networks.add(ipaddress.ip_network(address['local']))
        # A very short prefix would be a misconfiguration, not a local segment.
        keep = [str(net) for net in networks if net.is_global and net.prefixlen >= (16 if net.version == 4 else 32)]
        return self.host | {'onlink': sorted(keep)}

    def tls_probe(self):
        """Probe only the committed target; never accept an arbitrary URL/IP."""
        value = self.store.load()
        options = value['options']
        own = bool(options.get('cover')) or options['transport'] != 'reality'
        name = options['domain'] if own else options['mask']
        config.hostname(name)
        family = options['family']
        if own:
            # Probe the ordinary, unauthenticated TLS path. REALITY itself
            # supplies any configured PROXY header to the loopback cover.
            address, port = ('127.0.0.1' if self.host['public4'] else '::1'), 8443
        else:
            answers = {entry[4][0] for entry in socket.getaddrinfo(name, 443, type=socket.SOCK_STREAM)}
            # The same local segment as ordinary traffic: public neighbours and the gateway are not a mask.
            denied = [ipaddress.ip_network(net) for net in config.PRIVATE4 + config.PRIVATE6 + self.routed_host()['onlink']]
            for address in answers:
                config.public_ip(address)
                ip = ipaddress.ip_address(address)
                if address in (self.host['public4'], self.host['public6']) or any(ip in net for net in denied):
                    raise ValueError('TLS probe target is not public')
            eligible = sorted(address for address in answers if ipaddress.ip_address(address).version == family)
            if not eligible:
                raise ValueError('TLS probe address family unavailable')
            address, port = eligible[0], 443
        result = self.probe_tls(address, port, name, None if own else self.host['public'+str(family)])
        return result | {'name': name, 'own': own, 'transport': options['transport'], 'time': int(time.time())}

    @staticmethod
    def probe_tls(address, port, name, source=None):
        context = ssl.create_default_context()
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_alpn_protocols(['h2', 'http/1.1'])
        incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        session = context.wrap_bio(incoming, outgoing, server_hostname=name)
        pending, total, records = b'', 0, []
        deadline = time.monotonic()+8
        # Connect to the validated literal: DNS is never resolved a second time.
        with socket.create_connection((address, port), timeout=4, source_address=(source, 0) if source else None) as connection:
            while True:
                try:
                    session.do_handshake()
                    remaining = deadline-time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError('TLS probe timed out')
                    connection.settimeout(remaining)
                    # TLS 1.3 can finish locally with Client Finished still
                    # buffered in the BIO. Deliver it before closing the socket.
                    connection.sendall(outgoing.read())
                    return {'tls': session.version(), 'alpn': session.selected_alpn_protocol() or '',
                            'record': records[0] if records else 0,
                            'second_record': records[1] if len(records) > 1 else 0}
                except ssl.SSLWantReadError:
                    remaining = deadline-time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError('TLS probe timed out')
                    connection.settimeout(remaining)
                    connection.sendall(outgoing.read())
                    data = connection.recv(16384)
                    total += len(data)
                    if not data or total > 65536:
                        raise ValueError('TLS probe response exceeds bounds')
                    pending += data
                    while len(pending) >= 5:
                        size = int.from_bytes(pending[3:5], 'big')
                        if size > 18432:
                            raise ValueError('TLS record exceeds bounds')
                        if len(pending) < size+5:
                            break
                        if pending[0] == 23 and len(records) < 2:
                            records.append(size)
                        pending = pending[size+5:]
                    incoming.write(data)

    def identity(self, image):
        result = self.core_command(image, 'origin', 'x25519')
        fields = {key.strip().lower().replace(' ', ''): value.strip() for key, value in
                  (line.split(':', 1) for line in result.stdout.decode().splitlines() if ':' in line)}
        return config.identity(dict(uuid=str(uuid.uuid4()), private=fields.get('privatekey'),
            public=fields.get('password(publickey)') or fields.get('password') or fields.get('publickey'),
            short_id=short_id(), path=os.urandom(16).hex()))

    def core_command(self, image, core, action):
        if action not in ('x25519', 'mldsa65', 'vlessenc', 'version'):
            raise ValueError('unsupported core operation')
        return command(['docker', 'run', '--rm', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
                        '--security-opt', 'no-new-privileges', '--user', '65534:65534',
                        '--memory', '128m', '--pids-limit', '64', '--env', 'GODEBUG=multipathtcp=0',
                        '--entrypoint', config.CORES[core], image, action])

    def ensure_keys(self, value, rotate=None):
        options, keys = value['options'], value['identity']
        advanced = node_xray.settings(options.get('xray', {}), options['core'], options['transport'])
        enabled = {'encryption': advanced['encryption']['auth'] != 'off', 'mldsa': advanced['reality']['mldsa'],
                   'wireguard': options.get('wireguard', {}).get('enabled'), 'amnezia': options.get('amnezia', {}).get('enabled')}
        if options.get('warp_mode', 'off') != 'off' and 'warp_uuid' not in keys:
            keys['warp_uuid'] = str(uuid.uuid4())
        if rotate in enabled and not enabled[rotate]:
            raise ValueError('rotation target is disabled')
        if options.get('wireguard', {}).get('enabled') and (rotate == 'wireguard' or 'wireguard' not in keys):
            keys['wireguard'] = node_wg.generate(lambda: self.identity(value['images']['xr']))
        if options.get('amnezia', {}).get('enabled') and (rotate == 'amnezia' or 'amnezia' not in keys):
            keys['amnezia'] = node_awg.generate(lambda: self.identity(value['images']['xr']))
        advanced = node_xray.settings(options.get('xray', {}), options['core'], options['transport'])
        auth = advanced['encryption']['auth']
        if auth != 'off' and (rotate == 'encryption' or keys.get('encryption', {}).get('auth') != auth
                              or not encryption_consistent(keys.get('encryption'))):
            output = self.core_command(value['images']['xr'], options['core'], 'vlessenc').stdout.decode()
            keys['encryption'] = node_xray.parse_encryption_output(output, auth)
        if advanced['reality']['mldsa'] and (rotate == 'mldsa' or 'mldsa' not in keys):
            output = self.core_command(value['images']['xr'], options['core'], 'mldsa65').stdout.decode()
            fields = {key.lower(): item for key, item in re.findall(r'^(Seed|Verify):\s*(\S+)', output, re.M | re.I)}
            keys['mldsa'] = node_xray.mldsa_identity(fields)
        if rotate == 'reality':
            generated = self.identity(value['images']['xr'])
            for field in ('private', 'public', 'short_id'):
                keys[field] = generated[field]
        if options.get('cover') and 'cover_auth' not in keys:
            # Only the hash survives. No password in argv, state, logs or RPC.
            password = base64.urlsafe_b64encode(os.urandom(48))+b'\n'
            keys['cover_auth'] = node_cover.password_hash(command(['openssl', 'passwd', '-6', '-stdin'], data=password).stdout.decode().strip())

    def ensure_external_keys(self, value):
        keys=value['identity']
        old=keys.get('external',{})
        peers=[peer for peer in config.peers(value['peers']) if peer.get('channel','vless') != 'vless']
        retained={peer['id']:old[peer['id']] for peer in peers if peer['id'] in old and old[peer['id']]['channel']==peer['channel']}
        used={entry['slot'] for entry in retained.values()}
        for peer in peers:
            if peer['id'] in retained: continue
            slot=next(n for n in range(1,33) if n not in used)
            used.add(slot)
            pair=self.identity(value['images']['xr'])
            retained[peer['id']]={'slot':slot,'channel':peer['channel'],
                **{name:base64.b64encode(base64.urlsafe_b64decode(pair[name]+'=')).decode() for name in ('private','public')},
                'psk':base64.b64encode(os.urandom(32)).decode()}
        if retained: keys['external']=config.node_wg.external(retained)
        else: keys.pop('external',None)

    def ensure_images(self, value):
        needed = []
        if value['options'].get('cover'):
            needed.append('ng')
        if value['options'].get('warp_mode', 'off') != 'off':
            needed.append('wg')
        missing = [name for name in needed if name not in value['images']]
        if missing:
            from node_upgrade import matching_bundle
            path = self.store.root/'release.json'
            bundle = matching_bundle(self.store, value['images'])
            if bundle is None and not path.exists():
                from image_bundle import fetch
                fetch('latest', path)
                bundle = matching_bundle(self.store, value['images'])
            if bundle is None:
                raise ValueError('no matching image bundle for the node generation')
            value['images'].update({name: bundle['images'][name] for name in missing})
        for image in value['images'].values():
            self.pull(image)

    def warp_register(self, value, account, key=None):
        node_warp.register(value['options']['warp_mode'], value['images']['wg'], self.store.root, account, key, command)

    def prune_warp_accounts(self):
        """Remove WARP accounts no kept generation names: current, previous (manual rollback) and a pending change."""
        try:
            pending = self.store.pending()
            generations = {self.store.current(), self.store.read('previous.json')} | ({pending['before'], pending['after']} if pending else set())
            keep = {self.store.load(generation)['identity'].get('warp_account') for generation in generations if generation}
            directory = self.store.root/'warp'/'accounts'
            state.trusted(directory)
            if not directory.is_dir():
                return
            for path in directory.iterdir():
                if path.name not in keep and re.fullmatch(r'[a-f0-9]{16}', path.name) and path.is_dir() and not path.is_symlink():
                    shutil.rmtree(path)
        except (OSError, ValueError, KeyError):
            pass

    def prune_images(self):
        """Keep only the VPNBot images of the current generation and of a pending change.

        Every update pulled new xr/ng images and a new bundle manifest image,
        and none were removed (gigabytes on a node). Automatic recovery uses
        only the pending change's "before" generation, kept here until
        confirmation. The manual rollback button pulls missing images before it
        stops anything. A node host runs no other VPNBot installation (setup
        refuses foreign containers and Docker firewall management), so every
        other ghcr.io/axiomshiftbit/vpnbot-* image is unused. Docker refuses to remove
        an image used by a container; any doubt or error keeps the images.
        """
        removed = 0
        try:
            pending = self.store.pending()
            generations = {self.store.current()} | ({pending['before'], pending['after']} if pending else set())
            keep = {image for generation in generations for image in self.store.load(generation)['images'].values()}
            listed = command(['docker', 'image', 'ls', '--digests', '--format', '{{.Repository}}@{{.Digest}}'],
                             timeout=20, required=False)
            if listed.returncode:
                return 0
            for ref in sorted(set(listed.stdout.decode().split())):
                if ref not in keep and re.fullmatch(r'ghcr\.io/axiomshiftbit/vpnbot-[a-z0-9]+@sha256:[a-f0-9]{64}', ref):
                    removed += command(['docker', 'image', 'rm', ref], timeout=60, required=False).returncode == 0
        except (OSError, ValueError, KeyError, subprocess.SubprocessError):
            pass
        return removed

    def pull(self, image):
        # The image passed here has already been validated by snapshot().
        # A digest is immutable. Existing installations must remain manageable
        # when the registry is unavailable, including backup/rollback operations.
        if command(['docker', 'image', 'inspect', image], required=False).returncode:
            command(['docker', 'pull', image], timeout=300)

    def container(self, name=CONTAINER, strict=False):
        """strict: only Docker's answer that the container is missing counts as missing."""
        if name not in (CONTAINER, COVER_CONTAINER, AWG_CONTAINER, WARP_CONTAINER, LEGACY_DNS_CONTAINER):
            raise ValueError('unsupported container')
        result = command(['docker', 'inspect', '--format', '{{json .}}', name], required=False)
        if result.returncode:
            # An unreachable daemon is not a stopped node: its processes may still run.
            if strict and not re.search(rb'no such (?:object|container)', result.stderr.lower()):
                raise HostOperationError('docker', result.returncode, result.stderr)
            return None
        info = json.loads(result.stdout)
        if info.get('Config', {}).get('Labels', {}).get(LABEL) != '1':
            raise RuntimeError('container name belongs to another installation')
        return info

    def peer_counters(self, target=None, sequence=0, *, snapshot=None):
        if snapshot is not None and snapshot[0] == self.store.current():
            value = snapshot[1]
        else:
            value = self.store.load()
        self.node_traffic = None
        main = None

        def read(warp=False):
            nonlocal main
            if not warp and main is not None:
                return main
            # Bind API reads to the same container and confirmed generation.
            info = self.container(WARP_CONTAINER) if warp else self.container()
            if not info or not info['State']['Running']:
                raise RuntimeError('node core unavailable')
            if warp:
                directory = self.store.path(self.store.current())/'runtime/warp'
                mounts = [m for m in info['Mounts'] if m.get('Destination') == '/node']
                if len(mounts) != 1 or mounts[0].get('Source') != str(directory) or mounts[0].get('RW') is not False:
                    raise RuntimeError('WARP core generation changed')
            elif not self.current_mount(info):
                raise RuntimeError('node core generation changed')
            container = info['Id']
            core = config.CORES[value['options']['core']]
            result = command(['docker', 'exec', container, core, 'api', 'statsquery',
                              '--server=unix://' + node_counters.SOCKET, '--timeout=3'], timeout=5)
            sample = container + ':' + info['State']['StartedAt'], json.loads(result.stdout)
            if not warp:
                main = sample
            return sample

        peers = node_counters.sample(self.store, value['peers'], read, target, sequence)
        if target is None:
            try:
                self.node_traffic = node_counters.traffic(self.store, read(),
                    read(True) if value['options'].get('warp_mode', 'off') != 'off' else None, int(time.time()))
            except (ValueError, KeyError, TypeError, RuntimeError, OSError, subprocess.SubprocessError):
                pass  # Old binaries must still report external peer counters.
        return peers

    def stop(self):
        # Check ownership of every name before removing any container.
        existing = [name for name in (CONTAINER, COVER_CONTAINER, AWG_CONTAINER, WARP_CONTAINER, LEGACY_DNS_CONTAINER) if self.container(name, strict=True) is not None]
        for name in existing:
            command(['docker', 'rm', '-f', name])
        self.remove_legacy_dns_filter()

    def remove_legacy_dns_filter(self):
        """AdGuard Home was removed from nodes: drop its node-owned bridges and data once."""
        listing = command(['docker', 'network', 'ls', '--format', '{{.Name}}'], required=False)
        names = listing.stdout.decode().splitlines() if not listing.returncode else []
        for name in LEGACY_DNS_NETWORKS:
            if name in names:
                command(['docker', 'network', 'rm', name], required=False)
        legacy = self.store.root/'adguard'
        if legacy.is_dir() and not legacy.is_symlink():
            shutil.rmtree(legacy)

    def write_runtime(self, directory, files):
        state.trusted(directory)
        directory.mkdir(mode=0o750, parents=True, exist_ok=True)
        os.chown(directory, 0, self.host['gid'])
        os.chmod(directory, 0o750)
        for name, data in files.items():
            path = directory/name
            state.atomic(path, data, 0o640)
            os.chown(path, 0, self.host['gid'])

    def prepare(self, generation):
        value = self.store.load(generation)
        # Reject an unavailable bot-to-node address before any stop/apply.
        config.endpoint(value['options'], self.host)
        directory = self.store.path(generation)/'runtime/core'
        mode = value['options'].get('warp_mode', 'off')
        if mode == 'masque' and not node_warp.masque_supported(self.core_command(value['images']['xr'], value['options']['core'], 'version').stdout):
            raise ValueError('MASQUE WARP requires Xray 26.10.10 or newer')
        options = value['options']
        self.stage = 'warp'
        warp = node_warp.outbound(mode, value['images']['wg'], self.store.root, command, value['identity'].get('warp_account'),
                                  options.get('warp_port'), options.get('warp_http', 'h3')) if mode != 'off' else None
        self.stage = 'compile'
        routed = self.routed_host()
        self.prepared_host = hashlib.sha256(state.encode(routed)).hexdigest()
        body = config.core_config(value['options'], routed, value['identity'], value['peers'], warp)
        self.prepared_rules = config.firewall(value['options'], routed)
        strict = node_warp.isolate_resolver(body, value['identity']['warp_uuid']) if warp is not None else None
        # Both cores load the lists' geodata from their own /node directory.
        geodata = node_policy.compile_policy(body, strict, value)
        if self.standalone(options):
            if not any(out['tag'] == 'block' for out in body['outbounds']):
                body['outbounds'].append({'tag': 'block', 'protocol': 'blackhole'})
        node_policy.probe_routes(body, strict)
        node_counters.enable(body)
        if strict:
            node_counters.enable(strict)
            self.write_runtime(self.store.path(generation)/'runtime/warp', {'xray.json': state.encode(strict, state.CORE_CONFIG_BYTES)} | geodata)
        # The API lives exclusively inside the container's private tmpfs.
        # Keep the handler set stable when the first peer or torrent rule is added.
        if self.standalone(options):
            body['api']['services'].extend(['HandlerService', 'RoutingService'])
        files = {'xray.json': state.encode(body, state.CORE_CONFIG_BYTES)} | geodata
        self.prepared_digest = hashlib.sha256(files['xray.json']).hexdigest()
        certificates = {name: base64.b64decode(encoded, validate=True) for name, encoded in value['tls'].items()}
        if value['options'].get('cover'):
            cover = self.store.path(generation)/'runtime/cover'
            self.write_runtime(cover, certificates | {
                'nginx.conf': node_cover.nginx(value['options'], value['identity'], bool(self.host['public6'])).encode(),
                'htpasswd': ('admin:'+value['identity']['cover_auth']+'\n').encode()})
            self.write_runtime(cover/'site', {'index.html': b'<!doctype html><title>Restricted Content</title><p>Restricted Content</p>\n'})
            for name in [value['options']['domain'], *value['options'].get('domain_aliases', [])]:
                self.check_certificate(cover, name)
        elif config.needs_certificate(value['options']):
            files.update(certificates)
        self.write_runtime(directory, files)
        if value['options'].get('amnezia', {}).get('enabled'):
            self.write_runtime(self.store.path(generation)/'runtime/amnezia', {
                'carrier.conf': node_awg.server(value['options']['amnezia'], value['identity']['amnezia'], config.external_peers(value['identity'],value['peers'],'amnezia')).encode()})
        if config.needs_certificate(value['options']) and not value['options'].get('cover'):
            for name in [value['options']['domain'], *value['options'].get('domain_aliases', [])]:
                self.check_certificate(directory, name)
        return directory

    def check_certificate(self, directory, domain):
        certificate = directory/'fullchain.pem'
        key = directory/'privkey.pem'
        command(['openssl', 'x509', '-in', certificate, '-noout', '-checkend', '3600'])
        # x509 -checkhost prints a mismatch but can still exit successfully.
        # Verify enforces hostname, validity dates and server certificate usage.
        # Trust this supplied leaf here; public client trust is checked separately.
        command(['openssl', 'verify', '-partial_chain', '-trusted', certificate,
                 '-verify_hostname', domain, '-purpose', 'sslserver', certificate])
        public = command(['openssl', 'x509', '-in', certificate, '-pubkey', '-noout']).stdout
        expected = command(['openssl', 'pkey', '-pubin', '-outform', 'DER'], data=public).stdout
        actual = command(['openssl', 'pkey', '-in', key, '-pubout', '-outform', 'DER']).stdout
        if expected != actual:
            raise ValueError('certificate and private key do not match')

    def docker_arguments(self, generation, *, warp=False):
        value = self.store.load(generation)
        directory = self.store.path(generation)/'runtime/core'
        if warp:
            directory = self.store.path(generation)/'runtime/warp'
        # REALITY's target dialer uses the OS resolver. A host-local stub such
        # as 127.0.0.53 is deliberately unreachable by the core's UID guard.
        # Keep that guard intact and provide public resolvers of the chosen
        # egress family, matching core_config's built-in DNS.
        resolvers = ['1.1.1.1', '9.9.9.9'] if value['options']['family'] == 4 else ['2606:4700:4700::1111', '2620:fe::fe']
        return ['--network', 'host', '--user', f"{self.host['uid']}:{self.host['gid']}",
                *[arg for resolver in resolvers for arg in ('--dns', resolver)],
                '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                '--pids-limit', '128', '--memory', '384m', '--memory-swap', '384m',
                '--env', 'GODEBUG=multipathtcp=0', '--env', 'XRAY_LOCATION_ASSET=/node',
                '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=8m',
                '--mount', f'type=bind,src={directory},dst=/node,readonly',
                '--entrypoint', config.CORES[value['options']['core']], value['images']['xr']]

    def cover_arguments(self, generation):
        value = self.store.load(generation)
        directory = self.store.path(generation)/'runtime/cover'
        return ['--network', 'host', '--user', f"{self.host['cover_uid']}:{self.host['gid']}",
                '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                '--pids-limit', '64', '--memory', '640m', '--memory-swap', '640m',
                '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=32m',
                '--mount', f'type=bind,src={directory},dst=/node,readonly',
                # -e: the read-only image cannot open the compiled-in error log
                # before /node/nginx.conf is read; that printed an alert each start.
                '--entrypoint', '/usr/sbin/nginx', value['images']['ng'], '-e', 'stderr']

    def validate(self, generation):
        value = self.store.load(generation)
        smux = value['options'].get('xray', {}).get('smux', {})
        if smux.get('enabled') and smux.get('brutal', {}).get('enabled') and brutal_available() is False:
            self.stage = 'brutal'
            raise ValueError('TCP Brutal unavailable')
        if (value['options']['transport'] == 'reality' and value['options'].get('cover')
                and value['options'].get('xray', {}).get('reality', {}).get('mldsa') and not self.mldsa_fits(value['tls'])):
            self.stage = 'mldsa_cover'
            raise ValueError('cover certificate chain is too short for ML-DSA')
        # Every account uses a fixed-width UUID and the same link parameters.
        names = ['node'] + [peer['name'] for peer in value['peers'] if peer['enabled']]
        config.client_link(value['options'], self.host, value['identity'], remark=max(names, key=len))
        self.prepare(generation)
        # Manager.apply validates and then activates the same generation: prepare once.
        self.prepared = None
        self.stage = 'core_test'
        command(['docker', 'run', '--rm', *self.docker_arguments(generation), 'run', '-test', '-c', '/node/xray.json'], timeout=30)
        if self.store.load(generation)['options'].get('warp_mode', 'off') != 'off':
            command(['docker', 'run', '--rm', *self.docker_arguments(generation, warp=True), 'run', '-test', '-c', '/node/xray.json'], timeout=30)
        if self.store.load(generation)['options'].get('cover'):
            command(['docker', 'run', '--rm', *self.cover_arguments(generation), '-t', '-c', '/node/nginx.conf'])
        if self.store.load(generation)['options'].get('amnezia', {}).get('enabled'):
            command(['docker', 'run', '--rm', *self.amnezia_arguments(generation), '-n', '-c', '/node/carrier.conf'])
        self.stage = 'firewall'
        command(['nft', '-c', '-f', '-'], data=self.transaction(self.prepared_rules).encode())
        self.prepared = generation

    def probe_renewal(self, generation):
        """Test the candidate TLS path before stopping any live service."""
        value = self.store.load(generation)
        options = value['options']
        # Use the prepared listener, including the real transport, SNI and signature.
        # Only the isolated test server replies locally, with a fixed HTTP 403.
        path = self.store.path(generation)/'runtime/core/xray.json'
        inbound = state.decode(path.read_bytes(), state.CORE_CONFIG_BYTES)['inbounds'][0]
        inbound['listen'] = '127.0.0.1'
        client = config.client_outbound(options, self.host, value['identity'], 'client')
        client['settings'].update(address='127.0.0.1', port=8443)
        # Описание профиля для бота хранит прежний блок mux (его сверяют и старые
        # боты), а форк 26.12.23 с ним не запускается: проба отклонила бы сертификат.
        if client.pop('mux', None):
            client['settings']['multiplex'] = {'maxInnerConns': 8, 'xudpMaxInnerConns': 16, 'xudpProxyUDP443': 'allow'}
        probe = {
            'log': {'loglevel': 'none'},
            'inbounds': [inbound, {'tag': 'probe', 'listen': '127.0.0.1', 'port': 1080, 'protocol': 'socks'}],
            'outbounds': [{'tag': 'reply', 'protocol': 'blackhole', 'settings': {'response': {'type': 'http'}}}, client],
            'routing': {'rules': [{'type': 'field', 'inboundTag': ['probe'], 'outboundTag': 'client'}]},
        }
        # Share only a disposable loopback. Both processes expire even if the timer dies.
        flags = ['--rm', '--log-driver', 'none', '--read-only', '--cap-drop', 'ALL',
                 '--security-opt', 'no-new-privileges', '--pids-limit', '128', '--memory', '384m',
                 '--tmpfs', '/tmp:rw,nosuid,nodev,noexec,size=8m', '--entrypoint', '/usr/bin/timeout']
        network, cover = 'none', None
        directory = self.store.path(generation)/'runtime'
        try:
            if options.get('cover'):
                result = command(['docker', 'run', '-d', *flags, '--network', 'none',
                                  '--user', f"{self.host['cover_uid']}:{self.host['gid']}",
                                  '--mount', f'type=bind,src={directory}/cover,dst=/node,readonly',
                                  value['images']['ng'], '60', '/usr/sbin/nginx', '-e', 'stderr',
                                  '-c', '/node/nginx.conf', '-g', 'daemon off;'])
                cid = result.stdout.decode('ascii').strip()
                if not re.fullmatch('[a-f0-9]{64}', cid):
                    raise RuntimeError('invalid probe container')
                cover, network = cid, 'container:'+cid
            # Only stdin carries the temporary profile. No secrets in argv or Docker logs.
            check = """set -eu
umask 077
cat >/tmp/test.json
"$1" run -c /tmp/test.json &
for attempt in 1 2 3; do
    sleep 1
    code=$(curl -q -s --max-time 12 --socks5 127.0.0.1:1080 -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/) || continue
    [ "$code" = 403 ] && exit 0
done
exit 1"""
            command(['docker', 'run', '-i', *flags, '--network', network,
                     '--user', f"{self.host['uid']}:{self.host['gid']}", '--env', 'GODEBUG=multipathtcp=0',
                     '--mount', f'type=bind,src={directory}/core,dst=/node,readonly',
                     value['images']['xr'], '44', '/bin/sh', '-c', check, 'probe', config.CORES[options['core']]],
                    data=state.encode(probe, state.CORE_CONFIG_BYTES), timeout=50)
        finally:
            if cover:
                command(['docker', 'rm', '-f', cover], required=False)

    def transaction(self, rules):
        exists = command(['nft', 'list', 'table', 'inet', 'vpnbot_node'], required=False).returncode == 0
        return ('delete table inet vpnbot_node\n' if exists else '') + rules

    @staticmethod
    def firewall_loaded():
        tables = command(['nft', 'list', 'tables', 'inet']).stdout.decode().splitlines()
        return 'table inet vpnbot_node' in (line.strip() for line in tables)

    @staticmethod
    def guard_shape(document):
        """Chains, hooks, policies, sets and rules in order; counters, handles and timed elements excluded."""
        def clean(value):
            if isinstance(value, list):
                return [clean(item) for item in value]
            if not isinstance(value, dict):
                return value
            return {key: (None if key == 'counter' else clean(item)) for key, item in value.items()
                    if key not in ('handle', 'packets', 'bytes', 'expires')}
        shape = []
        for item in document.get('nftables', []):
            kind = next(iter(item))
            if kind == 'metainfo':
                continue
            value = dict(item[kind])
            # The ACME window adds and removes timed elements; the set itself must stay.
            if kind in ('set', 'map') and 'timeout' in value.get('flags', []):
                value.pop('elem', None)
            shape.append({kind: clean(value)})
        return shape

    def guard_live(self):
        result = command(['nft', '-j', 'list', 'table', 'inet', 'vpnbot_node'], required=False)
        return self.guard_shape(json.loads(result.stdout)) if not result.returncode else None

    def remember_guard(self):
        shape = self.guard_live()
        if shape is not None:
            state.atomic(self.store.root/'guard-live.json', state.encode(shape, state.CORE_CONFIG_BYTES))

    def firewall_intact(self):
        """The loaded guard equals the one loaded last: a changed chain or rule is not hidden behind its name."""
        live = self.guard_live()
        if live is None:
            return False
        try:
            expected = state.decode((self.store.root/'guard-live.json').read_bytes(), state.CORE_CONFIG_BYTES)
        except (OSError, ValueError):
            return False
        return live == expected

    def restore_guard(self):
        """Load the persisted guard as it is, when it cannot be rebuilt right now."""
        state.trusted(self.guard)
        transaction = self.transaction(self.guard.read_text())
        command(['nft', '-c', '-f', '-'], data=transaction.encode())
        command(['nft', '-f', '-'], data=transaction.encode())
        self.remember_guard()

    def load_firewall(self, generation=None, rules=None):
        """Check, persist and load the guard, using the same routes as the prepared core."""
        if rules is None:
            rules = config.firewall(self.store.load(generation)['options'], self.routed_host())
        transaction = self.transaction(rules)
        command(['nft', '-c', '-f', '-'], data=transaction.encode())
        state.atomic(self.guard, rules.encode())
        command(['nft', '-f', '-'], data=transaction.encode())
        self.remember_guard()

    @staticmethod
    def standalone(options):
        return not options.get('cover') and options.get('warp_mode', 'off') == 'off' \
            and not options.get('amnezia', {}).get('enabled')

    def core_epoch(self, info, mount):
        directory = self.store.path(mount)/'runtime/core'
        mounts = [m for m in info['Mounts'] if m.get('Destination') == '/node']
        process = info['State']
        if len(mounts) != 1 or mounts[0].get('Source') != str(directory) or mounts[0].get('RW') is not False \
                or not process['Running'] or not process['StartedAt'] or process['Pid'] <= 0 \
                or not re.fullmatch('[0-9a-f]{64}', info['Id']):
            raise ValueError('unexpected node runtime')
        return [info['Id'], process['StartedAt'], process['Pid']]

    def remember_core(self, generation, mount, info):
        record = dict(generation=generation, mount=mount, epoch=self.core_epoch(info, mount),
                      digest=self.prepared_digest, host=self.prepared_host)
        state.atomic(self.store.root/'live-core.json', state.encode(record))

    def warp_egress_current(self, generation):
        # nft sees only encrypted WARP packets. The strict core must refresh
        # its post-resolution block list when the host gains a new address.
        record = self.store.read('live-core.json')
        return isinstance(record, dict) and record.get('generation') == generation \
            and record.get('host') == hashlib.sha256(state.encode(self.routed_host())).hexdigest()

    def live_core(self, generation, info):
        record = self.store.read('live-core.json')
        if not isinstance(record, dict) or record.get('generation') != generation \
                or self.core_epoch(info, record['mount']) != record.get('epoch'):
            raise ValueError('node core generation changed')
        return record

    def current_mount(self, info):
        current = self.store.current()
        mounts = [m.get('Source') for m in info.get('Mounts', []) if m.get('Destination') == '/node']
        if mounts == [str(self.store.path(current)/'runtime/core')]:
            return True
        try:
            self.live_core(current, info)
            return True
        except (OSError, ValueError, TypeError, KeyError):
            return False

    def try_hot_apply(self, generation):
        """Only a freshly validated, pending configure/peers transaction may call this."""
        try:
            current = self.store.current()
            pending = self.store.pending()
            if getattr(self, 'prepared', None) != generation or not pending or pending['after'] != generation \
                    or pending['before'] != current or self.guard.read_text() != self.prepared_rules or not self.firewall_intact():
                return False
            previous, target = self.store.load(current), self.store.load(generation)
            # Sidecars, immutable assets and credentials require coordinated replacement.
            # A removal/rotation always cuts active sessions via a full restart.
            def fixed(value):
                options = dict(value['options'])
                options.pop('xray', None)
                return dict(value, options=options, peers=[])
            options = target['options']
            if not self.standalone(options) or fixed(previous) != fixed(target) \
                    or any(p not in target['peers'] for p in previous['peers']):
                return False
            info = self.container(strict=True)
            if not info:
                return False
            record = self.live_core(current, info)
            mount = record['mount']
            def checked(which, digest):
                path = self.store.path(which)/'runtime/core/xray.json'
                state.trusted(path)
                if not path.is_file() or path.stat().st_size > state.CORE_CONFIG_BYTES:
                    raise ValueError('invalid node config')
                data = path.read_bytes()
                if hashlib.sha256(data).hexdigest() != digest:
                    raise ValueError('node config changed')
                return data
            old = state.decode(checked(mount, record['digest']), state.CORE_CONFIG_BYTES)
            data = checked(generation, self.prepared_digest)
            new = state.decode(data, state.CORE_CONFIG_BYTES)
            # Compare the generated configs, including the private API listener
            # and all secondary inputs. Only rules and new clients may differ.
            old_users = old['inbounds'][0]['settings'].pop('clients')
            users = new['inbounds'][0]['settings'].pop('clients')
            old_rules = old['routing'].pop('rules')
            rules = new['routing'].pop('rules')
            if old != new or any(user not in users for user in old_users):
                return False
            additions = [user for user in users if user not in old_users]
            binary = config.CORES[options['core']]
            prefix = ['docker', 'exec', '-i', info['Id'], binary]
            version = command(prefix + ['version'], timeout=3).stdout.split()
            # У форка ReloadRules не атомарен (см. xray_hot_apply.FORKS): без перезапуска
            # на нём добавляются только пользователи.
            exercised = (b'26.10.29', b'26.10.31', b'26.11.9', b'26.12.22', b'26.12.31') \
                + (() if old_rules != rules else (b'26.11.10-1249', b'26.12.23-1733'))
            if version[0] != b'Xray' or version[1] not in exercised:
                return False
            def invoke(operation, payload=None):
                args = prefix + ['api', operation, '--server=unix://' + node_counters.SOCKET, '--timeout=4']
                if payload is None:
                    return command(args, timeout=6).stdout
                return command(args + ['stdin:'], data=state.encode(payload, state.CORE_CONFIG_BYTES), timeout=6).stdout
            # Interrupted updates leave the original pending rollback intact.
            (self.store.root/'live-core.json').unlink()
            if old_rules != rules:
                invoke('adrules', {'routing': dict(new['routing'], rules=rules)})
                listed = state.decode(invoke('lsrules'), state.CORE_CONFIG_BYTES)
                if [r['tag'] for r in listed['rules']] != [r['outboundTag'] for r in rules]:
                    return False
            if additions:
                inbound = new['inbounds'][0]
                inbound['settings']['clients'] = additions
                result = invoke('adu', {'inbounds': [inbound]})
                if not result.splitlines() or result.splitlines()[-1].strip() != f'Added {len(additions)} user(s) in total.'.encode():
                    return False
            invoke('statssys')
            # Persist the validated configuration for an independent Docker restart.
            # The immutable generation snapshots are never rewritten.
            self.write_runtime(self.store.path(mount)/'runtime/core', {'xray.json': data})
            if self.core_epoch(self.container(strict=True), mount) != record['epoch']:
                return False
            self.remember_core(generation, mount, info)
            self.prepared = None
            return True
        except (OSError, ValueError, KeyError, IndexError, TypeError, HostOperationError, subprocess.SubprocessError):
            return False

    def apply(self, generation):
        value = self.store.load(generation)
        if getattr(self, 'prepared', None) != generation:
            self.prepare(generation)
        self.prepared = None
        self.stage = 'start'
        for name in (CONTAINER, COVER_CONTAINER, AWG_CONTAINER, WARP_CONTAINER, LEGACY_DNS_CONTAINER):
            self.container(name, strict=True)
        self.load_firewall(generation, self.prepared_rules)
        self.stop()
        if value['options'].get('warp_mode', 'off') != 'off':
            command(['docker', 'run', '-d', '--name', WARP_CONTAINER, '--label', LABEL+'=1',
                     '--restart', 'no', '--log-driver', 'none', *self.docker_arguments(generation, warp=True),
                     'run', '-c', '/node/xray.json'])
        command(['docker', 'run', '-d', '--name', CONTAINER, '--label', LABEL+'=1',
                 '--restart', 'no', '--log-driver', 'local', '--log-opt', 'max-size=1m', '--log-opt', 'max-file=2',
                 *self.docker_arguments(generation), 'run', '-c', '/node/xray.json'])
        if value['options'].get('cover'):
            command(['docker', 'run', '-d', '--name', COVER_CONTAINER, '--label', LABEL+'=1',
                     '--restart', 'no', '--log-driver', 'local', '--log-opt', 'max-size=1m', '--log-opt', 'max-file=2',
                     *self.cover_arguments(generation), '-c', '/node/nginx.conf', '-g', 'daemon off;'])
        if value['options'].get('amnezia', {}).get('enabled'):
            command(['docker', 'run', '-d', '--name', AWG_CONTAINER, '--label', LABEL+'=1',
                     '--restart', 'no', '--log-driver', 'none', *self.amnezia_arguments(generation),
                     '-c', '/node/carrier.conf', '-s'])
        options = value['options']
        private_listeners = []
        if options.get('warp_mode', 'off') != 'off':
            private_listeners.append(('127.0.0.1', config.WARP_CORE_PORT))
        core_port = 9444 if options.get('cover') and options['transport'] != 'reality' else 8443
        listeners = [('127.0.0.1' if self.host['public4'] or core_port == 9444 else '::1', core_port)]
        if options.get('cover'):
            listeners.append(('127.0.0.1', 9443 if options['transport'] == 'reality' else 8443))
        for _ in range(30):
            info = self.container()
            if not info or not info.get('State', {}).get('Running'):
                raise RuntimeError('node core failed to start')
            if options.get('warp_mode', 'off') != 'off':
                strict = self.container(WARP_CONTAINER)
                if not strict or not strict.get('State', {}).get('Running'):
                    raise RuntimeError('isolated WARP DNS core failed to start')
            if value['options'].get('amnezia', {}).get('enabled'):
                helper = self.container(AWG_CONTAINER)
                if not helper or not helper.get('State', {}).get('Running'):
                    raise RuntimeError('node Amnezia carrier failed to start')
            if options.get('cover'):
                # The port alone may be held by a foreign process: the cover itself must run.
                site = self.container(COVER_CONTAINER)
                if not site or not site.get('State', {}).get('Running'):
                    raise RuntimeError('node cover failed to start')
            try:
                for address, port in listeners:
                    with socket.create_connection((address, port), timeout=.2):
                        pass
                if private_listeners:
                    # These listeners accept the Xray uid only. Keep the production guard active during admission.
                    check = subprocess.run([sys.executable, '-I', '-c',
                        'import json,socket,sys\nfor host,port in json.load(sys.stdin):\n with socket.create_connection((host,port),.3): pass'],
                        input=json.dumps(private_listeners).encode(), user=self.host['uid'], group=self.host['gid'],
                        extra_groups=[], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
                    if check.returncode:
                        time.sleep(.2)
                        continue
                if info.get('Id') and getattr(self, 'prepared_digest', None):
                    self.remember_core(generation, generation, info)
                return
            except OSError:
                time.sleep(.2)
        raise RuntimeError('node listener did not become ready')

    def certificate(self, domain, aliases=(), *, force=False):
        domain = config.hostname(domain)
        if not isinstance(aliases, (list, tuple)) or len(aliases) > 12:
            raise ValueError('invalid additional certificate names')
        names = list(dict.fromkeys([domain, *(config.hostname(name) for name in aliases)]))
        for name in names:
            answers = {answer[4][0] for answer in socket.getaddrinfo(name, 80, type=socket.SOCK_STREAM)}
            if not answers or not answers <= {self.host['public4'], self.host['public6']}:
                raise ValueError('domain DNS must point only to this node')
        root = self.store.root/'acme'
        state.trusted(root)
        root.mkdir(mode=0o700, exist_ok=True)
        command(['nft', 'add', 'element', 'inet', 'vpnbot_node', 'acme_http', '{ 80 timeout 10m }'])
        try:
            command(['certbot', 'certonly', '--config', '/dev/null', '--non-interactive', '--agree-tos',
                     '--register-unsafely-without-email', '--standalone', '--preferred-challenges', 'http',
                     '--http-01-port', '8080', '--force-renewal' if force else '--keep-until-expiring', '--cert-name', 'vpnbot-node',
                     '--config-dir', root/'config', '--work-dir', root/'work', '--logs-dir', root/'logs',
                     *[arg for name in names for arg in ('-d', name)]], timeout=300)
        except BaseException:
            # The issuance failure is what the admin must see; an element that cannot be
            # removed now still expires with its 10-minute timeout.
            try:
                self.close_acme()
            except Exception:
                pass
            raise
        # A certificate is reported only with the window verifiably closed.
        self.close_acme()
        # Certbot owns its symlinks; export only the two fixed PEM files from this isolated ACME directory.
        live = root/'config/live/vpnbot-node'
        return {name: base64.b64encode((live/name).read_bytes()).decode() for name in ('fullchain.pem', 'privkey.pem')}

    def close_acme(self):
        """Close the TCP/80 window and read it back; an expired element is already closed."""
        for attempt in ('delete', 'flush'):
            if attempt == 'delete':
                command(['nft', 'delete', 'element', 'inet', 'vpnbot_node', 'acme_http', '{ 80 }'], required=False)
            else:
                # The set holds only the ACME element: flushing it closes nothing else.
                command(['nft', 'flush', 'set', 'inet', 'vpnbot_node', 'acme_http'], required=False)
            listed = command(['nft', '-j', 'list', 'set', 'inet', 'vpnbot_node', 'acme_http'], required=False)
            if not listed.returncode:
                try:
                    sets = [item['set'] for item in json.loads(listed.stdout).get('nftables', []) if 'set' in item]
                except (ValueError, AttributeError):
                    sets = []
                if sets and not sets[0].get('elem'):
                    return
            elif not self.firewall_loaded():
                # Without the guard table there is no redirect to the ACME listener either.
                return
        raise RuntimeError('ACME window did not close')

    def delete_certificate(self):
        # The manager rejects this while TLS or the cover is in use. Historical
        # snapshots retain their certificate so rollback/restore remain possible.
        root = self.store.root/'acme'
        state.trusted(root)
        if not (root/'config/renewal/vpnbot-node.conf').exists():
            return
        command(['certbot', 'delete', '--config', '/dev/null', '--non-interactive',
                 '--cert-name', 'vpnbot-node', '--config-dir', root/'config',
                 '--work-dir', root/'work', '--logs-dir', root/'logs'], timeout=60)
        if (root/'config/renewal/vpnbot-node.conf').exists():
            raise RuntimeError('certificate registration was not removed')

    def amnezia_arguments(self, generation):
        value = self.store.load(generation)
        directory = self.store.path(generation)/'runtime/amnezia'
        return ['--network', 'host', '--user', f"{self.host['awg_uid']}:{self.host['gid']}",
                '--read-only', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges',
                '--pids-limit', '64', '--memory', '128m', '--memory-swap', '128m',
                '--ulimit', 'nofile=512:512', '--env', 'GODEBUG=multipathtcp=0',
                '--env', 'GOMEMLIMIT=80MiB', '--env', 'GOMAXPROCS=2',
                '--mount', f'type=bind,src={directory},dst=/node,readonly',
                '--entrypoint', '/usr/bin/wireproxy-node', value['images']['xr']]

    def running(self, value=None, info=None):
        """Container state only: the 15-second watch needs no status metadata."""
        value = self.store.load() if value is None else value
        info = self.container() if info is None else info
        if value['options'].get('warp_mode', 'off') != 'off':
            strict = self.container(WARP_CONTAINER)
            if not strict or not strict.get('State', {}).get('Running'):
                return False
        cover = self.container(COVER_CONTAINER) if value['options'].get('cover') else None
        running = bool(info and info.get('State', {}).get('Running'))
        if running and 'Mounts' in info and not self.current_mount(info):
            return False
        if value['options'].get('cover'):
            running = running and bool(cover and cover.get('State', {}).get('Running'))
        if value['options'].get('amnezia', {}).get('enabled'):
            helper = self.container(AWG_CONTAINER)
            running = running and bool(helper and helper.get('State', {}).get('Running'))
        return running

    def status(self, value=None):
        info = self.container()
        value = self.store.load() if value is None else value
        running = self.running(value, info or {})
        options = dict(value['options'])
        options['xray'] = node_xray.settings(options.get('xray', {}), options['core'], options['transport'])
        options['wireguard'] = config.node_wg.settings(options.get('wireguard', {}))
        options['amnezia'] = config.node_awg.settings(options.get('amnezia', {}))
        if 'amnezia' in value['identity']:
            options['amnezia']['parameters'] = {k:v for k,v in config.node_awg.effective(options['amnezia'], value['identity']['amnezia']).items() if k != 'HeaderProtectionKey'}
        options.setdefault('domain_aliases', [])
        options.setdefault('cover', False)
        options.setdefault('connect_family', 4 if self.host['public4'] else 6)
        # Expanded lists reach megabytes: the per-minute status carries their digests.
        if isinstance(options.get('policy'), dict):
            options['policy'] = node_policy.summary(options['policy'])
        return {'running': running, 'brutal_available': brutal_available(),
                'options': options, 'public4': self.host['public4'], 'public6': self.host['public6'],
                'sources': self.host['sources'], 'peers': value['peers'], 'generation': self.store.current(),
                'pending': self.store.pending(), 'cores': self.core_versions(info),
                'certificate': self.certificate_summary(value['tls'])}

    def core_versions(self, info):
        versions = {}
        if not info or not info.get('State', {}).get('Running'):
            return versions
        # Binaries change only with a new container: the per-minute status RPC
        # reuses the versions of this exact container start instead of 3 execs.
        root = getattr(self.store, 'root', None)
        started = info.get('Id'), info.get('State', {}).get('StartedAt')
        cache = root/'core-versions.json' if isinstance(root, Path) and all(isinstance(v, str) and v for v in started) else None
        if cache is not None:
            try:
                saved = self.store.read(cache.name)
            except ValueError:
                saved = None
            if isinstance(saved, dict) and saved.get('container') == list(started) and isinstance(saved.get('versions'), dict) \
                    and set(saved['versions']) == set(config.CORES) \
                    and all(isinstance(v, str) and re.fullmatch(r'[0-9][A-Za-z0-9.+_-]{0,47}', v) for v in saved['versions'].values()):
                return dict(saved['versions'])
        for core, binary in config.CORES.items():
            try:
                result = command(['docker', 'exec', CONTAINER, binary, 'version'], timeout=1, required=False)
            except TimeoutError:
                raise  # The RPC deadline must not be swallowed as optional metadata.
            except (subprocess.TimeoutExpired, OSError):
                continue
            match = re.match(rb'Xray\s+v?([0-9][A-Za-z0-9.+_-]{0,47})\s', result.stdout)
            if result.returncode == 0 and match:
                versions[core] = match[1].decode('ascii')
        # Only a complete answer is reused; a timeout is retried next time.
        if cache is not None and set(versions) == set(config.CORES):
            try:
                state.atomic(cache, state.encode({'container': list(started), 'versions': versions}))
            except (OSError, ValueError):
                pass
        return versions

    @staticmethod
    def mask_address(options):
        """The core reaches the REALITY site only over the egress family. A silent resolver is not a refusal."""
        try:
            socket.getaddrinfo(options['mask'], 443, socket.AF_INET6 if options['family'] == 6 else socket.AF_INET, socket.SOCK_STREAM)
        except socket.gaierror as error:
            return error.errno not in (socket.EAI_NONAME, socket.EAI_NODATA)
        return True

    @staticmethod
    def mldsa_fits(tls):
        """REALITY puts a 3309-byte ML-DSA signature into its certificate record and copies the record
        length from the target. The cover's Nginx sends its whole chain in one record; a shorter one
        breaks the handshake for every client (same limit as the main bot's REALITY_MLDSA_MIN_CERT)."""
        chain = base64.b64decode(tls['fullchain.pem'], validate=True).decode('ascii')
        blocks = re.findall('-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', chain, re.S)
        return 25+sum(5+len(base64.b64decode(block)) for block in blocks) >= 3539

    def certificate_summary(self, tls):
        if 'fullchain.pem' not in tls:
            return {}
        # Inspect only the public certificate, never the private key.
        try:
            result = command(['openssl', 'x509', '-noout', '-enddate', '-ext', 'subjectAltName'],
                             data=base64.b64decode(tls['fullchain.pem'], validate=True), timeout=3, required=False)
        except TimeoutError:
            raise
        except (ValueError, subprocess.TimeoutExpired, OSError):
            return {}
        if result.returncode:
            return {}
        text = result.stdout.decode('ascii', errors='replace')
        expiry = re.search(r'^notAfter=(.+)$', text, re.M)
        try:
            expires = int(parsedate_to_datetime(expiry[1]).timestamp()) if expiry else 0
        except (ValueError, TypeError, OverflowError):
            return {}
        domains = []
        for name in re.findall(r'DNS:([^,\s]+)', text):
            try:
                domains.append(config.hostname(name))
            except ValueError:
                continue
        return {'expires': expires, 'domains': list(dict.fromkeys(domains))[:32],
                'fingerprint': hashlib.sha256(base64.b64decode(tls['fullchain.pem'], validate=True)).hexdigest()}
