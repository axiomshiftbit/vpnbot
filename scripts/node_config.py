#!/usr/bin/env python3
"""Closed configuration format for a standalone VPNBot exit node."""
import base64
import ipaddress
import re
import uuid
from urllib.parse import urlencode
import node_policy
import node_counters
import node_xray
import node_cover
import node_wg
import node_awg


WARP_CORE_PORT = 18443
# Cloudflare's published WARP ingress ports: the default first, then the fallbacks.
# MASQUE over HTTP/2 uses TCP 443 only.
WARP_PORTS = {'wireguard': (2408, 500, 1701, 4500), 'masque': (443, 500, 1701, 4500, 4443, 8443, 8095)}
TRANSPORTS = ('reality', 'ws', 'grpc', 'xhttp', 'trojan-grpc')
GRPC = ('grpc', 'trojan-grpc')
CORES = {'origin': '/usr/bin/xray', 'origin3': '/usr/bin/xray-3', 'fork': '/usr/bin/xray-smux'}
PRIVATE4 = ['0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
            '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
            '192.88.99.0/24', '192.168.0.0/16', '198.18.0.0/15',
            '198.51.100.0/24', '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4']
PRIVATE6 = ['::/96', '::ffff:0:0/96', '64:ff9b::/96', '64:ff9b:1::/48',
            '100::/64', '2001::/23', '2001:db8::/32', '2002::/16',
            '3fff::/20', 'fc00::/7', 'fe80::/10', 'ff00::/8']


_RESERVED = {4: tuple(map(ipaddress.ip_network, PRIVATE4)), 6: tuple(map(ipaddress.ip_network, PRIVATE6))}


def public_ip(value, family=None):
    if not isinstance(value, str) or '%' in value:
        raise ValueError('invalid public address')
    address = ipaddress.ip_address(value)
    reserved = _RESERVED[address.version]
    if (family and address.version != family) or not address.is_global or address.is_multicast \
            or address.version == 6 and address not in ipaddress.ip_network('2000::/3') \
            or any(address in net for net in reserved):
        raise ValueError('a public unicast address is required')
    return str(address)


def hostname(value):
    if not isinstance(value, str) or len(value) > 253 or '.' not in value \
            or not all(re.fullmatch(r'[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?', label)
                       for label in value.split('.')):
        raise ValueError('invalid hostname')
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value.lower()
    raise ValueError('a DNS hostname is required')


def settings(value):
    """Remote callers can change only these settings, never a core config."""
    if isinstance(value, dict) and 'adguard' in value:
        # AdGuard Home was removed from nodes; older snapshots and controllers still carry it.
        value = {key: item for key, item in value.items() if key != 'adguard'}
    if isinstance(value, dict) and value.get('core') == 'origin2':
        # The second XTLS slot was removed; older snapshots and controllers still name it.
        value = value | {'core': 'origin'}
    if not isinstance(value, dict) or set(value) - {'connect_family', 'xray', 'cover', 'wireguard', 'amnezia', 'domain_aliases', 'vpn_sources', 'warp_mode', 'warp_port', 'warp_http', 'policy'} != {'transport', 'family', 'core', 'domain', 'mask'}:
        raise ValueError('invalid settings fields')
    if not isinstance(value['transport'], str) or not isinstance(value['core'], str) \
            or value['transport'] not in TRANSPORTS or value['core'] not in CORES \
            or type(value['family']) is not int or value['family'] not in (4, 6):
        raise ValueError('unsupported transport, address family or core')
    result = dict(value)
    if 'policy' in value:
        result['policy'] = node_policy.validate(value['policy'])
    if 'wireguard' in value:
        result['wireguard'] = node_wg.settings(value['wireguard'])
    if 'amnezia' in value:
        result['amnezia'] = node_awg.settings(value['amnezia'])
    if result.get('wireguard', {}).get('active') and result.get('amnezia', {}).get('active'):
        raise ValueError('only one controller channel can be active')
    mode = value.get('warp_mode', 'off')
    if mode not in ('off', 'wireguard', 'masque'):
        raise ValueError('invalid WARP egress mode')
    if mode != 'off' and (value['family'] != 4 or result.get('wireguard', {}).get('active')):
        raise ValueError('WARP egress requires IPv4 egress and a VLESS, Trojan or Amnezia controller channel')
    if mode == 'off':
        # The WARP choices of a disabled mode have nothing to apply to.
        result.pop('warp_port', None)
        result.pop('warp_http', None)
    else:
        http = value.get('warp_http', 'h3')
        if http not in ('h3', 'h2') or (http == 'h2' and mode != 'masque'):
            raise ValueError('invalid WARP MASQUE transport')
        if 'warp_port' in value and (type(value['warp_port']) is not int or value['warp_port'] not in WARP_PORTS[mode]
                                     or (http == 'h2' and value['warp_port'] != 443)):
            raise ValueError('not an official WARP port for this mode')
    if 'cover' in value and type(value['cover']) is not bool:
        raise ValueError('invalid cover site flag')
    if 'connect_family' in value and (type(value['connect_family']) is not int or value['connect_family'] not in (4, 6)):
        raise ValueError('invalid node connection family')
    result['mask'] = hostname(value['mask'])
    result['domain'] = hostname(value['domain']) if value['domain'] else ''
    if 'domain_aliases' in value:
        aliases = value['domain_aliases']
        if not isinstance(aliases, list) or len(aliases) > 12:
            raise ValueError('at most twelve additional certificate names are supported')
        result['domain_aliases'] = list(dict.fromkeys(hostname(name) for name in aliases))
        result['domain_aliases'] = [name for name in result['domain_aliases'] if name != result['domain']]
        if result['domain_aliases'] and not result['domain']:
            raise ValueError('additional domains require a primary domain')
    if (value['transport'] != 'reality' or value.get('cover')) and not result['domain']:
        raise ValueError('TLS transports require the node domain')
    if value.get('cover') and value['transport'] == 'reality':
        result['mask'] = result['domain']
    if 'xray' in value:
        result['xray'] = node_xray.settings(value['xray'], value['core'], value['transport'])
    if 'vpn_sources' in value:
        # External servers (another panel, a relay) may reach only the VPN port.
        # They never join the SSH admin list, unlike enrollment sources.
        sources = value['vpn_sources']
        if not isinstance(sources, list) or len(sources) > 32 or not all(isinstance(ip, str) for ip in sources):
            raise ValueError('at most 32 VPN-only server addresses are supported')
        result['vpn_sources'] = sorted(set(public_ip(ip) for ip in sources), key=lambda ip: (':' in ip, ip))
    return result


def deployment(value):
    if not isinstance(value, dict) or set(value) - {'ssh_networks', 'cover_uid', 'awg_uid', 'onlink'} != {'public4', 'public6', 'sources', 'admins', 'routers', 'ssh_ports', 'interface', 'uid', 'gid'}:
        raise ValueError('invalid deployment fields')
    result = dict(value)
    if 'onlink' in value:
        # Read from local routes and addresses at apply time, never remotely set.
        if not isinstance(value['onlink'], list) or len(value['onlink']) > 512:
            raise ValueError('invalid on-link networks')
        result['onlink'] = sorted({str(ipaddress.ip_network(net)) for net in value['onlink']})
    if 'cover_uid' in value and (type(value['cover_uid']) is not int or not 100 <= value['cover_uid'] <= 60000 or value['cover_uid'] == value['uid']):
        raise ValueError('cover site requires a separate service user')
    if 'awg_uid' in value and (type(value['awg_uid']) is not int or not 100 <= value['awg_uid'] <= 60000
                             or value['awg_uid'] in (value['uid'], value.get('cover_uid'))):
        raise ValueError('Amnezia requires a separate service user')
    for key, family in [('public4', 4), ('public6', 6)]:
        result[key] = public_ip(value[key], family) if value[key] else ''
    if not (result['public4'] or result['public6']):
        raise ValueError('a public node address is required')
    for key in ('sources', 'admins'):
        if not isinstance(value[key], list) or not 1 <= len(value[key]) <= 32:
            raise ValueError('trusted address lists must be nonempty and bounded')
        result[key] = sorted(set(public_ip(ip) for ip in value[key]))
    if not isinstance(value['routers'], list) or len(value['routers']) > 8:
        raise ValueError('invalid trusted routers')
    routers = []
    for router in value['routers']:
        if not isinstance(router, str) or '%' in router or not ipaddress.IPv6Address(router).is_link_local:
            raise ValueError('trusted routers must be link-local IPv6 addresses')
        routers.append(str(ipaddress.IPv6Address(router)))
    result['routers'] = sorted(set(routers))
    if not isinstance(value['ssh_ports'], list) or not 1 <= len(value['ssh_ports']) <= 8 \
            or any(type(p) is not int or not 1 <= p <= 65535 or p in (80, 443) for p in value['ssh_ports']):
        raise ValueError('invalid SSH ports')
    if not isinstance(value['interface'], str) or not re.fullmatch(r'[a-zA-Z0-9_.-]{1,15}', value['interface']):
        raise ValueError('invalid network interface')
    for key in ('uid', 'gid'):
        if type(value[key]) is not int or not 100 <= value[key] <= 60000:
            raise ValueError('a dedicated unprivileged identity is required')
    networks = value.get('ssh_networks', [])
    if not isinstance(networks, list) or len(networks) > 100000:
        raise ValueError('invalid SSH network list')
    result['ssh_networks'] = []
    for network in networks:
        if not isinstance(network, str):
            raise ValueError('invalid SSH network')
        subnet = ipaddress.ip_network(network, strict=True)
        if subnet.prefixlen == 0 or any(subnet.overlaps(denied) for denied in _RESERVED[subnet.version]):
            raise ValueError('SSH networks must contain only public unicast addresses')
        result['ssh_networks'].append(str(subnet))
    return result


def needs_certificate(options):
    return options['transport'] != 'reality' or bool(options.get('cover'))


def identity(value):
    if not isinstance(value, dict) or set(value)-{'encryption', 'mldsa', 'cover_auth', 'wireguard', 'amnezia', 'external', 'warp_uuid', 'warp_account'} != {'uuid', 'private', 'public', 'short_id', 'path'}:
        raise ValueError('invalid node identity')
    # The WARP account directory this generation uses; absent: the account created before accounts had names.
    if 'warp_account' in value and (not isinstance(value['warp_account'], str) or not re.fullmatch(r'[a-f0-9]{16}', value['warp_account'])):
        raise ValueError('invalid WARP account')
    if not isinstance(value['uuid'], str) or str(uuid.UUID(value['uuid'])) != value['uuid']:
        raise ValueError('invalid client identity')
    if 'warp_uuid' in value and (not isinstance(value['warp_uuid'], str) or
            str(uuid.UUID(value['warp_uuid'])) != value['warp_uuid'] or value['warp_uuid'] == value['uuid']):
        raise ValueError('invalid WARP controller identity')
    for key in ('private', 'public'):
        if not isinstance(value[key], str) or not re.fullmatch(r'[A-Za-z0-9_-]{43}', value[key]):
            raise ValueError('invalid Reality identity')
    if not isinstance(value['short_id'], str) or not isinstance(value['path'], str) \
            or not re.fullmatch(r'[a-f0-9]{16}', value['short_id']) or not re.fullmatch(r'[a-f0-9]{32}', value['path']):
        raise ValueError('invalid transport identity')
    result = dict(value)
    if 'external' in value:
        result['external'] = node_wg.external(value['external'])
    if 'wireguard' in value:
        result['wireguard'] = node_wg.identity(value['wireguard'])
    if 'amnezia' in value:
        result['amnezia'] = node_awg.identity(value['amnezia'])
    if 'encryption' in value:
        result['encryption'] = node_xray.encryption_identity(value['encryption'])
    if 'mldsa' in value:
        result['mldsa'] = node_xray.mldsa_identity(value['mldsa'])
    if 'cover_auth' in value:
        result['cover_auth'] = node_cover.password_hash(value['cover_auth'])
    return result


def peers(value):
    if not isinstance(value, list) or len(value) > 32:
        raise ValueError('invalid peer list')
    # Xray compares user emails ignoring case; 'controller' is the main bot's.
    result, seen, names = [], set(), {'controller'}
    for peer in value:
        if not isinstance(peer, dict) or set(peer)-{'channel'} != {'id', 'name', 'enabled'} \
                or not isinstance(peer['id'], str) or str(uuid.UUID(peer['id'])) != peer['id'] \
                or peer['id'] in seen or type(peer['enabled']) is not bool \
                or not isinstance(peer['name'], str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,40}', peer['name']):
            raise ValueError('invalid peer')
        if peer['name'].lower() in names:
            raise ValueError('peer name is already in use')
        names.add(peer['name'].lower())
        if peer.get('channel', 'vless') not in ('vless', 'wireguard', 'amnezia'):
            raise ValueError('invalid external channel')
        seen.add(peer['id'])
        result.append(dict(peer))
    return result


def external_peers(keys, external, channel):
    result=[]
    for peer in peers(external or []):
        if peer.get('channel','vless') != channel or not peer['enabled']:
            continue
        entry=keys.get('external',{}).get(peer['id'])
        if entry is None or entry['channel'] != channel:
            raise ValueError('external channel identity missing')
        result.append(entry)
    return result


def core_config(options, host, keys, external=None, warp_outbound=None):
    options, host, keys = settings(options), deployment(host), identity(keys)
    family = options['family']
    source = host['public4' if family == 4 else 'public6']
    if not source:
        raise ValueError('the selected egress family is not configured')
    strategy = 'ForceIPv4' if family == 4 else 'ForceIPv6'
    # Xray normalizes IPv4-mapped addresses to IPv4 before evaluating IP rules;
    # its CIDR parser rejects the mapped /96. NFTables keeps that range below.
    denied = PRIVATE4 + [ip for ip in PRIVATE6 if ip != '::ffff:0:0/96'] + [ip for ip in (host['public4'], host['public6']) if ip]
    # The enrolled controller may be outside the node's local segment.
    denied += host['sources'] + host.get('onlink', [])
    denied.append('::/0' if family == 4 else '0.0.0.0/0')
    transport = options['transport']
    trojan = transport == 'trojan-grpc'
    # Trojan has one credential; the same random identity serves as its password.
    client = {'password' if trojan else 'id': keys['uuid'], 'email': 'controller'}
    stream = {'network': network(transport),
              'security': 'reality' if transport == 'reality' else 'tls', 'sockopt': {'tcpMptcp': False}}
    if transport == 'reality':
        client['flow'] = 'xtls-rprx-vision'
        # The firewall gives the core only the egress family. Without an explicit family Go tries
        # the site's IPv6 first and waits 300 ms for the dropped packet on every connection.
        stream['realitySettings'] = {'show': False, 'type': f'tcp{family}', 'dest': options['mask'] + ':443',
                                    'serverNames': [options['mask']], 'privateKey': keys['private'],
                                    'shortIds': [keys['short_id']]}
    else:
        stream['tlsSettings'] = {'minVersion': '1.2', 'alpn': ['http/1.1'] if transport == 'ws' else ['h2', 'http/1.1'],
                                 'certificates': [{'certificateFile': '/node/fullchain.pem', 'keyFile': '/node/privkey.pem'}]}
        if transport in GRPC:
            stream['grpcSettings'] = {'serviceName': keys['path']}
        elif transport == 'ws':
            stream['wsSettings'] = {'path': '/' + keys['path']}
        else:
            stream['xhttpSettings'] = {'path': '/' + keys['path'], 'mode': 'auto'}
    clients = [client]
    warp_enabled = options.get('warp_mode', 'off') != 'off'
    if warp_enabled:
        if warp_outbound is None or warp_outbound.get('protocol') != options['warp_mode']:
            raise ValueError('WARP outbound is unavailable')
        clients.append(dict(client, **{'password' if trojan else 'id': keys['warp_uuid'], 'email': 'vpnbot/warp'}))
    for peer in peers(external or []):
        if peer['id'] in (keys['uuid'], keys.get('warp_uuid')):
            raise ValueError('peer conflicts with controller identity')
        if peer['enabled'] and peer.get('channel', 'vless') != 'wireguard':
            clients.append({'password' if trojan else 'id': peer['id'], 'email': peer['name'],
                            **({'flow': 'xtls-rprx-vision'} if transport == 'reality' else {})})
    result = {
        'log': {'loglevel': 'none'},
        'dns': {'servers': ['1.1.1.1', '9.9.9.9'] if family == 4 else ['2606:4700:4700::1111', '2620:fe::fe'],
                'queryStrategy': 'UseIPv4' if family == 4 else 'UseIPv6'},
        'inbounds': [{'tag': 'node', 'listen': '::' if host['public6'] else '0.0.0.0', 'port': 8443,
                      'protocol': 'trojan' if trojan else 'vless',
                      'settings': {'clients': clients} if trojan else {'decryption': 'none', 'clients': clients},
                      'streamSettings': stream}],
        'outbounds': [{'tag': 'direct', 'protocol': 'freedom', 'sendThrough': source,
                       'settings': {'domainStrategy': strategy, 'finalRules': [
                           {'action': 'block', 'ip': denied, 'blockDelay': 0},
                           {'action': 'allow', 'ip': ['0.0.0.0/0' if family == 4 else '2000::/3']},
                           {'action': 'block', 'ip': ['::/0', '0.0.0.0/0'], 'blockDelay': 0}]},
                       'streamSettings': {'sockopt': {'domainStrategy': strategy}}}],
    }
    node_xray.apply_server(result['inbounds'][0], options, keys)
    if options.get('cover'):
        if 'cover_uid' not in host:
            raise ValueError('cover site account is not installed')
        if transport == 'reality':
            stream['realitySettings'].update(type='tcp4', dest='127.0.0.1:9443')
            stream['realitySettings']['serverNames'] = [options['domain'], *options.get('domain_aliases', [])]
        else:
            result['inbounds'][0].update(listen='127.0.0.1', port=9444)
            stream['security'] = 'none'
            stream.pop('tlsSettings')
    if options.get('xray', {}).get('block_torrent'):
        result['outbounds'].append({'tag': 'block', 'protocol': 'blackhole'})
        result['routing'] = {'rules': [{'type': 'field', 'inboundTag': ['node'], 'protocol': ['bittorrent'], 'outboundTag': 'block'}]}
    if options.get('wireguard', {}).get('enabled'):
        for address in (host['public4'], host['public6']):
            if address:
                inbound = node_wg.inbound(options['wireguard'], address, keys['wireguard'], result['inbounds'][0].get('sniffing'),
                    external_peers(keys, external, 'wireguard'))
                result['inbounds'].append(inbound)
                if options.get('xray', {}).get('block_torrent'):
                    result['routing']['rules'][0]['inboundTag'].append(inbound['tag'])
    if warp_enabled:
        # Resolve once before checking destination ACLs. Only the resulting IP
        # is passed into WARP, including for UDP.
        rules = result.setdefault('routing', {}).setdefault('rules', [])
        if not any(out['tag'] == 'block' for out in result['outbounds']):
            result['outbounds'].append({'tag': 'block', 'protocol': 'blackhole'})
        result['outbounds'].extend([
            {'tag': 'warp-resolve', 'protocol': 'loopback', 'targetStrategy': 'ForceIPv4',
             'settings': {'inboundTag': 'warp-resolved'}},
            dict(warp_outbound, tag='warp')])
        rules.extend([
            {'type': 'field', 'inboundTag': ['warp-resolved'], 'ip': denied, 'outboundTag': 'block'},
            {'type': 'field', 'inboundTag': ['warp-resolved'], 'ip': ['0.0.0.0/0'], 'outboundTag': 'warp'},
            {'type': 'field', 'inboundTag': ['warp-resolved'], 'outboundTag': 'block'},
            {'type': 'field', 'inboundTag': ['node'], 'user': ['vpnbot/warp'], 'outboundTag': 'warp-resolve'}])
    if any(p.get('channel', 'vless') != 'wireguard' for p in (external or [])):
        node_counters.enable(result)
    return result


# Keep the wire limit aligned with ExitNodeLink::MAX_LENGTH, including the remark.
LINK_BYTES = 6000


class ProfileTooLong(ValueError):
    pass


def client_link(options, host, keys, *, remark=''):
    options, host, keys = settings(options), deployment(host), identity(keys)
    address = endpoint(options, host)
    if ':' in address:
        address = '[' + address + ']'
    transport = options['transport']
    params = {'encryption': 'none', 'type': network(transport),
              'security': 'reality' if transport == 'reality' else 'tls',
              'sni': options['mask'] if transport == 'reality' else options['domain'], 'fp': 'chrome'}
    if transport == 'reality':
        params.update(pbk=keys['public'], sid=keys['short_id'], flow='xtls-rprx-vision')
    elif transport in GRPC:
        params['serviceName'] = keys['path']
    else:
        params['path'] = '/' + keys['path']
        if transport == 'xhttp':
            params['mode'] = 'auto'
    params.update(node_xray.link_parameters(options, keys))
    if transport == 'trojan-grpc':
        params.pop('encryption')
    prefix = ('trojan://' if transport == 'trojan-grpc' else 'vless://') + keys['uuid'] + '@' + address + ':443?'
    suffix = '#' + remark if remark else ''
    link = prefix + urlencode(params) + suffix
    if len(link) > LINK_BYTES and 'fm' in params:
        params['fm'] = node_xray.compact_mask(params['fm'])
        link = prefix + urlencode(params) + suffix
    if len(link) > LINK_BYTES:
        raise ProfileTooLong('encoded profile too long')
    return link


def network(transport):
    return 'tcp' if transport == 'reality' else 'grpc' if transport in GRPC else transport


def endpoint(options, host):
    family = options.get('connect_family', 4 if host['public4'] else 6)
    address = host['public'+str(family)]
    if not address:
        raise ValueError('the selected connection family is not configured')
    return address


def client_outbound(options, host, keys, tag='node'):
    """Native Xray/3x-ui outbound; never contains a server private key."""
    options, host, keys = settings(options), deployment(host), identity(keys)
    if not isinstance(tag, str) or not re.fullmatch(r'[A-Za-z0-9_.-]{1,40}', tag):
        raise ValueError('invalid outbound tag')
    transport = options['transport']
    stream = {'network': network(transport),
              'security': 'reality' if transport == 'reality' else 'tls'}
    settings_block = {'address': endpoint(options, host), 'port': 443}
    if transport == 'trojan-grpc':
        settings_block['password'] = keys['uuid']
    else:
        settings_block.update(id=keys['uuid'], encryption='none')
    config = {'tag': tag, 'protocol': 'trojan' if transport == 'trojan-grpc' else 'vless',
              'settings': settings_block, 'streamSettings': stream}
    if transport == 'reality':
        config['settings']['flow'] = 'xtls-rprx-vision'
        stream['realitySettings'] = {'serverName': options['mask'], 'publicKey': keys['public'],
                                     'shortId': keys['short_id'], 'fingerprint': 'chrome'}
    else:
        stream['tlsSettings'] = {'serverName': options['domain'], 'fingerprint': 'chrome',
                                 'alpn': ['http/1.1'] if transport == 'ws' else ['h2', 'http/1.1']}
        if transport in GRPC:
            stream['grpcSettings'] = {'serviceName': keys['path']}
        elif transport == 'ws':
            stream['wsSettings'] = {'path': '/' + keys['path']}
        else:
            stream['xhttpSettings'] = {'path': '/' + keys['path'], 'mode': 'auto'}
    node_xray.apply_client(config, options, keys)
    return config


def export_profile(options, host, keys, peer=None):
    keys = identity(keys)
    name = 'node'
    if peer is not None:
        peer = peers([peer])[0]
        if not peer['enabled'] or peer['id'] == keys['uuid']:
            raise ValueError('peer is disabled or conflicts with controller')
        keys['uuid'], name = peer['id'], peer['name']
    link = client_link(options, host, keys, remark=name)
    result = {'link': link, 'outbound': client_outbound(options, host, keys, name),
              'subscription': base64.b64encode((link + '\n').encode()).decode()}
    channel = peer.get('channel', 'vless') if peer else ('wireguard' if options.get('wireguard', {}).get('active') else 'amnezia' if options.get('amnezia', {}).get('active') else 'vless')
    entry = external_peers(keys, [peer], channel)[0] if peer and channel != 'vless' else None
    if peer is None and channel != 'wireguard':
        result['probe_uuid'] = node_policy.relay_login(keys['uuid'], 'probe', 'controller')
        if options.get('warp_mode', 'off') != 'off':
            result['warp_uuid'] = keys['warp_uuid']
            result['warp_probe_uuid'] = node_policy.relay_login(keys['warp_uuid'], 'probe', 'vpnbot/warp')
    if channel == 'wireguard':
        if not options.get('wireguard', {}).get('enabled'): raise ValueError('WireGuard channel disabled')
        result['channel'] = 'wireguard'
        result['outbound'] = node_wg.outbound(options['wireguard'], endpoint(options, host),
            node_wg.peer_keys(keys['wireguard'],entry) if entry else keys['wireguard'], family=options['family'], slot=entry['slot'] if entry else 0)
    if channel == 'amnezia':
        if not options.get('amnezia', {}).get('enabled'): raise ValueError('Amnezia channel disabled')
        result['channel'] = 'amnezia'
        result['amnezia'] = node_awg.profile(options['amnezia'], endpoint(options, host),
            (node_wg.peer_keys({k:v for k,v in keys['amnezia'].items() if k != 'parameters'},entry) | {'parameters':keys['amnezia']['parameters']}) if entry else keys['amnezia'],
            slot=entry['slot'] if entry else 0)
    return result


def firewall(options, host):
    options, host = settings(options), deployment(host)
    if options.get('amnezia', {}).get('enabled') and 'awg_uid' not in host:
        raise ValueError('Amnezia service account is not installed')
    family, uid, interface = options['family'], host['uid'], host['interface']
    ports = [443] + [module.PORT for name, module in (('wireguard', node_wg), ('amnezia', node_awg)) if options.get(name, {}).get('enabled')]
    vpn_ports = str(ports[0]) if len(ports) == 1 else '{ '+', '.join(map(str, ports))+' }'
    lines = ['table inet vpnbot_node {']
    vpn = sorted(set(host['sources'] + options.get('vpn_sources', [])))
    for name, values in [('my_server', vpn), ('admins', sorted(set(host['admins'] + host['sources'])))]:
        for version in (4, 6):
            addresses = [ip for ip in values if ipaddress.ip_address(ip).version == version]
            elements = ' elements = { ' + ', '.join(addresses) + ' };' if addresses else ''
            lines.append(f' set {name}{version} {{ type ipv{version}_addr;{elements} }}')
    for version in (4, 6):
        networks = [ipaddress.ip_network(net) for net in host['ssh_networks'] if ipaddress.ip_network(net).version == version]
        values = ', '.join(map(str, ipaddress.collapse_addresses(networks)))
        lines.append(f' set ssh_asn{version} {{ type ipv{version}_addr; flags interval;' + (' elements = { '+values+' };' if values else '') + ' }')
    lines += [' set acme_http { type inet_service; flags timeout; timeout 10m; }',
              ' set ipv6_routers { type ipv6_addr;' + (' elements = { ' + ', '.join(host['routers']) + ' };' if host['routers'] else '') + ' }',
              ' chain ingress_options { type filter hook prerouting priority -450; policy accept;',
              # CVE-2026-98432 mitigation; a patched Linux kernel is still required.
              '  iifname != "lo" ip hdrlength != 5 counter drop',
              ' }',
              ' chain prerouting { type nat hook prerouting priority -110; policy accept;',
              f'  iifname "{interface}" ip saddr @my_server4 tcp dport 443 redirect to :8443',
              f'  iifname "{interface}" ip6 saddr @my_server6 tcp dport 443 redirect to :8443',
              f'  iifname "{interface}" tcp dport @acme_http redirect to :8080',
              ' }',
              ' chain input { type filter hook input priority -20; policy drop;',
              '  iifname "lo" accept',
              '  ip saddr 127.0.0.0/8 drop',
              '  ip6 saddr ::1 drop',
              '  ct state invalid drop',
              '  icmpv6 type nd-redirect drop',
              f'  iifname "{interface}" ip6 hoplimit 255 icmpv6 code 0 icmpv6 type {{ nd-neighbor-solicit, nd-neighbor-advert }} accept',
              # MLD queries keep solicited-node groups alive on snooping switches.
              f'  iifname "{interface}" ip6 saddr fe80::/10 ip6 hoplimit 1 icmpv6 code 0 icmpv6 type mld-listener-query accept',
              # conntrack keeps a VPN flow (notably WireGuard UDP) of a server
              # removed from the list; revalidate each packet against the set.
              *[f'  ct status dnat ct original proto-dst {vpn_ports} {proto} saddr != @my_server{version} counter drop'
                for version, proto in ((4, 'ip'), (6, 'ip6'))],
              '  ct state established,related accept',
              f'  iifname "{interface}" ip6 saddr @ipv6_routers ip6 hoplimit 255 icmpv6 code 0 icmpv6 type nd-router-advert accept',
              f'  iifname "{interface}" icmpv6 type {{ destination-unreachable, packet-too-big, time-exceeded, parameter-problem }} accept',
              f'  iifname "{interface}" icmp type {{ destination-unreachable, time-exceeded, parameter-problem }} accept']
    ports = ', '.join(map(str, sorted(set(host['ssh_ports']))))
    for version in (4, 6):
        proto = 'ip' if version == 4 else 'ip6'
        lines += [f'  {proto} saddr @admins{version} tcp dport {{ {ports} }} ct state new tcp flags & (fin|syn|rst|ack) == syn accept',
                  f'  {proto} saddr @ssh_asn{version} tcp dport {{ {ports} }} ct state new tcp flags & (fin|syn|rst|ack) == syn accept',
                  f'  {proto} saddr @my_server{version} tcp dport 8443 ct status dnat ct original proto-dst 443 ct state new tcp flags & (fin|syn|rst|ack) == syn jump syn{version}']
    lines += ['  tcp dport 8080 ct status dnat ct original proto-dst @acme_http ct state new tcp flags & (fin|syn|rst|ack) == syn accept',
              '  limit rate 5/second burst 10 packets log prefix "INPUT-NODE-DROP: "',
              '  counter drop', ' }',
              # No per-source limit for trusted servers: a SYN flood forged with the
              # bot's address exhausted it and cut off real users. Forged SYNs never
              # finish the handshake: SYN cookies answer them statelessly, and their
              # unconfirmed conntrack entries are evicted first when the table fills.
              ' chain syn4 { counter accept; }',
              ' chain syn6 { counter accept; }',
              ' chain forward { type filter hook forward priority -20; policy drop; }',
              # Recheck original WAN connections after the host profile. The active
              # sets are authoritative for VPN-only peers, SSH and the ACME window.
              ' chain service_guard { type filter hook input priority 10; policy accept;',
              f'  iifname != "{interface}" return',
              '  ct direction != original return',
              # A loopback-only node still probes its own listeners. Published
              # ports redirected by NAT must continue through the source ACL.
              '  iifname "lo" ct status & dnat == 0 ip saddr 127.0.0.0/8 ip daddr 127.0.0.0/8 return',
              '  iifname "lo" ct status & dnat == 0 ip6 saddr ::1 ip6 daddr ::1 return',
              '  meta l4proto != { tcp, udp } return']
    for version, proto in ((4, 'ip'), (6, 'ip6')):
        lines += [f'  ct status & dnat == 0 tcp dport {{ {ports} }} {proto} saddr @admins{version} return',
                  f'  ct status & dnat == 0 tcp dport {{ {ports} }} {proto} saddr @ssh_asn{version} return',
                  f'  ct status dnat {proto} saddr @my_server{version} tcp dport 8443 ct original proto-dst 443 return']
        for name, module in (('wireguard', node_wg), ('amnezia', node_awg)):
            if options.get(name, {}).get('enabled'):
                lines.append(f'  ct status dnat {proto} saddr @my_server{version} udp dport {module.LISTEN_PORT} ct original proto-dst {module.PORT} return')
    lines += ['  ct status dnat tcp dport 8080 ct original proto-dst @acme_http return',
              '  counter drop', ' }',
              ' chain output { type filter hook output priority -20; policy accept; jump service_egress; }',
              ' chain output_guard { type filter hook output priority 10; policy accept; jump service_egress; }',
              ' chain service_egress {',
              '  ct state invalid drop', f'  meta skuid {uid} jump core_egress']
    if options.get('warp_mode', 'off') != 'off':
        marker = lines.index(f'  meta skuid {uid} jump core_egress')
        lines[marker:marker] = [
            f'  oifname "lo" ip daddr 127.0.0.1 tcp dport {WARP_CORE_PORT} meta skuid {uid} accept',
            f'  oifname "lo" ip daddr 127.0.0.1 tcp dport {WARP_CORE_PORT} drop']
    if 'awg_uid' in host:
        awg_uid = host['awg_uid']
        if options.get('amnezia', {}).get('enabled'):
            lines += [f'  meta skuid {awg_uid} oifname "lo" ip daddr 127.0.0.1 tcp dport 8443 accept']
            for version in (4, 6):
                proto = 'ip' if version == 4 else 'ip6'
                lines += [f'  meta skuid {awg_uid} oifname "{interface}" {proto} daddr @my_server{version} udp sport {node_awg.LISTEN_PORT} accept']
        lines += [f'  meta skuid {awg_uid} counter drop']
    if 'cover_uid' in host:
        lines += [f'  meta skuid {host["cover_uid"]} ct direction reply ct state established accept']
        if options.get('cover') and options['transport'] != 'reality':
            lines += [f'  meta skuid {host["cover_uid"]} oifname "lo" ip daddr 127.0.0.1 tcp dport 9444 accept']
        lines += [f'  meta skuid {host["cover_uid"]} counter drop']
    lines += [' }',
              ' chain core_egress {', '  ct direction reply ct state established accept']
    if options.get('cover') and options['transport'] == 'reality':
        lines += ['  oifname "lo" ip daddr 127.0.0.1 tcp dport 9443 accept']
    for version, ranges in [(4, PRIVATE4), (6, PRIVATE6)]:
        proto = 'ip' if version == 4 else 'ip6'
        denied = ranges + ([host['public4' if version == 4 else 'public6']] if host['public4' if version == 4 else 'public6'] else [])
        denied += [net for net in host['sources'] + host.get('onlink', []) if ipaddress.ip_network(net).version == version]
        # An on-link network contains the node's address; nft rejects overlaps.
        networks = ipaddress.collapse_addresses(map(ipaddress.ip_network, denied))
        lines.append(f'  {proto} daddr {{ ' + ', '.join(map(str, networks)) + ' } counter drop')
    network = 'ip daddr 0.0.0.0/0' if family == 4 else 'ip6 daddr 2000::/3'
    lines += [f'  oifname "{interface}" {network} meta l4proto {{ tcp, udp }} accept',
              '  counter drop', ' }', '}', '']
    result = '\n'.join(lines)
    for name, module in [('wireguard', node_wg), ('amnezia', node_awg)]:
        if not options.get(name, {}).get('enabled'):
            continue
        nat, allow = [], []
        for version in (4, 6):
            proto = 'ip' if version == 4 else 'ip6'
            address = host['public'+str(version)]
            if not address:
                continue
            target = '['+address+']' if version == 6 else address
            nat.append(f'  iifname "{interface}" {proto} saddr @my_server{version} {proto} daddr {address} udp dport {module.PORT} dnat {proto} to {target}:{module.LISTEN_PORT}')
            allow.append(f'  iifname "{interface}" {proto} saddr @my_server{version} udp dport {module.LISTEN_PORT} ct status dnat ct original proto-dst {module.PORT} counter accept')
        result = result.replace(' chain prerouting { type nat hook prerouting priority -110; policy accept;',
                                ' chain prerouting { type nat hook prerouting priority -110; policy accept;\n'+'\n'.join(nat))
        result = result.replace('  tcp dport 8080 ct status dnat', '\n'.join(allow)+'\n  tcp dport 8080 ct status dnat')
    return result
