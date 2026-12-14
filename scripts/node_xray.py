#!/usr/bin/env python3
"""Typed VLESS/REALITY/SMUX options shared by node server and exported clients."""
import base64
import copy
import hashlib
import json
import re
from urllib.parse import quote_plus
import node_dpi


DEFAULTS = {
    'fingerprint': 'chrome',
    'encryption': {'auth': 'off', 'mode': 'native'},
    'reality': {'mldsa': False, 'requireMlkem': False, 'maxTimeDiff': 0,
                'minClientVer': '0.0.0', 'maxClientVer': '', 'xver': 0, 'spiderX': ''},
    'smux': {'enabled': False, 'protocol': 'smux', 'max_connections': 3, 'min_streams': 4,
             'max_streams': 0, 'padding': True, 'only_tcp': False, 'half_close': 'off',
             'h2mux_frame': 0, 'brutal': {'enabled': False, 'up': '100 Mbps', 'down': '100 Mbps'}},
    'xhttp': {'mode': 'auto', 'mux': False, 'extra': {
        'xmux': {'cMaxReuseTimes': 0, 'maxConcurrency': '16-32', 'maxConnections': 0,
                 'hKeepAlivePeriod': 0, 'hMaxRequestTimes': '600-900', 'hMaxReusableSecs': '1800-3000'},
        'noGRPCHeader': False, 'xPaddingBytes': '100-1000', 'scMaxEachPostBytes': 1000000,
        'scMinPostsIntervalMs': 30, 'scStreamUpServerSecs': '20-80'}},
    'finalmask': {'fragment': node_dpi.FRAGMENT, 'noise': node_dpi.NOISE},
    'dpi': {'fragment': node_dpi.FRAGMENT, 'noise': node_dpi.NOISE},
    'sniffing': node_dpi.SNIFFING,
    'block_torrent': False,
}


def merge(value, defaults):
    if not isinstance(value, dict) or set(value)-set(defaults):
        raise ValueError('unsupported Xray option')
    result = copy.deepcopy(defaults)
    for key, item in value.items():
        if isinstance(defaults[key], dict):
            result[key] = merge(item, defaults[key])
        else:
            if type(item) is not type(defaults[key]):
                raise ValueError('invalid Xray option type')
            result[key] = item
    return result


def bounded(value, low, high):
    if type(value) is not int or not low <= value <= high:
        raise ValueError('Xray option outside permitted range')


def rate(value):
    match = re.fullmatch(r'([1-9][0-9]{0,5}) (Kbps|Mbps|Gbps)', value)
    if not match:
        raise ValueError('invalid Brutal rate')
    bits = int(match[1])*{'Kbps': 1000, 'Mbps': 1000000, 'Gbps': 1000000000}[match[2]]
    # The fork measures the minimum in bytes/s, the UI rates are bits/s.
    if not 65536*8 <= bits <= 100000000000:
        raise ValueError('Brutal rate outside permitted range')
    return value


def settings(value, core, transport):
    result = merge(value, DEFAULTS)
    if result['fingerprint'] not in ('chrome', 'firefox', 'safari', 'ios', 'edge', 'qq', 'random', 'randomized', 'android', '360'):
        raise ValueError('unsupported fingerprint')
    enc, reality, smux, xhttp = (result[key] for key in ('encryption', 'reality', 'smux', 'xhttp'))
    if enc['auth'] not in ('off', 'x25519', 'mlkem768') or enc['mode'] not in ('native', 'xorpub', 'random'):
        raise ValueError('unsupported VLESS encryption')
    bounded(reality['maxTimeDiff'], 0, 86400000)
    bounded(reality['xver'], 0, 2)
    for key in ('minClientVer', 'maxClientVer'):
        # Ядро разбирает каждый компонент как байт: 256 оно уже отвергает.
        if reality[key] and (not re.fullmatch(r'\d{1,3}\.\d{1,3}\.\d{1,3}', reality[key])
                             or any(int(part) > 255 for part in reality[key].split('.'))):
            raise ValueError('invalid Reality client version')
    # Xray требует начальный «/»: дописываем его, как основной бот
    # (normalizeSpiderXValue). Длина и набор — как у импорта контроллера.
    if reality['spiderX'] and not reality['spiderX'].startswith('/'):
        reality['spiderX'] = '/' + reality['spiderX']
    if len(reality['spiderX']) > 256 or any(ord(c) < 32 or ord(c) > 126 for c in reality['spiderX']):
        raise ValueError('invalid Reality spider path')
    if reality['requireMlkem'] and core != 'fork':
        raise ValueError('configurable ML-KEM requirement is fork-only')
    if smux['protocol'] not in ('smux', 'h2mux') or smux['half_close'] not in ('off', 'auto', 'require'):
        raise ValueError('unsupported SMUX protocol or half-close mode')
    for key in ('max_connections', 'min_streams', 'max_streams'):
        bounded(smux[key], 0, 4096)
    if smux['h2mux_frame'] != 0:
        bounded(smux['h2mux_frame'], 16384, 16777215)
    rate(smux['brutal']['up'])
    rate(smux['brutal']['down'])
    if smux['enabled'] and (core != 'fork' or (smux['protocol'] == 'h2mux' and smux['half_close'] != 'off')):
        raise ValueError('SMUX options incompatible with selected core or protocol')
    if xhttp['mode'] not in ('auto', 'packet-up', 'stream-up', 'stream-one'):
        raise ValueError('unsupported XHTTP mode')
    if xhttp['mux'] and (core != 'fork' or transport != 'xhttp'):
        raise ValueError('XHTTP Mux.Cool requires the fork and XHTTP')
    extra = xhttp['extra']
    for name, low, high in [('xPaddingBytes', 0, 65535), ('scStreamUpServerSecs', 0, 86400)]:
        node_dpi.span(extra[name], low, high)
    # Xray отвергает диапазон 0-N («xPaddingBytes cannot be disabled»); 0 и 0-0 допустимы.
    if re.fullmatch(r'0+-0*[1-9][0-9]*', extra['xPaddingBytes']):
        raise ValueError('XHTTP padding range cannot start at zero')
    bounded(extra['scMaxEachPostBytes'], 1, 16000000)
    bounded(extra['scMinPostsIntervalMs'], 0, 60000)
    xmux = extra['xmux']
    for name in ('maxConcurrency', 'hMaxRequestTimes', 'hMaxReusableSecs'):
        node_dpi.span(xmux[name], 0, 1000000)
    for name in ('cMaxReuseTimes', 'maxConnections', 'hKeepAlivePeriod'):
        bounded(xmux[name], 0, 1000000)
    if xmux['maxConnections'] and any(int(n) for n in xmux['maxConcurrency'].split('-')):
        raise ValueError('XHTTP connection and concurrency limits conflict')
    # uTLS android/360 samples negotiate no h2; gRPC and XHTTP never connect.
    if transport == 'trojan-grpc' and enc['auth'] != 'off':
        raise ValueError('VLESS Encryption does not apply to Trojan')
    if transport in ('grpc', 'xhttp', 'trojan-grpc') and result['fingerprint'] in ('android', '360'):
        raise ValueError('fingerprint has no HTTP/2 for this transport')
    if transport == 'reality':
        # The original versions bundled as origin/origin2 require hybrid ML-KEM.
        # origin3 and the fork without requireMlkem accept other TLS 1.3 samples.
        if result['fingerprint'] in ('android', '360') or ((core in ('origin', 'origin2') or reality['requireMlkem'])
                and result['fingerprint'] not in ('chrome', 'firefox', 'safari')):
            raise ValueError('fingerprint incompatible with Reality ML-KEM requirements')
    for field in ('finalmask', 'dpi'):
        node_dpi.mask(result[field])
        # The node only loads the server mask. The controller checks its own core for DPI.
        if field == 'finalmask' and core == 'origin3' and result[field]['noise']['enabled'] and any(p['type'] == 'exp' for p in result[field]['noise']['list']):
            raise ValueError('noise expressions require Xray 26.9.30 or newer')
    node_dpi.sniffing(result['sniffing'], result['block_torrent'])
    return result


def raw_key(value, length):
    if not isinstance(value, str) or not re.fullmatch(r'[A-Za-z0-9_-]+', value):
        raise ValueError('invalid key encoding')
    data = base64.urlsafe_b64decode(value+'='*((-len(value)) % 4))
    if len(data) != length or base64.urlsafe_b64encode(data).decode().rstrip('=') != value:
        raise ValueError('invalid key length or encoding')
    return value


def encryption_identity(value):
    if not isinstance(value, dict) or set(value) != {'auth', 'encryption', 'decryption'} \
            or not isinstance(value['auth'], str) or value['auth'] not in ('x25519', 'mlkem768'):
        raise ValueError('invalid encryption identity')
    lengths = {'x25519': (32, 32), 'mlkem768': (64, 1184)}[value['auth']]
    for index, (field, time) in enumerate((('decryption', '600s'), ('encryption', '0rtt'))):
        prefix = 'mlkem768x25519plus.native.'+time+'.'
        if not isinstance(value[field], str) or not value[field].startswith(prefix):
            raise ValueError('invalid VLESS encryption key')
        raw_key(value[field][len(prefix):], lengths[index])
    secret, public = (base64.urlsafe_b64decode(value[field].rsplit('.', 1)[1] + '==') for field in ('decryption', 'encryption'))
    if not halves_match(value['auth'], secret, public):
        raise ValueError('VLESS encryption key halves do not match')
    return dict(value)


def halves_match(auth, secret, public):
    # Половины разных пар проходили проверку длины (аудит 07.12.2026, E03).
    # ML-KEM-768: ключ клиента целиком выводится из seed (mlkem768_public).
    if auth == 'mlkem768':
        return mlkem768_public(secret) == public
    return x25519_public(secret) == public


MLKEM_Q = 3329


def _bitrev7(value):
    return int(format(value, '07b')[::-1], 2)


MLKEM_ZETAS = [pow(17, _bitrev7(i), MLKEM_Q) for i in range(128)]
MLKEM_GAMMAS = [pow(17, 2 * _bitrev7(i) + 1, MLKEM_Q) for i in range(128)]


def _sample_ntt(seed):
    stream = hashlib.shake_128(seed).digest(840)
    coefficients, offset = [], 0
    while len(coefficients) < 256:
        if offset + 3 > len(stream):
            stream = hashlib.shake_128(seed).digest(len(stream) * 2)
        b0, b1, b2 = stream[offset:offset + 3]
        offset += 3
        for value in (b0 | ((b1 & 15) << 8), (b1 >> 4) | (b2 << 4)):
            if value < MLKEM_Q and len(coefficients) < 256:
                coefficients.append(value)
    return coefficients


def _cbd2(data):
    bits = [(data[i // 8] >> (i % 8)) & 1 for i in range(len(data) * 8)]
    return [(bits[4 * i] + bits[4 * i + 1] - bits[4 * i + 2] - bits[4 * i + 3]) % MLKEM_Q for i in range(256)]


def _ntt(poly):
    f, k, length = list(poly), 1, 128
    while length >= 2:
        for start in range(0, 256, 2 * length):
            zeta = MLKEM_ZETAS[k]
            k += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % MLKEM_Q
                f[j + length] = (f[j] - t) % MLKEM_Q
                f[j] = (f[j] + t) % MLKEM_Q
        length //= 2
    return f


def _ntt_multiply(f, g):
    h = [0] * 256
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * MLKEM_GAMMAS[i]) % MLKEM_Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % MLKEM_Q
    return h


def mlkem768_public(seed):
    # FIPS 203, K-PKE.KeyGen для ML-KEM-768 (k=3, eta1=2): seed = d‖z, как
    # у `xray mlkem768`; ключ клиента = ByteEncode12(t̂)‖rho. Сверено с выводом
    # xray на стенде; в образе ноды нет библиотеки ML-KEM.
    if len(seed) != 64:
        return b''
    digest = hashlib.sha3_512(seed[:32] + b'\x03').digest()
    rho, sigma = digest[:32], digest[32:]
    matrix = [[_sample_ntt(rho + bytes((j, i))) for j in range(3)] for i in range(3)]
    noise = [_ntt(_cbd2(hashlib.shake_256(sigma + bytes((n,))).digest(128))) for n in range(6)]
    secret, error = noise[:3], noise[3:]
    out = bytearray()
    for i in range(3):
        t = list(error[i])
        for j in range(3):
            t = [(x + y) % MLKEM_Q for x, y in zip(t, _ntt_multiply(matrix[i][j], secret[j]))]
        for n in range(0, 256, 2):
            a, b = t[n], t[n + 1]
            out += bytes((a & 255, (a >> 8) | ((b & 15) << 4), b >> 4))
    return bytes(out) + rho


def x25519_public(secret):
    # RFC 7748, лестница Монтгомери: в образе ноды нет библиотеки X25519.
    p = 2**255 - 19
    k = bytearray(secret)
    k[0] &= 248
    k[31] = (k[31] & 127) | 64
    k = int.from_bytes(k, 'little')
    x2, z2, x3, z3, swap = 1, 0, 9, 1, 0
    for t in range(254, -1, -1):
        bit = (k >> t) & 1
        if swap ^ bit:
            x2, x3, z2, z3 = x3, x2, z3, z2
        swap = bit
        a, b, c, d = x2 + z2, x2 - z2, x3 + z3, x3 - z3
        aa, bb, da, cb = a * a, b * b, d * a, c * b
        e = aa - bb
        x3, z3 = (da + cb) ** 2 % p, 9 * (da - cb) ** 2 % p
        x2, z2 = aa * bb % p, e * (aa + 121665 * e) % p
    if swap:
        x2, z2 = x3, z3
    return (x2 * pow(z2, p - 2, p) % p).to_bytes(32, 'little')


def mldsa_identity(value):
    if not isinstance(value, dict) or set(value) != {'seed', 'verify'}:
        raise ValueError('invalid ML-DSA identity')
    return {'seed': raw_key(value['seed'], 32), 'verify': raw_key(value['verify'], 1952)}


def encryption_pair(options, keys):
    enc = options['encryption']
    if enc['auth'] == 'off':
        return {'encryption': 'none', 'decryption': 'none'}
    pair = encryption_identity(keys.get('encryption'))
    if pair['auth'] != enc['auth']:
        raise ValueError('VLESS encryption keys do not match settings')
    return {field: pair[field].replace('.native.', '.'+enc['mode']+'.') for field in ('encryption', 'decryption')}


def parse_encryption_output(output, auth):
    for label, decrypt, encrypt in re.findall(r'^Authentication: (X25519|ML-KEM-768)[^\r\n]*\r?\n'
            r'"decryption": "([^"\r\n]+)"\r?\n"encryption": "([^"\r\n]+)"', output, re.M):
        selected = 'x25519' if label == 'X25519' else 'mlkem768'
        if selected == auth:
            return encryption_identity({'auth': auth, 'decryption': decrypt, 'encryption': encrypt})
    raise ValueError('core did not generate the requested encryption identity')


def smux_client(settings):
    maximum = settings['max_streams']
    result = dict(enabled=True, protocol=settings['protocol'], maxStreams=maximum,
                  maxConnections=0 if maximum else settings['max_connections'],
                  minStreams=0 if maximum else settings['min_streams'],
                  padding=settings['padding'], onlyTcp=settings['only_tcp'])
    if settings['protocol'] == 'smux' and settings['half_close'] != 'off':
        result['logicalHalfClose'] = settings['half_close']
    if settings['brutal']['enabled']:
        result['brutal-opts'] = settings['brutal'].copy()
    return result


def apply_server(inbound, options, keys):
    advanced = settings(options.get('xray', {}), options['core'], options['transport'])
    if inbound['protocol'] == 'vless':
        inbound['settings']['decryption'] = encryption_pair(advanced, keys)['decryption']
    stream = inbound['streamSettings']
    inbound['sniffing'] = node_dpi.sniffing(advanced['sniffing'], advanced['block_torrent'])
    mask = node_dpi.mask(advanced['finalmask'])
    # Обёртка fragment в ядрах XTLS не передаёт CloseWrite, а REALITY закрывает
    # запись половинно: серверный fragment рвёт подключения. В форке передача есть.
    if options['transport'] == 'reality' and options['core'] != 'fork':
        mask.pop('tcp', None)
    if mask:
        stream['finalmask'] = mask
    reality = advanced['reality']
    if options['transport'] == 'reality':
        stream['realitySettings'].update({field: reality[field] for field in ('maxTimeDiff', 'minClientVer', 'maxClientVer', 'xver')})
        if reality['mldsa']:
            stream['realitySettings']['mldsa65Seed'] = mldsa_identity(keys.get('mldsa'))['seed']
        if reality['requireMlkem']:
            stream['realitySettings']['requireMlkem'] = True
    if options['transport'] == 'xhttp':
        stream['xhttpSettings']['mode'] = advanced['xhttp']['mode']
        stream['xhttpSettings']['extra'] = copy.deepcopy(advanced['xhttp']['extra'])
        if advanced['xhttp']['mux']:
            stream['xhttpSettings']['extra'].update({'muxKeepAliveSecs': '20-40', 'muxKeepAliveBytes': '64-512'})
    smux = advanced['smux']
    block = {}
    if smux['enabled']:
        if smux['h2mux_frame']:
            block['h2muxMaxReadFrameSize'] = smux['h2mux_frame']
        if smux['brutal']['enabled']:
            block['brutal-opts'] = smux['brutal'].copy()
    if block:
        inbound['smux'] = block


def apply_client(outbound, options, keys):
    advanced = settings(options.get('xray', {}), options['core'], options['transport'])
    if outbound['protocol'] == 'vless':
        outbound['settings']['encryption'] = encryption_pair(advanced, keys)['encryption']
    stream = outbound['streamSettings']
    mask = node_dpi.mask(advanced['dpi'])
    if mask:
        stream['finalmask'] = mask
    security = stream['realitySettings'] if options['transport'] == 'reality' else stream['tlsSettings']
    security['fingerprint'] = advanced['fingerprint']
    if options['transport'] == 'reality':
        if advanced['reality']['mldsa']:
            security['mldsa65Verify'] = mldsa_identity(keys.get('mldsa'))['verify']
        if advanced['reality']['spiderX']:
            security['spiderX'] = advanced['reality']['spiderX']
    if advanced['smux']['enabled']:
        outbound['smux'] = smux_client(advanced['smux'])
    if options['transport'] == 'xhttp':
        stream['xhttpSettings']['mode'] = advanced['xhttp']['mode']
        stream['xhttpSettings']['extra'] = copy.deepcopy(advanced['xhttp']['extra'])
        # mux и smux на одном выходе ядро запрещает; как у основного бота
        # (applyClientSmux), включённый SMUX важнее.
        if advanced['xhttp']['mux'] and not advanced['smux']['enabled']:
            outbound['mux'] = {'enabled': True, 'concurrency': 8, 'xudpConcurrency': 16, 'xudpProxyUDP443': 'allow'}


def compact_mask(encoded):
    """A literal packet may use fewer URI bytes as Base64. Leave the JSON profile intact."""
    mask = json.loads(encoded)
    for layer in mask.get('udp', []):
        for item in layer['settings']['noise']:
            if item.get('type') not in ('hex', 'str'):
                continue
            packet = item['packet']
            raw = bytes.fromhex(packet) if item['type'] == 'hex' else packet.encode()
            candidate = base64.b64encode(raw).decode()
            if len(quote_plus(candidate)) + 3 < len(quote_plus(json.dumps(packet)[1:-1])):
                item.update(type='base64', packet=candidate)
    return json.dumps(mask, separators=(',', ':'))


def link_parameters(options, keys):
    advanced = settings(options.get('xray', {}), options['core'], options['transport'])
    result = {'fp': advanced['fingerprint']}
    if options['transport'] != 'trojan-grpc':
        result['encryption'] = encryption_pair(advanced, keys)['encryption']
    if options['transport'] == 'reality':
        if advanced['reality']['mldsa']:
            result['pqv'] = mldsa_identity(keys.get('mldsa'))['verify']
        if advanced['reality']['spiderX']:
            result['spx'] = advanced['reality']['spiderX']
    if options['transport'] == 'xhttp':
        result['mode'] = advanced['xhttp']['mode']
        result['extra'] = json.dumps(advanced['xhttp']['extra'], separators=(',', ':'))
    # FinalMask клиента — поле fm формата ссылок XTLS: без него URI и повторный
    # импорт теряли маски, которые JSON-профиль сохраняет (аудит 07.12.2026, D07).
    mask = node_dpi.mask(advanced['dpi'])
    if mask:
        result['fm'] = json.dumps(mask, separators=(',', ':'))
    # SMUX and Mux.Cool have no standard vless URI representation. JSON carries them.
    return result
