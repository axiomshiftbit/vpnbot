"""Public HTTP checks through the test client's actual tunnel."""
from functools import partial
from ipaddress import IPv4Address
import os
import subprocess


ORIGINS = (
    ('mozilla', 'firefox-portal-detection.com/success.txt', b'success'),
    ('apple', 'captive.apple.com/hotspot-detect.html',
     b'<html><head><title>success</title></head><body>success</body></html>'),
)


WG_CURL = ('docker', 'exec', 'vpnbot-audit-wgclient', 'curl', '-q', '-4',
           '--interface', 'audit', '--noproxy', '*')


def request(scheme, path, timeout, address=None, *, command=WG_CURL):
    cmd = [*command, '--silent', '--show-error', '--max-time', str(timeout),
           '--max-filesize', '4096', '--write-out', '\n%{http_code} %{remote_ip}']
    if address is not None:
        host = path.partition('/')[0]
        port = 443 if scheme == 'https' else 80
        cmd.extend(['--resolve', f'{host}:{port}:{address}'])
    try:
        result = subprocess.run(cmd + [scheme + '://' + path], capture_output=True, timeout=timeout + 5)
    except subprocess.TimeoutExpired:
        # curl has its own deadline. A stalled Docker exec interrupts the fixture.
        raise SystemExit(os.EX_TEMPFAIL) from None
    body, _, metadata = result.stdout.rpartition(b'\n')
    status, _, peer = metadata.partition(b' ')
    return result.returncode, status, peer, body.strip().lower()


def public_peer(scheme, timeout, fetch):
    for name, path, expected in ORIGINS:
        code, status, peer, body = fetch(scheme, path, timeout)
        if code == 0 and status == b'200' and body == expected:
            try:
                return path, IPv4Address(peer.decode('ascii'))
            except ValueError:
                continue
        http_status = int(status) if len(status) == 3 and status.isdigit() else 0
        print(f'Connectivity {scheme} via {name}: curl={code} HTTP={http_status}', flush=True)
    return None


def socks_transfer(container, scheme='https', timeout=12):
    if scheme not in ('http', 'https'):
        raise ValueError('unknown HTTP scheme')
    command = ('docker', 'exec', container, 'curl', '-q', '-4',
               '--socks5-hostname', '127.0.0.1:1089', '--noproxy', '')
    # curl reports the SOCKS peer here. The proxy resolves the public name.
    return public_peer(scheme, timeout, partial(request, command=command)) is not None


class WireGuardConnectivity:
    def __init__(self):
        self.confirmed = {}

    def transfer(self, scheme='https', *, blocked=False, timeout=8):
        if scheme not in ('http', 'https'):
            raise ValueError('unknown HTTP scheme')
        if blocked:
            if scheme not in self.confirmed:
                return False
            path, address = self.confirmed[scheme]
            code, status, _, _ = request(scheme, path, timeout, address)
            # Use the address actually reached. DNS failure, a bad certificate or
            # any HTTP response cannot prove that the disabled tunnel denied traffic.
            return code in (7, 28) and status == b'000'
        self.confirmed.pop(scheme, None)
        peer = public_peer(scheme, timeout, request)
        if peer is None:
            return False
        self.confirmed[scheme] = peer
        return True
