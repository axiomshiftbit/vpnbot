"""Linux: unshare --net python3 run.py <checkout> <sing-box> [mihomo]."""
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        self.server.requests += 1
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'tuic-echo')

    def log_message(self, *_):
        pass


@contextmanager
def instance(binary, config, env, engine='singbox'):
    with config.with_suffix('.log').open('wb') as log:
        command = [binary, 'run', '-c', config] if engine == 'singbox' else [
            binary, '-d', config.parent/'mihomo-state', '-f', config]
        proc = subprocess.Popen(command, stdout=log, stderr=log, env=env)
        try:
            yield proc
        finally:
            proc.terminate()
            proc.wait(timeout=5)


def exercise(checkout, server_binary, client_binary, engine, case, alpn, mismatch, echo):
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN=tuic.example.test', '-addext', 'subjectAltName=DNS:tuic.example.test',
                    '-keyout', case/'key.pem', '-out', case/'cert.pem'], stdout=subprocess.DEVNULL,
                   stderr=subprocess.DEVNULL, check=True)
    subprocess.run(['php', Path(__file__).with_name('generate.php'), checkout, case, alpn], check=True)
    client = case / ('client.json' if engine == 'singbox' else 'mihomo.json')
    if mismatch:
        config = json.loads(client.read_bytes())
        tls = config['outbounds'][0]['tls'] if engine == 'singbox' else config['proxies'][0]
        tls['alpn'] = ['incompatible-control']
        client.write_text(json.dumps(config))
    env = dict(os.environ, SSL_CERT_FILE=str(case / 'cert.pem'))
    before = echo.requests
    with instance(server_binary, case/'server.json', env) as server, instance(client_binary, client, env, engine) as proxy:
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if server.poll() is not None or proxy.poll() is not None:
                raise RuntimeError('native startup failed')
            try:
                with socket.create_connection(('127.0.0.1', 1080), timeout=.2):
                    break
            except OSError:
                time.sleep(.1)
        reply = subprocess.run(['curl', '--silent', '--noproxy', '', '--fail', '--max-time', '4',
                                '--socks5-hostname', '127.0.0.1:1080',
                                f'http://{echo.server_address[0]}:{echo.server_port}/'], capture_output=True)
    received = echo.requests - before
    logs = client.with_suffix('.log').read_bytes().lower() + (case/'server.log').read_bytes().lower()
    alpn_alert = b'application protocol' in logs or b'no_application_protocol' in logs
    ok = (reply.returncode != 0 and received == 0 and alpn_alert) if mismatch else (
        reply.returncode == 0 and reply.stdout == b'tuic-echo' and received == 1)
    print(json.dumps({'engine': engine, 'server_alpn': alpn, 'mismatched_control': mismatch, 'requests': received,
                      'alpn_alert': alpn_alert, 'ok': ok}), flush=True)
    return ok


def main():
    checkout, binary, *other = (Path(arg).resolve() for arg in sys.argv[1:])
    clients = {'singbox': binary}
    if other:
        clients['mihomo'], = other
    # This fixture assigns its test target to lo. It must own an empty network namespace.
    if [name for _, name in socket.if_nameindex()] != ['lo'] or subprocess.check_output(['ip', 'route', 'show', 'default']):
        raise RuntimeError('run in a new network namespace')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    address = '192.0.2.73'
    subprocess.run(['ip', 'address', 'add', address + '/32', 'dev', 'lo'], check=True)
    try:
        with tempfile.TemporaryDirectory() as folder, ThreadingHTTPServer((address, 0), Echo) as echo:
            echo.requests = 0
            thread = threading.Thread(target=echo.serve_forever)
            thread.start()
            try:
                results = []
                for engine, client in clients.items():
                    for index, (alpn, mismatch) in enumerate([('h3', False), ('h2', False), ('h2', True)]):
                        case = Path(folder) / f'{engine}-{index}'
                        case.mkdir(mode=0o700)
                        results.append(exercise(checkout, binary, client, engine, case, alpn, mismatch, echo))
                return 0 if all(results) else 1
            finally:
                echo.shutdown(); thread.join()
    finally:
        subprocess.run(['ip', 'address', 'delete', address + '/32', 'dev', 'lo'], check=True)


if __name__ == '__main__':
    raise SystemExit(main())
