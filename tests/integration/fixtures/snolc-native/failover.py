"""Run the client from the exported ZIP against two synthetic DNS answers."""
import json
import os
from pathlib import Path
import runpy
import signal
import socket
import subprocess
import sys
import tempfile
import time


def client_process(client, root, port, first, second):
    lookup = socket.getaddrinfo
    def resolve(host, remote_port, *args, **kwargs):
        if host != 'failover.snolc.test':
            return lookup(host, remote_port, *args, **kwargs)
        with (root/'lookups').open('a') as count:
            count.write('1\n')
        return lookup(first, remote_port, *args, **kwargs) + lookup(second, remote_port, *args, **kwargs)
    socket.getaddrinfo = resolve
    sys.path.insert(0, str(client))
    sys.argv = ['client.py', '--profile', str(root/'profile.json'), '--directory', str(root), '--socks-port', str(port)]
    runpy.run_path(str(client/'client.py'), run_name='__main__')


def check_failover(client, target, first='198.51.100.254', timeout=40):
    client = Path(client).resolve()
    profile = json.loads((client/'profile.json').read_bytes())
    second = profile['server']['host']
    profile['server']['host'] = 'failover.snolc.test'
    with tempfile.TemporaryDirectory() as folder:
        root = Path(folder)
        (root/'profile.json').write_text(json.dumps(profile))
        for name in ('bin', 'packages'):
            (root/name).symlink_to(client/'runtime'/name, target_is_directory=True)
        with socket.socket() as reservation:
            reservation.bind(('127.0.0.1', 0))
            port = reservation.getsockname()[1]
        proc = subprocess.Popen([sys.executable, __file__, '--client', client, root, str(port), first, second],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        received = False
        try:
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline and proc.poll() is None:
                reply = subprocess.run(['curl', '--silent', '--fail', '--noproxy', '', '--max-time', '2',
                                        '--socks5-hostname', f'127.0.0.1:{port}', f'http://{target}:8082/bytes/16'],
                                       capture_output=True)
                if reply.returncode == 0 and reply.stdout == b'S'*16:
                    received = True
                    break
                time.sleep(.25)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGTERM)
            proc.wait(timeout=8)
        count = len((root/'lookups').read_text().splitlines()) if (root/'lookups').is_file() else 0
        return {'received': received, 'lookups': count, 'ok': received and count >= 2}


if __name__ == '__main__':
    if sys.argv[1] == '--client':
        client_process(Path(sys.argv[2]), Path(sys.argv[3]), *sys.argv[4:])
    else:
        result = check_failover(*sys.argv[1:])
        print(json.dumps(result))
        raise SystemExit(0 if result['ok'] else 1)
