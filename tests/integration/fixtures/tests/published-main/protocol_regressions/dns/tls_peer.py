"""Independent TLS observation for the isolated certificate-rotation fixture."""
import socket
import ssl
import time
from pathlib import Path


def leaf(path):
    pem = Path(path).read_text(encoding='ascii').lstrip()
    end = '-----END CERTIFICATE-----'
    return ssl.PEM_cert_to_DER_cert(pem[:pem.index(end) + len(end)])


def observe(address, port, name, installed_file, previous_file, phase, *, timeout=4):
    if phase not in ('control', 'recover', 'fault'):
        raise ValueError('unknown TLS test phase')
    installed, previous = leaf(installed_file), leaf(previous_file)
    if installed == previous:
        raise ValueError('rotation requires two distinct fixture certificates')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    # Locally issued certificates: compare the complete peer leaf to the fixture files.
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    counts = dict.fromkeys(('installed', 'previous', 'other', 'unavailable'), 0)
    last, consecutive = None, 0
    deadline = time.monotonic() + timeout
    while (remaining := deadline - time.monotonic()) > 0:
        state = 'unavailable'
        try:
            with socket.create_connection((address, port), timeout=min(1, remaining)) as sock:
                sock.settimeout(min(1, max(.001, deadline - time.monotonic())))
                with context.wrap_socket(sock, server_hostname=name) as channel:
                    certificate = channel.getpeercert(binary_form=True)
            if certificate == installed:
                state = 'installed'
            elif certificate == previous:
                state = 'previous'
            else:
                state = 'other'
        except OSError:
            pass
        counts[state] += 1
        consecutive = consecutive + 1 if state == last else 1
        last = state
        if phase == 'fault':
            # An unexpectedly updated peer in either fault sample must remain visible.
            if sum(counts.values()) == 2:
                break
        elif state == 'installed' and consecutive >= 2:
            break
        time.sleep(min(.15, max(0, deadline - time.monotonic())))
    return {'served_matches_file': last == 'installed' and consecutive >= 2,
            'served_is_old': last == 'previous' and consecutive >= 2, 'observations': counts}
