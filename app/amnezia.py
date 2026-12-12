import base64
import sys
import zlib

data = sys.stdin.read().strip().encode()
# Формат qCompress содержит длину в байтах перед потоком zlib.
packed = len(data).to_bytes(4, 'big') + (zlib.compress(data) if data else b'')
print('vpn://' + base64.urlsafe_b64encode(packed).rstrip(b'=').decode('ascii'))
