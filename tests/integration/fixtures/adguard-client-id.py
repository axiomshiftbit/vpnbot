#!/usr/bin/env python3
"""Run AdGuard Home through a real ClientID ACL save failure and retry in a loopback-only namespace."""
import argparse
import json
from pathlib import Path
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from tunnel_fixture_php import php_in_image

parser=argparse.ArgumentParser()
parser.add_argument('--source',type=Path,default=Path(__file__).resolve().parents[3])
parser.add_argument('--image',required=True)
parser.add_argument('--php-image',help='run ClientID changes with release PHP')
args=parser.parse_args()
if '@sha256:' not in args.image: parser.error('immutable AdGuard image required')
label='vpnbot-ad-client-'+uuid.uuid4().hex[:10]
helper=Path(__file__).with_suffix('.php')
def invoke(*argv,checked=True):
    p=subprocess.run(argv,capture_output=True,text=True,timeout=20)
    if checked and p.returncode: raise RuntimeError(f'{argv[0]} failed with {p.returncode}')
    return p


class AdguardProcess(socketserver.StreamRequestHandler):
    """Allow only the two fixture lifecycle calls expected by the bot."""
    def handle(self):
        command = self.rfile.readline(16).strip()
        if command == b'stop':
            result = invoke('docker','exec',label,'sh','-c',
                'p=$(pidof AdGuardHome) || exit 0; kill -TERM "$p" || exit 1; '
                'for i in $(seq 1 80); do kill -0 "$p" 2>/dev/null || exit 0; sleep .1; done; exit 1', checked=False)
        elif command == b'start':
            result = invoke('docker','exec','-d',label,'/opt/adguardhome/AdGuardHome','--no-check-update',
                            '-c','/fixture/AdGuardHome.yaml','-w','/tmp/agh-work', checked=False)
        else:
            self.wfile.write(b'error\n')
            return
        self.wfile.write(b'ok\n' if result.returncode == 0 else b'error\n')

upstream="""
import socket,struct
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM)
s.bind(('127.0.0.1',1054))
while True:
 q,sender=s.recvfrom(4096)
 end=q.index(b'\\0',12)+5
 a=q[:2]+struct.pack('!HHHHH',0x8180,1,1,0,0)+q[12:end]+b'\\xc0\\x0c'+struct.pack('!HHIH',1,1,60,4)+socket.inet_aton('192.0.2.77')
 s.sendto(a,sender)
"""
query="""
import http.client,ssl,socket,struct,sys
q=struct.pack('!HHHHHH',7,0x0100,1,0,0,0)+b'\\x07fixture\\x07example\\x00'+struct.pack('!HH',1,1)
try:
 c=http.client.HTTPSConnection('127.0.0.1',3443,timeout=1,context=ssl.create_default_context(cafile=sys.argv[1]))
 c.request('POST','/dns-query/'+sys.argv[2],body=q,headers={'Content-Type':'application/dns-message'})
 r=c.getresponse();body=r.read(1024)
 print(0 if r.status==200 and len(body)>=12 and body[3]&15==0 and socket.inet_aton('192.0.2.77') in body else 1)
except (OSError,http.client.HTTPException): print(2)
"""
with tempfile.TemporaryDirectory(prefix=label+'-') as tmp:
    path=Path(tmp)
    invoke('openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=dns.example.test',
           '-addext','subjectAltName=DNS:dns.example.test,IP:127.0.0.1','-keyout',str(path/'tls.key'),'-out',str(path/'tls.crt'))
    (path/'pac.json').write_text(json.dumps({'adguardkey':'fixture-old'}))
    (path/'AdGuardHome.yaml').write_text("""schema_version: 34
http:
  address: 127.0.0.1:3000
users: []
dns:
  bind_hosts: [127.0.0.1]
  port: 1053
  upstream_dns: ['127.0.0.1:1054']
  bootstrap_dns: ['127.0.0.1:1054']
  allowed_clients: ['fixture-old']
  ratelimit: 0
tls:
  enabled: true
  server_name: dns.example.test
  port_https: 3443
  port_dns_over_tls: 0
  port_dns_over_quic: 0
  certificate_path: /fixture/tls.crt
  private_key_path: /fixture/tls.key
  allow_unencrypted_doh: false
filtering:
  protection_enabled: false
""")
    invoke('docker','run','--pull','never','--rm','--name',label,'--label','vpnbot-test='+label,'--network','none','--pids-limit','80','--memory','160m',
           '--mount','type=bind,src='+tmp+',dst=/fixture','--entrypoint','sh','-d',args.image,'-c','mkdir /tmp/agh-work; exec sleep 180')
    upstream_process=None
    controller=None
    try:
        controller=socketserver.UnixStreamServer(str(path/'control.sock'),AdguardProcess)
        threading.Thread(target=controller.serve_forever,daemon=True).start()
        pid=invoke('docker','inspect','-f','{{.State.Pid}}',label).stdout.strip()
        ns=['nsenter','--target',pid,'--net',sys.executable]
        upstream_process=subprocess.Popen(ns+['-c',upstream],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        def test(client):
            for _ in range(36):
                p=invoke(*ns,'-c',query,str(path/'tls.crt'),client)
                code=int(p.stdout)
                if code!=2: return code==0
                time.sleep(.12)
            raise RuntimeError('AdGuard DoH listener did not become ready')
        def apply(mode):
            if args.php_image:
                php = php_in_image(args.php_image,args.source,[
                    f'type=bind,src={helper.resolve()},dst=/driver.php,readonly',f'type=bind,src={tmp},dst=/fixture'])
                p=invoke(*php,'/driver.php','/src','/fixture',mode)
            else:
                p=invoke('php',str(helper),str(args.source.resolve()),tmp,mode)
            return json.loads(p.stdout) if mode!='start' else {}
        apply('start'); first=test('fixture-old')
        fault=apply('fault'); kept=test('fixture-old')
        after=apply('retry'); final=test('fixture-new')
        print(json.dumps(dict(original_query=first,fault=fault,original_after_fault=kept,retry=after,reissued_query=final)),flush=True)
        if not(first and kept and final and not fault['menu_new'] and not fault['acl_new'] and after['menu_new'] and after['acl_new']): sys.exit(1)
    finally:
        if controller:
            controller.shutdown()
            controller.server_close()
        if upstream_process:
            upstream_process.terminate()
            upstream_process.wait(timeout=5)
        invoke('docker','rm','-f',label)
