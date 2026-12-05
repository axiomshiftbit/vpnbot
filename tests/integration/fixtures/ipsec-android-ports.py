#!/usr/bin/env python3
"""Run a VPNBot .sswan port through a real strongSwan CHILD SA on an internal Docker network."""
import argparse
import json
import re
import secrets
import subprocess
import uuid
from pathlib import Path
from tunnel_fixture_php import php_in_image

parser = argparse.ArgumentParser()
parser.add_argument('--source', type=Path, default=Path(__file__).resolve().parents[3])
parser.add_argument('--image', required=True, help='already available VPNBot IPsec image by digest')
parser.add_argument('--php-image', help='run the profile exporter with release PHP')
args = parser.parse_args()
if '@sha256:' not in args.image:
    parser.error('immutable IPsec image required')
name = 'vpnbot-ike-ports-' + uuid.uuid4().hex[:9]
net = name + '-net'
created = []
psk = secrets.token_hex(32)
bot = """
require $argv[1].'/app/bot.php';
class PortProfile extends Bot {
    public $port;
    public function __construct() { $this->input=['from'=>1,'chat'=>1]; }
    public function getIkev2Users() { return ['test'=>['pass'=>'fixture']]; }
    public function ikev2CaB64() { return base64_encode('fixture'); }
    public function ipsecHost() { return 'vpn.example.test'; }
    public function sendFile($chat,$file,$caption=false,$to=false) {
        $this->port=json_decode($file->data,true,512,JSON_THROW_ON_ERROR)['remote']['port'] ?? 500;
    }
}
putenv('IPSECIKEPORT='.$argv[2]);putenv('IPSECNATTPORT='.$argv[3]);
$b=new PortProfile(); if (!$b->sendIkev2Sswan('test')) exit(1); echo (int)$b->port;
"""
startup = (args.source/'scripts/start_ipsec.sh').read_text()
port_env = re.search(r'^IKE_PORT=.*\nNATT_PORT=.*$',startup,re.M)[0]
block = re.search(r'^cat > /etc/strongswan\.d/vpnbot-ports\.conf (<<EOF\n.*?^EOF)$',startup,re.M|re.S)[1]


def run(*argv, body=None, checked=True, timeout=20):
    p = subprocess.run(argv, input=body, text=True, capture_output=True, timeout=timeout)
    if checked and p.returncode:
        raise RuntimeError(f'{argv[0]} {argv[1]} did not complete ({p.returncode})')
    return p


def inside(c,*argv,**kwargs):
    return run('docker','exec','-i',c,*argv,**kwargs)


def write(c,dest,body):
    inside(c,'sh','-c','umask 077; cat > "$1"','sh',dest,body=body)


def peer(c,ike,natt):
    run('docker','run','--pull','never','--name',c,'--label','vpnbot-test='+name,'--network',net,
        '--cap-add','NET_ADMIN','--cpus','1','--memory','160m','--pids-limit','96','--entrypoint','sleep','-d',args.image,'180')
    created.append(c)
    ports = run('env','-i','PATH=/bin:/usr/bin','IPSECIKEPORT='+str(ike),'IPSECNATTPORT='+str(natt),
                'sh','-c',port_env+'\ncat '+block).stdout
    write(c,'/etc/strongswan.d/vpnbot-ports.conf',ports)
    run('docker','exec','-d',c,'sh','-c','exec /usr/lib/strongswan/charon >/dev/null 2>&1')
    inside(c,'sh','-c','for i in $(seq 1 40); do swanctl --stats >/dev/null 2>&1 && exit 0; sleep .1; done; exit 1')
    return run('docker','inspect','--format','{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',c).stdout.strip()


def connect(c,local,remote,client,port):
    a,b=('client','server') if client else ('server','client')
    ips={'client':'192.0.2.84','server':'192.0.2.43'}
    inside(c,'ip','addr','add',ips[a]+'/32','dev','lo')
    inside(c,'ip','route','replace',ips[b]+'/32','via',remote,'dev','eth0','src',ips[a])
    # Mobile clients use a non-500 source for a custom destination. An initiator
    # starting on 500 may float the destination back to 4500 before its first packet.
    source_port='local_port = 4500' if client and port!=500 else ''
    cfg=f"""
connections {{
 audit {{
  version = 2
  local_addrs = {local}
  remote_addrs = {remote}
  remote_port = {port}
  {source_port}
  mobike = no
  encap = yes
  proposals = aes256gcm16-prfsha384-ecp384
  local {{
   auth = psk
   id = @{a}.example.test
  }}
  remote {{
   auth = psk
   id = @{b}.example.test
  }}
  children {{
   inside {{
    local_ts = {ips[a]}/32
    remote_ts = {ips[b]}/32
    esp_proposals = aes256gcm16
   }}
  }}
 }}
}}
secrets {{
 ike-fixture {{
  id-1 = @client.example.test
  id-2 = @server.example.test
  secret = {psk}
 }}
}}
"""
    write(c,'/tmp/ports-swanctl.conf',cfg)
    inside(c,'swanctl','--load-all','--file','/tmp/ports-swanctl.conf','--noprompt')


def counter(c):
    # No packet capture or session keys. Let swanctl return only CHILD_SA traffic counters.
    body=inside(c,'sh','-c',"""swanctl --list-sas 2>/dev/null | awk '/^[[:space:]]*(in|out)[[:space:]]+[0-9A-Fa-f]+,/ {print $1,$5}'""").stdout
    return {way:int(n) for way,n in re.findall(r'^(in|out) (\d+)$',body,re.M)}


def traffic(ike,natt,port):
    server,client=name+'-s',name+'-c'
    s=peer(server,ike,natt)
    c=peer(client,19500 if port!=500 else 500,4500)
    try:
        connect(server,s,c,False,500)
        connect(client,c,s,True,port)
        for dport in {port,500,4500}:
            inside(server,'iptables','-w','-t','mangle','-A','INPUT','-p','udp','--dport',str(dport))
        agreement=inside(client,'swanctl','--initiate','--child','inside','--timeout','6',checked=False).returncode==0
        ping=inside(client,'ping','-n','-I','192.0.2.84','-W','1','-c','2','192.0.2.43',checked=False).returncode==0
        counts=inside(server,'iptables','-w','-t','mangle','-L','INPUT','-n','-v','-x').stdout
        dest={int(pt):int(n) for n,pt in re.findall(r'^\s*(\d+)\s+\d+\s+.*?\bdpt:(\d+)\b',counts,re.M)}
        sc,cc=counter(server),counter(client)
        print(json.dumps(dict(ike=ike,natt=natt,profile_port=port,child_installed=agreement,server=sc,client=cc,udp_packets=dest,ping=ping)),flush=True)
        return agreement and ping and min(sc.get('in',0),cc.get('in',0))>=2 and dest.get(port,0)>0
    finally:
        for container in (client,server):
            run('docker','rm','-f',container)
            created.remove(container)


if __name__ == '__main__':
    run('docker','network','create','--internal','--label','vpnbot-test='+name,net)
    try:
        checks=[]
        for ike,natt in [(500,4500),(1500,14500)]:
            php = php_in_image(args.php_image,args.source) if args.php_image else ['php']
            source = '/src' if args.php_image else str(args.source.resolve())
            port=int(run(*php,'-r',bot,source,str(ike),str(natt)).stdout)
            checks.append(traffic(ike,natt,port))
        if not all(checks): raise SystemExit(1)
    finally:
        for container in reversed(created): run('docker','rm','-f',container,checked=False)
        run('docker','network','rm',net)
