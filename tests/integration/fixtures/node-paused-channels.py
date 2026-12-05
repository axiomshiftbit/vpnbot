#!/usr/bin/env python3
"""Observe real UDP DNAT counters for saved node channels inside a disposable Linux network namespace."""
import argparse
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time

parser=argparse.ArgumentParser()
parser.add_argument('--source',type=Path,required=True)
args=parser.parse_args()
if os.geteuid()!=0 or os.readlink('/proc/self/ns/net')==os.readlink('/proc/1/ns/net'):
    raise SystemExit('Run as root in a disposable network namespace')
# The test fixture supplies identities. The selected snapshot supplies the real manager and config generator.
sys.path[:0]=[str(args.source.resolve()/'scripts'),str(Path(__file__).resolve().parents[2])]
import node_config
import node_manager
import node_wg
import node_awg
from node_paused_channels_test import paused_node, HOST

def command(*args,data=None):
    p=subprocess.run(args,input=data,text=True,capture_output=True,timeout=8)
    if p.returncode:
        raise RuntimeError(str(args[0])+' command failed')
    return p.stdout

node,source=HOST['public4'],HOST['sources'][0]
device=HOST['interface']
peer=subprocess.Popen(['unshare','-n','sleep','90'],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
srv=[]
try:
    for _ in range(30):
        if os.readlink('/proc/self/ns/net')!=os.readlink('/proc/'+str(peer.pid)+'/ns/net'): break
        time.sleep(.05)
    if os.readlink('/proc/self/ns/net')==os.readlink('/proc/'+str(peer.pid)+'/ns/net'): raise RuntimeError('peer network namespace not isolated')
    pfx=['nsenter','-t',str(peer.pid),'-n']
    command('ip','link','add',device,'type','veth','peer','name','peer0')
    command('ip','link','set','peer0','netns',str(peer.pid))
    for prefix,dev,addr in [([],device,node),(pfx,'peer0',source)]:
        command(*prefix,'ip','link','set','lo','up'); command(*prefix,'ip','link','set',dev,'up')
        command(*prefix,'ip','address','add',addr+'/24','dev',dev)
    def echo(sock):
        try:
            while True:
                data,origin=sock.recvfrom(64)
                if data==b'probe': sock.sendto(b'ok',origin)
        except OSError: pass
    for module in (node_wg,node_awg):
        sock=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);sock.bind((node,module.LISTEN_PORT));srv.append(sock)
        threading.Thread(target=echo,args=(sock,),daemon=True).start()
    probe="""
import socket,sys
s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((sys.argv[2],int(sys.argv[4])));s.settimeout(.35)
try:
 s.sendto(b'probe',(sys.argv[1],int(sys.argv[3])));print(int(s.recv(8)==b'ok'))
except OSError: print(0)
"""
    command('nft','add','table','ip','audit')
    all_ok=True
    with tempfile.TemporaryDirectory() as tmp:
        store,service,peers=paused_node(tmp)
        # node_manager_test may configure its own imports. Force the manager from --source.
        service=node_manager.Manager(store,service.runtime)
        vless={'id':'33333333-3333-4333-8333-333333333333','name':'new','enabled':True}
        for idx,(operation,payload,want) in enumerate([('initial',None,(0,0)),('vless',peers+[vless],(0,0)),
                             ('enable-wg',[peers[0]|{'enabled':True},peers[1]],(1,0)),
                             ('enable-awg',[peers[0]|{'enabled':True},peers[1]|{'enabled':True}],(1,1))]):
            if payload is not None:
                service.execute({'operation':'peers','value':payload})
                store.confirm(store.pending()['nonce'])
            options=store.load()['options']
            rules=[line.replace(' dnat ip to ',' counter dnat ip to ') for line in node_config.firewall(options,HOST).splitlines()
                   if 'udp dport' in line and ' dnat ip to ' in line and 'ip saddr @my_server4' in line]
            # Preserve generated NAT selectors and targets, adding only a packet counter.
            conf='delete table ip audit\ntable ip audit {\nset my_server4 { type ipv4_addr; elements = { '+source+' }; }\nchain input { type nat hook prerouting priority dstnat; policy accept;\n'+'\n'.join(rules)+'\n}\n}\n'
            command('nft','-f','-',data=conf)
            replies=[int(command(*pfx,sys.executable,'-c',probe,node,source,str(m.PORT),str(28000+idx*2+i))) for i,m in enumerate((node_wg,node_awg))]
            counts={node_wg.PORT:0,node_awg.PORT:0}
            for rule in json.loads(command('nft','-j','list','chain','ip','audit','input'))['nftables']:
                terms=rule.get('rule',{}).get('expr',[])
                port=next((t['match']['right'] for t in terms if t.get('match',{}).get('left',{}).get('payload',{}).get('field')=='dport'),None)
                if port in counts: counts[port]=sum(t.get('counter',{}).get('packets',0) for t in terms)
            values=[counts[node_wg.PORT],counts[node_awg.PORT]]
            print(json.dumps({'operation':operation,'wg_awg_echo':replies,'wg_awg_dnat_packets':values}),flush=True)
            all_ok &= values==list(want) and replies==list(want)
    if not all_ok: sys.exit(1)
finally:
    for sock in srv: sock.close()
    peer.terminate();peer.wait(timeout=4)
