"""Passerelle du banc isolé. Le pair routé s'exécute dans un autre processus avec sa propre liaison."""
import gzip
import json
import secrets
import socket
import struct
import subprocess
import sys
import time
from pathlib import Path
from ipaddress import ip_address
from pair_ipv4 import Pair as Base, LOCAL, PEER, receive, checksum
from pair_socle import discover, LINKS
from pair_udp import packet as udp
from pair_tcp import Flow, packet as tcp_packet, parse as read_tcp
GW=LINKS[1]
BACK_GW=bytes.fromhex("020000000101")
BACK_PEER=bytes.fromhex("020000000102")
def addr(v,n,far=False):
    return ip_address((f"198.51.100.{n}" if far else f"192.0.2.{n}") if v==4
                      else f"2001:db8:{2 if far else 1}::{n}").packed
def header(f):
    if len(f)<60:raise ValueError("Ethernet")
    if f[12:14]==b"\x08\x00":
        end=14+int.from_bytes(f[16:18],"big")
        if f[14]!=69 or checksum(f[14:34]) or end>len(f) or any(f[end:]):raise ValueError("IPv4")
        return 4,f[26:30],f[30:34],f[23],f[34:end],f[22]
    if f[12:14]==b"\x86\xdd":
        if f[14]>>4!=6 or len(f)!=54+int.from_bytes(f[18:20],"big"):raise ValueError("IPv6")
        return 6,f[22:38],f[38:54],f[20],f[54:],f[21]
    return None
def datagram(f):
    v,src,dst,proto,b,ttl=header(f)
    if proto!=17 or len(b)<8:raise ValueError("UDP")
    sp,dp,n,c=struct.unpack_from("!HHHH",b)
    pseudo=src+dst+(struct.pack("!BBH",0,17,n) if v==4 else struct.pack("!I3xB",n,17))
    if n!=len(b) or not c or checksum(pseudo+b):raise ValueError("checksum UDP")
    return v,src,dst,sp,dp,b[8:],ttl
def forward(f,src,dst):
    v,_,_,_,_,hop=header(f)
    if hop<=1:raise ValueError("TTL expiré")
    b=bytearray(f);b[:12]=dst+src
    if v==4:
        b[22]-=1;b[24:26]=b"\0\0";b[24:26]=struct.pack("!H",checksum(b[14:34]))
    else:b[21]-=1
    return bytes(b)
def pcap(path):
    fp=gzip.open(path,"xb");fp.write(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1));return fp
def record(fp,f):
    us=time.time_ns()//1000
    fp.write(struct.pack("<IIII",us//1000000,us%1000000,len(f),len(f))+f)
def remote_stream(flows, v, src, dst, body):
    sport, dport, seq, ack, offset, flags, _, _, urgent = struct.unpack_from("!HHIIBBHHH", body)
    n = len(body)
    pseudo = src+dst+(struct.pack("!BBH", 0, 6, n) if v==4 else struct.pack("!I3xB", n, 6))
    if checksum(pseudo+body) or urgent or not 20<=offset//4<=n or offset&15 or dport!=43100:
        raise ValueError("segment TCP du pair routé")
    data=body[offset//4:]
    key=(src,sport)
    if flags==2:
        isn=secrets.randbits(30)
        flows[key]=(seq+1 & 0xffffffff,isn+1)
        sequence,expected,reply_flags=isn,flows[key][0],18
    else:
        expected,sequence=flows[key]
        if seq!=expected or ack!=sequence:
            raise ValueError("séquence du pair TCP routé")
        if not data:
            return None
        expected=(seq+len(data)) & 0xffffffff
        if data==b"done":
            reply_flags, data=20,b""
            del flows[key]
        else:
            reply_flags=16
            flows[key]=expected,(sequence+len(data)) & 0xffffffff
    return tcp_packet(v,sport,sequence,expected,reply_flags,data,ips=(src,dst),macs=(BACK_GW,BACK_PEER))

def far_endpoint(fd,path):
    flows={}
    with socket.socket(fileno=fd) as link,pcap(path) as trace:
        while (f:=link.recv(1515)):
            record(trace,f)
            v,src,dst,proto,body,ttl=header(f)
            if f[:12]!=BACK_PEER+BACK_GW or dst!=addr(v,2,True) or ttl!=63:
                raise ValueError("routage aller")
            if proto==6:
                reply=remote_stream(flows,v,src,dst,body)
            else:
                _,_,_,sp,dp,msg,_=datagram(f)
                if dp!=43000:raise ValueError("port UDP du pair routé")
                reply=udp(BACK_PEER,BACK_GW,dst,src,dp,sp,b"\xa7"+msg)
            if reply is not None:
                record(trace,reply)
            link.send(reply or b"-")
        if flows:raise ValueError("flux TCP routé encore ouvert")
class Pair(Base):
    def run(self):
        flows={};child=None
        try:
            with self.sock.makefile("rb") as stream,pcap(self.out/"pair.pcap.gz") as trace, \
                    _backend(self.out) as backend:
                child,back=backend
                def inject(f):
                    record(trace,f);self.sock.sendall(struct.pack("!I",len(f))+f);self.rx_seul+=1
                for v in (4,6):flows[v]=Flow(v,42101 if self.cas==f"config{v}" else 42102,inject)
                while (f:=receive(stream)) is not None:
                    record(trace,f);self.frames+=1;self.octets+=len(f)
                    found=False
                    for v in (4,6):
                        for local in (1,4):
                            for who,mac in ((2,PEER),(3,GW)):
                                s,d=addr(v,local),addr(v,who)
                                if f==discover(LOCAL,mac,s,d,False):
                                    inject(discover(mac,LOCAL,d,s,True));found=True
                    if found:continue
                    head=header(f)
                    if not head:raise ValueError("protocole")
                    v,src,dst,proto,_,_=head
                    if f[:12]==GW+LOCAL and dst==addr(v,2,True):
                        back.send(forward(f,BACK_GW,BACK_PEER))
                        response=back.recv(1515)
                        if response!=b"-":inject(forward(response,GW,LOCAL))
                        continue
                    if proto==6:
                        family,port,*segment=read_tcp(f)
                        if port!=flows[family].port:raise ValueError("port TCP")
                        flows[family].process(*segment);continue
                    if proto!=17:raise ValueError("transport inattendu")
                    v,src,dst,sp,dp,msg,ttl=datagram(f)
                    if src not in (addr(v,1),addr(v,4)) or not 49152<=sp<=49167 or dp!=43000 or ttl!=64:raise ValueError("UDP hors délégation")
                    if f[:12]==PEER+LOCAL and dst==addr(v,2):
                        inject(udp(PEER,LOCAL,dst,src,dp,sp,b"\xa7"+msg))
                        if msg==b"BREADY":
                            if flows[v].active_guest:raise ValueError("famille listener")
                            flows[v].send(2,seq=flows[v].iss);flows[v].send(2,seq=flows[v].iss)
                    else:raise ValueError("prochain saut UDP")
            if not all(f.finished for f in flows.values()):raise ValueError("TCP incomplet")
        except Exception as exc:self.error=repr(exc)
        finally:
            self.events=[f.result() for f in flows.values()]
            (self.out/"tcp.json").write_text(json.dumps(self.events,indent=2)+"\n")
from contextlib import contextmanager
@contextmanager
def _backend(out):
    with _channels() as (a,b):
        proc=subprocess.Popen([sys.executable,"-B",__file__,str(b.fileno()),str(out/"arriere.pcap.gz")],pass_fds=[b.fileno()])
        b.close();a.settimeout(5)
        try:yield proc,a
        finally:
            try:
                a.send(b"");proc.wait(timeout=3)
            finally:
                if proc.poll() is None:proc.kill();proc.wait()
            if proc.returncode:raise ValueError("arrêt du pair routé")
@contextmanager
def _channels():
    a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_DGRAM)
    with a,b:yield a,b
if __name__=="__main__":far_endpoint(int(sys.argv[1]),Path(sys.argv[2]))
