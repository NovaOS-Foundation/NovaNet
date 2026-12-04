"""Pair TCP indépendant du service Rust, sur la socketpair Ethernet privée du banc."""
import gzip
import hashlib
import json
import re
import secrets
import struct
import time
from ipaddress import ip_address

from pair_ipv4 import LOCAL, PEER, Pair as Base, checksum, receive
from pair_socle import discover

SYN, ACK, FIN, RST = 2, 16, 1, 4
MASK = (1 << 32) - 1
def addresses(family):
    prefix = "192.0.2." if family == 4 else "2001:db8:1::"
    return tuple(ip_address(prefix + h).packed for h in ("1", "2"))

def packet(v, port, seq, ack, flags, data=b"", window=480, *, ips=None, macs=None, source=43100):
    guest, peer = ips if ips is not None else addresses(v)
    local_mac, peer_mac = macs if macs is not None else (LOCAL, PEER)
    opts = b"\x02\x04\x01\xe0" if flags & SYN else b""
    h = struct.pack("!HHIIBBHHH",source,port,seq & MASK,ack & MASK,(5+len(opts)//4)<<4,flags,window,0,0)
    body = h + opts + data
    n=len(body)
    pseudo = peer+guest+(struct.pack("!BBH",0,6,n) if v==4 else struct.pack("!I3xB",n,6))
    body = body[:16]+struct.pack("!H",checksum(pseudo+body))+body[18:]
    if v==4:
        h = struct.pack("!BBHHHBBH4s4s",69,0,20+n,0,0x4000,64,6,0,peer,guest)
        return (local_mac+peer_mac+b"\x08\x00"+h[:10]+struct.pack("!H",checksum(h))+h[12:]+body).ljust(60,b"\0")
    return local_mac+peer_mac+b"\x86\xdd"+struct.pack("!IHBB16s16s",6<<28,n,6,64,peer,guest)+body

def parse(f, *, distant=43100):
    v=f[14]>>4
    if v==4 and f[12:14]==b"\x08\x00" and f[23]==6:
        end=14+int.from_bytes(f[16:18],"big")
        if f[14]!=69 or checksum(f[14:34]) or end>len(f) or any(f[end:]):raise ValueError("IPv4")
        body=f[34:end];src,dst=f[26:30],f[30:34]
    elif v==6 and f[12:14]==b"\x86\xdd" and f[20]==6:
        if len(f)!=54+int.from_bytes(f[18:20],"big"):raise ValueError("IPv6")
        body=f[54:];src,dst=f[22:38],f[38:54]
    else:return None
    guest,peer=addresses(v)
    if (src,dst)!=(guest,peer) or f[:12]!=PEER+LOCAL:raise ValueError("adresses")
    n=len(body)
    pseudo=src+dst+(struct.pack("!BBH",0,6,n) if v==4 else struct.pack("!I3xB",n,6))
    if n<20 or checksum(pseudo+body):raise ValueError("checksum TCP")
    sport,dport,seq,ack,off,flags,win,_,urg=struct.unpack_from("!HHIIBBHHH",body)
    if dport!=distant or off&15 or not 20<=off//4<=n or urg:raise ValueError("en-tête TCP")
    return v,sport,seq,ack,flags,win,body[off//4:]

class Flow:
    def __init__(self,v,port,inject):
        self.v,self.port,self.inject=v,port,inject
        self.active_guest=port==42101
        self.iss=secrets.randbelow(1<<30)+1000
        self.base=self.iss+1
        self.next_guest=None
        self.isn_guest=None
        self.connected=False
        self.received=bytearray()
        self.challenge=secrets.token_bytes(1847 if self.active_guest else 1691)
        self.offered=self.acked=0
        self.negative=False
        self.zero="unused"
        self.lost=None
        self.lost_at=None
        self.retry_ns=None
        self.reordered=False
        self.finished=False
        self.fin_sent=False
        self.start_ns=time.monotonic_ns()
        self.end_ns=None

    def send(self,flags,data=b"",seq=None,window=480):
        self.inject(packet(self.v,self.port,self.base+self.offered if seq is None else seq,
                           self.next_guest or 0,flags,data,window))

    def offer(self,window):
        if self.offered!=self.acked or self.offered==len(self.challenge):return
        if self.active_guest and len(self.received)<2053:return
        n=min(256,window,len(self.challenge)-self.offered)
        if n<=0:return
        start=self.offered
        self.offered+=n
        chunk=self.challenge[start:start+n]
        if not self.reordered and n>=128:
            mid=n//2
            self.send(ACK,chunk[mid:],self.base+start+mid)
            self.send(ACK,chunk[mid:],self.base+start+mid)
            self.send(ACK,chunk[:mid],self.base+start)
            self.reordered=True
        else:self.send(ACK,chunk,self.base+start)

    def process(self,seq,ack,flags,win,data):
        if flags & SYN:
            if self.isn_guest is not None and self.isn_guest!=seq:raise ValueError("ISN modifié")
            self.isn_guest=seq
            self.next_guest=(seq+1)&MASK
            if self.active_guest:
                if flags!=SYN:raise ValueError("ouverture active")
                self.send(SYN|ACK,seq=self.iss)
            else:
                if flags!=SYN|ACK or ack!=self.base:raise ValueError("ouverture passive")
                self.connected=True;self.send(ACK,seq=self.base);self.offer(win)
            return
        if self.next_guest is None or flags&RST or not flags&ACK:raise ValueError("état ou reset inattendu")
        if not self.connected:
            if ack!=self.base:raise ValueError("acquittement du SYN")
            self.connected=True
        if self.active_guest and not self.negative:
            # Un RST recevable au niveau du flux doit être rejeté si la somme est fausse.
            bad=bytearray(packet(self.v,self.port,self.base,self.next_guest,RST|ACK))
            bad[(34 if self.v==4 else 54)+16]^=1
            self.inject(bytes(bad));self.inject(packet(self.v,42103,self.base,self.next_guest,ACK))
            self.negative=True
        advance=(ack-self.base)&MASK
        if advance<=self.offered:self.acked=max(self.acked,advance)
        elif not(self.fin_sent and advance==self.offered+1):raise ValueError("acquittement anticipé")
        if data:
            if self.active_guest and self.lost is None:
                self.lost=(seq,bytes(data));self.lost_at=time.monotonic_ns();return
            if self.active_guest and self.retry_ns is None:
                if self.lost!=(seq,data):raise ValueError("retransmission différente")
                self.retry_ns=time.monotonic_ns()-self.lost_at
            if self.active_guest and self.zero=="closed":
                if len(data)!=1 or seq!=self.next_guest:raise ValueError("fenêtre nulle ignorée")
                self.zero="reopened";self.send(ACK);return
            if seq==self.next_guest:
                self.received.extend(data)
                self.next_guest=(self.next_guest+len(data))&MASK
            if self.active_guest and self.zero=="unused":
                self.zero="closed";self.send(ACK,window=0)
            else:self.send(ACK)
        self.offer(win)
        if not self.active_guest and len(self.received)==len(self.challenge) and not self.finished:
            if self.received!=bytes(c^0x5a for c in self.challenge):raise ValueError("mauvais flux B")
            self.send(RST|ACK)
            self.finished=True;self.end_ns=time.monotonic_ns()
        if self.active_guest and flags&FIN:
            if (seq+len(data))&MASK != self.next_guest:raise ValueError("FIN hors séquence")
            h=0xcbf29ce484222325
            for b in self.challenge:h=((h^b)*0x100000001b3)&((1<<64)-1)
            if self.received!=bytes((i*73+11)&255 for i in range(2053))+h.to_bytes(8,"big"):raise ValueError("mauvais flux A")
            self.next_guest=(self.next_guest+1)&MASK
            self.send(FIN|ACK)
            self.fin_sent=True
        elif self.fin_sent and ack==(self.base+len(self.challenge)+1)&MASK:
            self.finished=True;self.end_ns=time.monotonic_ns()

    def result(self):
        return dict(ip=self.v,port=self.port,active_guest=self.active_guest,finished=self.finished,
                    received=len(self.received),sha256_received=hashlib.sha256(self.received).hexdigest(),
                    sent=len(self.challenge),sha256_sent=hashlib.sha256(self.challenge).hexdigest(),
                    reordered=self.reordered,retransmission_ns=self.retry_ns,
                    zero_window=self.zero,invalid_injected=self.negative,
                    duration_ns=None if self.end_ns is None else self.end_ns-self.start_ns)


class Pair(Base):
    def run(self):
        flows={}
        try:
            with self.sock.makefile("rb") as stream,gzip.open(self.out/"pair.pcap.gz","xb") as trace:
                trace.write(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1))
                def record(f):
                    us=time.time_ns()//1000
                    trace.write(struct.pack("<IIII",us//1000000,us%1000000,len(f),len(f))+f)
                def inject(f):
                    self.sock.sendall(struct.pack("!I",len(f))+f)
                    record(f);self.rx_seul+=1
                for family in (4,6):
                    port=42101 if self.cas==f"tcp{family}" else 42102
                    flows[family]=Flow(family,port,inject)
                started=set()
                while (f:=receive(stream)) is not None:
                    record(f);self.frames+=1;self.octets+=len(f)
                    parsed=parse(f)
                    if parsed:
                        v,port,*segment=parsed
                        if flows[v].port!=port:raise ValueError("port hors bail")
                        flows[v].process(*segment);continue
                    for v in (4,6):
                        local,peer=addresses(v)
                        if f==discover(LOCAL,PEER,local,peer,False):
                            inject(discover(PEER,LOCAL,peer,local,True))
                            if not flows[v].active_guest and v not in started:
                                flows[v].send(SYN,seq=flows[v].iss)
                                flows[v].send(SYN,seq=flows[v].iss)
                                started.add(v)
                            break
                    else:raise ValueError("trame Ethernet hors profil")
            if not all(flow.finished and flow.reordered for flow in flows.values()):raise ValueError("parcours incomplet")
        except Exception as e:self.error=repr(e)
        finally:
            self.events=[f.result() for f in flows.values()]
            (self.out/"tcp.json").write_text(json.dumps(self.events,indent=2)+"\n")

def expected_retained(serial):
    from cycle_vie import pages_retenues
    stops=re.findall(r"E3C arret generation=(\d+) reset=0 queues=0,0 bme=0 ouverture=true rx_lus=(\d+) tx_lus=(\d+) tx_publies=(\d+) rx_rendus=0x([0-9a-f]+) tx_en_vol=0x([0-9a-f]+)",serial)
    if len(stops)!=1:raise ValueError("arrêt du contrôleur ou attribution unique absent")
    gen,_,tx,published,rx_mask,tx_mask=stops[0]
    if tx!=published or int(tx_mask,16):raise ValueError("TX encore en vol")
    held=pages_retenues(int(rx_mask,16),int(tx_mask,16))
    receipt=f"E3C VirtIO-IOMMU generation={gen} rendus={22-len(held)} quarantaine={len(held)} detache={str(not held).lower()}"
    if receipt not in serial:raise ValueError("reçu de restitution incohérent")
    if held and (f"E3C rattachement refuse generation={gen} disque_lisible=true" not in serial or
                    "NET ARM bilan Err(Quarantine)" not in serial):raise ValueError("réemploi après retrait incomplet")
    if not held and "NET ARM bilan Ok(())" not in serial:raise ValueError("restitution nominale absente")
    return held

def verify(report,peer,serial):
    if peer.thread.is_alive() or peer.error or len(peer.events)!=2 or not all(f["finished"] for f in peer.events):
        raise ValueError(f"pair TCP incomplet {peer.error}: {peer.events}")
    return verify_isolation(report,serial)

def verify_isolation(report,serial):
    if any(s not in serial for s in ("applications=[Exit(0), Exit(0)]","acteurs=[Exit(0), Exit(0), Exit(0)]","deux racines fermees","materiel=Ok(()) retrait=Ok(0)")):
        raise ValueError("sortie applicative ou révocation absente")
    if report["arch"]=="arm":
        if (not report.get("volume_relu_identique") or report["stockage_arm"]["ecritures"] or report["stockage_arm"]["octets_ecrits"]
            or set(report["domaines"]["slots_retenus"])!=expected_retained(serial)):raise ValueError("protection du volume Arm")
    else:
        disk=report["temoin_q35"]
        if (not disk["intact"] or disk["lectures"] or disk["ecritures"] or disk["sha256_avant"]!=disk["sha256_apres"]
            or report["dma"]["bme_final"] or not report["preuve_qi"]["racine_vide"]
            or "NET Q35 etat=Ok(())" not in serial):raise ValueError("protection Q35")
    return True
