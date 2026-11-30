"""Relecture indépendante de PCAP Ethernet, sans codec ni journal du pair émetteur."""
from collections import Counter
from dataclasses import dataclass
from ipaddress import ip_address
from pathlib import Path
import struct

from relire_ipv4 import checksum_valid, frames, require

LOCAL = bytes.fromhex("525400123456")
PEERS = {bytes.fromhex("024e56000001"), bytes.fromhex("024e56000002")}
GROUP = bytes.fromhex("3333ff")
BROADCAST = bytes([255])*6


@dataclass(frozen=True)
class Seen:
    op: str
    src: bytes
    dst: bytes
    sip: bytes
    dip: bytes
    data: bytes = b""


def parse(f):
    dst,src=f[:6],f[6:12]
    if src not in {LOCAL,*PEERS}:
        return "mac"
    typ=int.from_bytes(f[12:14],"big")
    if typ==0x806:
        ht,pt,hs,ps,op,sha,sip,tha,dip=struct.unpack_from("!HHBBH6s4s6s4s",f,14)
        if (ht,pt,hs,ps)!=(1,0x800,6,4) or sha!=src:
            return "arp"
        require(op in (1,2) and len(f)==60 and not any(f[42:]),"structure ARP")
        require((dst==BROADCAST and tha==bytes(6)) if op==1 else dst==tha, "cible ARP")
        return Seen("probe" if op==1 else "advert",src,dst,sip,dip)
    if typ==0x800:
        vi,_,n,_,frag,ttl,proto,_,sip,dip=struct.unpack_from("!BBHHHBBH4s4s",f,14)
        require(vi==0x45 and ttl and proto==1 and checksum_valid(f[14:34]),"en-tête IPv4")
        if frag not in (0,0x4000):
            return "fragment"
        body=f[34:14+n]
        require(len(f)==max(60,14+n) and checksum_valid(body) and not any(f[14+n:]),"ICMPv4")
        request,reply=8,0
    elif typ==0x86dd:
        ver,n,proto,hop,sip,dip=struct.unpack_from("!IHBB16s16s",f,14)
        require(ver>>28==6 and len(f)==54+n,"en-tête IPv6")
        if proto!=58:
            return "extension"
        body=f[54:]
        if not checksum_valid(sip+dip+struct.pack("!I3xB",n,58)+body):
            return "checksum6"
        if body[0] in (135,136):
            if hop!=255:
                return "hop"
            target=body[8:24]
            if body[25]!=1:
                return "option"
            require(len(body)==32 and body[1]==0 and body[26:]==src,"taille/LLA NDP")
            if body[0]==135:
                require(dst==GROUP+target[-3:] and dip==ip_address("ff02::1:ff00:0").packed[:13]+target[-3:]
                        and body[24]==1 and body[4:8]==bytes(4),"NS")
                return Seen("probe",src,dst,sip,target)
            require(body[24]==2 and body[4:8]==bytes.fromhex("60000000") and target==sip,"NA")
            return Seen("advert",src,dst,sip,dip)
        request,reply=128,129
    else:
        return "ethertype"
    require(body[0] in (request,reply) and body[1]==0,"type/code Echo")
    return Seen("request" if body[0]==request else "reply",src,dst,sip,dip,body[4:])


def verify(capture):
    packets=list(frames(capture))
    revoked="reseau-revocation" in capture.parts
    require(len(packets)==(3 if revoked else 52),"nombre de trames")
    if revoked:
        probe=parse(packets[0])
        require(isinstance(probe,Seen) and probe.op=="probe" and probe.src==LOCAL and
                probe.sip==ip_address("192.0.2.1").packed and probe.dip==ip_address("192.0.2.2").packed,
                "sonde avant révocation")
        adv,first=map(parse,packets[1:])
        require(adv.src in PEERS and adv==Seen("advert",adv.src,LOCAL,probe.dip,probe.sip)
                and first==Seen("request",LOCAL,adv.src,probe.sip,probe.dip,first.data),"révocation cache peuplé")
        return
    negatives=Counter()
    associations={}
    for i in range(4):
        block=list(map(parse,packets[i*13:(i+1)*13]))
        probe,*rest=block
        negatives.update(rest[:2])
        stray,ad,first,back,guest,challenge,answer,ack,cached,ack2=rest[2:]
        prefix="2001:db8:1::" if i%2 else "192.0.2."
        local=ip_address(prefix+"1").packed
        remote=ip_address(prefix+str(2+i//2)).packed
        require(probe.op=="probe" and (probe.src,probe.sip,probe.dip)==(LOCAL,local,remote),"résolution initiale")
        mac=ad.src
        require(mac in PEERS and stray==Seen("advert",mac,LOCAL,ip_address(prefix+("6" if i<2 else "2")).packed,local),"annonce non sollicitée")
        if i>=2:
            require(associations[stray.sip]!=mac,"tentative de remplacement du voisin établi")
        require(ad==Seen("advert",mac,LOCAL,remote,local),"annonce sollicitée")
        require(remote not in associations,"voisin distinct")
        associations[remote]=mac
        require(back.op=="probe" and (back.src,back.sip,back.dip)==(mac,remote,local),"résolution inverse")
        require(guest==Seen("advert",LOCAL,mac,local,remote),"réponse inverse")
        for request,response,start,end,a,b in ((first,ack,LOCAL,mac,local,remote),(challenge,answer,mac,LOCAL,remote,local),
                                               (cached,ack2,LOCAL,mac,local,remote)):
            require(request==Seen("request",start,end,a,b,request.data),"destination Echo apprise")
            require(response==Seen("reply",end,start,b,a,request.data),"corrélation Echo complète")
        require(first.data!=cached.data and len(challenge.data)>4,"séquences et défi")
    require(set(associations.values())==PEERS and negatives==Counter(
        ["ethertype","arp","hop","extension","mac","fragment","option","checksum6"]),"rejets et diversité L2")


def verify_legacy(capture):
    traffic=list(frames(capture))
    require(len(traffic)==32,"taille du témoin historique")
    for i,kind in ((2,"advert"),(6,"request"),(10,"advert"),(14,"advert")):
        frame=parse(traffic[i])
        require(frame.op==kind and frame.dst==LOCAL,"témoin ARP/IPv6 dirigé")
    require(all(f[12:14]==bytes.fromhex("88b5") for f in traffic[16:]),"témoins 88b5 acceptés")


if __name__=="__main__":
    import sys
    for name in sys.argv[1:]:
        verify(Path(name))
        print(name,"OK")
