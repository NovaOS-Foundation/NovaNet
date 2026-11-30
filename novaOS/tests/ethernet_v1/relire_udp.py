"""Vérificateur indépendant du PCAP, sans les événements, la série ni le code du pair."""
from collections import Counter, defaultdict
from ipaddress import ip_address
from pathlib import Path
import struct

from relire_ipv4 import checksum_valid, frames, require
from relire_socle import Seen, parse as discovery

STATION = bytes.fromhex("525400123456")
NEIGHBOUR = bytes.fromhex("024e56000001")


def verify(capture):
    histories=defaultdict(list)
    invalid=Counter()
    bindings=set()
    first_data={}
    probes=set()
    for f in frames(capture):
        outgoing=f[6:12]==STATION
        require(f[:12] in (STATION+NEIGHBOUR,NEIGHBOUR+STATION) or outgoing,"liaison privée")
        if f[12:14]==b"\x08\x06" or (f[12:14]==b"\x86\xdd" and f[20]==58):
            seen=discovery(f)
            require(isinstance(seen,Seen) and seen.op in ("probe","advert"),"résolution du voisin")
            family=4 if len(seen.sip)==4 else 6
            if seen.op=="probe":
                require(outgoing and family not in probes,"requête de résolution")
                probes.add(family)
            else:
                require(not outgoing and family in probes and family not in bindings,"annonce sans demande")
                bindings.add(family)
            continue
        require(f[:12]==(NEIGHBOUR+STATION if outgoing else STATION+NEIGHBOUR),"MAC unicast")
        if f[12:14]==b"\x08\x00":
            v,_,size,_,frag,ttl,proto,_,src,dst=struct.unpack_from("!BBHHHBBH4s4s",f,14)
            require(v==69 and ttl>0 and proto==17 and frag in (0,0x4000) and checksum_valid(f[14:34]),"en-tête IPv4")
            require(len(f)==max(60,14+size) and not any(f[14+size:]),"longueur IPv4")
            body=f[34:14+size]
            pseudo=src+dst+struct.pack("!BBH",0,17,len(body))
            family=4
        else:
            require(f[12:14]==b"\x86\xdd","EtherType")
            v,size,proto,hop,src,dst=struct.unpack_from("!IHBB16s16s",f,14)
            require(v>>28==6 and size==len(f)-54 and proto==17 and hop>0,"en-tête IPv6")
            body=f[54:]
            pseudo=src+dst+struct.pack("!I3xB",len(body),17)
            family=6
        prefix="192.0.2." if family==4 else "2001:db8:1::"
        endpoints=tuple(ip_address(prefix+n).packed for n in ("1","2"))
        require((src,dst)==(endpoints if outgoing else endpoints[::-1]) and family in bindings,"paire IP résolue")
        a,b,n,checksum=struct.unpack_from("!4H",body)
        reason=None
        if n!=len(body):reason="longueur"
        elif not checksum and family==6:reason="nul6"
        elif checksum and not checksum_valid(pseudo+body):reason="checksum"
        if reason:
            require(not outgoing,"datagramme invité invalide")
            invalid[reason]+=1
            continue
        local,peer=(a,b) if outgoing else (b,a)
        require(peer==43000 and local in (42001,42002),"ports")
        require(checksum or (not outgoing and family==4 and local==42002),"checksum nul inattendu")
        first_data.setdefault(family, (outgoing, local))
        histories[family,local].append((outgoing,body[8:]))
    require(invalid=={"longueur":2,"nul6":2,"checksum":1},"contre-exemples du PCAP")
    require(first_data == {4: (False,42001), 6: (False,42001)}, "premier datagramme initié par le pair")
    require(len(histories)==4,"quatre associations")
    for (family,port),events in histories.items():
        if (family,port)==(6,42001):
            require(events[-2:]==[(True,b"after-revocation"),(False,b"")],"échange survivant")
            events=events[:-2]
        prefix = b"NUDP" + bytes((65 + port - 42001, family))
        if port == 42002:
            require(events.pop(0) == (True, prefix), "envoi initial du client B")
        require([direction for direction,_ in events]==[False, True, False],"sens et ordre par socket")
        challenge,echo,ack=[d for _,d in events]
        require(challenge.startswith(prefix) and len(challenge)==(1472 if family==4 else 1452)
                and echo==challenge and ack==b"",
                "contenu et délimitation des datagrammes")
    return dict(flux=len(histories),invalides=dict(invalid),
                premier_datagramme_par_famille={family:"pair -> 42001" for family in first_data})


if __name__=="__main__":
    import sys
    print(verify(Path(sys.argv[1])))
