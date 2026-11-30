"""Vérification hors invité et hors processus du routeur, depuis les deux captures Ethernet."""
from collections import Counter
from ipaddress import ip_address
from pathlib import Path
import json
import struct
from relire_ipv4 import timed_frames, require, checksum_valid
from relire_socle import parse as neighbour, Seen
from relire_tcp import verify_frames
LOCAL=bytes.fromhex("525400123456")
DIRECT=bytes.fromhex("024e56000001")
GATEWAY=bytes.fromhex("024e56000002")
BACK_GW=bytes.fromhex("020000000101")
BACK_PEER=bytes.fromhex("020000000102")
def ip(v,last,far=False):
    return ip_address((f"198.51.100.{last}" if far else f"192.0.2.{last}") if v==4
                      else f"2001:db8:{2 if far else 1}::{last}").packed
def fields(f):
    if f[12:14]==b"\x08\x00":
        version,_,n,_,frag,hop,proto,_,src,dst=struct.unpack_from("!BBHHHBBH4s4s",f,14)
        require(version==69 and frag in (0,16384) and n>=20 and len(f)==max(60,14+n) and
                checksum_valid(f[14:34]) and not any(f[14+n:]),"en-tête IPv4")
        return 4,src,dst,proto,hop,f[34:14+n]
    require(f[12:14]==b"\x86\xdd" and f[14]>>4==6 and int.from_bytes(f[18:20],"big")+54==len(f),"en-tête IPv6")
    return 6,f[22:38],f[38:54],f[20],f[21],f[54:]
def udp_fields(f):
    v,s,d,proto,hop,body=fields(f)
    sport,dport,n,checksum=struct.unpack_from("!HHHH",body)
    pseudo=s+d+(struct.pack("!BBH",0,17,n) if v==4 else struct.pack("!I3xB",n,17))
    require(proto==17 and n==len(body) and bool(checksum) and checksum_valid(pseudo+body),"UDP / pseudo-en-tête")
    return v,s,d,sport,dport,hop,body
def verify(root,case):
    root=Path(root);front=list(timed_frames(root/"pair.pcap.gz"));back=list(timed_frames(root/"arriere.pcap.gz"))
    tcp=[];arp=set();resolved=set();sent={};received=set();routed=Counter();jobs=set()
    routed_streams={}
    send_time={}
    rtts=[]
    for time,f in front:
        out=f[6:12]==LOCAL
        if f[12:14]==b"\x08\x06" or (f[12:14]==b"\x86\xdd" and f[20]==58):
            n=neighbour(f)
            require(isinstance(n,Seen) and n.op in ("probe","advert"),"ARP ou NDP du profil")
            local,hop=(n.sip,n.dip) if out else (n.dip,n.sip)
            v=4 if len(local)==4 else 6
            require(local in (ip(v,1),ip(v,4)) and hop in (ip(v,2),ip(v,3)),"voisin admissible")
            if out:arp.add((local,hop))
            else:
                require((local,hop) in arp and n.src==(DIRECT if hop==ip(v,2) else GATEWAY),"provenance du voisin")
                resolved.add((local,hop))
            if local==ip(v,1) and hop==ip(v,2):tcp.append((time,f))
            continue
        v,s,d,proto,hop,_=fields(f)
        if proto==6:
            local,peer=(s,d) if out else (d,s)
            if peer==ip(v,2):
                tcp.append((time,f))
                continue
            _,_,_,_,_,body=fields(f)
            require(peer==ip(v,2,True) and local==ip(v,4) and (local,ip(v,3)) in resolved,"route TCP résolue")
            require(f[:12]==(GATEWAY+LOCAL if out else LOCAL+GATEWAY) and hop==(64 if out else 63),"saut TCP")
            sp,dp,seq,ack,size,flags,_,_,urgent=struct.unpack_from("!HHIIBBHHH",body)
            n=len(body)
            pseudo=s+d+(struct.pack("!BBH",0,6,n) if v==4 else struct.pack("!I3xB",n,6))
            require(checksum_valid(pseudo+body) and not urgent and not size&15 and 20<=size//4<=n,"somme TCP routé")
            lp=sp if out else dp
            require(49152<=lp<=49167 and (dp if out else sp)==43100,"ports TCP")
            log=routed_streams.setdefault((v,lp),[])
            log.append((out,seq,ack,flags,body[size//4:]))
            routed[s,d,body,hop-1 if out else hop+1]+=1
            continue
        _,_,_,sport,dport,hop,body=udp_fields(f);local,peer=(s,d) if out else (d,s)
        far=peer==ip(v,2,True)
        require(peer==ip(v,2,far) and local in (ip(v,1),ip(v,4)),"adresses UDP")
        mac=GATEWAY if far else DIRECT
        require(f[:12]==(mac+LOCAL if out else LOCAL+mac),"destination Ethernet du prochain saut")
        require((local,ip(v,3 if far else 2)) in resolved,"résolution avant données")
        local_port=sport if out else dport
        require(49152<=local_port<=49167 and (dport if out else sport)==43000,"bail de port")
        key=(local,peer,local_port)
        require(hop==(63 if far and not out else 64),"nombre de sauts du lien invité")
        if out:
            require(key not in sent,"réutilisation prématurée du tuple")
            send_time[key]=time
            sent[key]=body[8:];jobs.add((v,local,far,body[8:]))
        else:
            require(key in sent and body[8:]==b"\xa7"+sent[key],"réponse du pair applicatif")
            require(key not in received and time>=send_time[key],"réponse UDP unique et chronologie de capture")
            rtts.append(dict(ip=v,routed=far,us=time-send_time[key]))
            received.add(key)
        if far:routed[(s,d,body,hop-1 if out else hop+1)]+=1
    seen_back=Counter()
    for _,f in back:
        v,s,d,proto,hop,body=fields(f)
        require(proto in (6,17),"transport de la liaison aval")
        out=d==ip(v,2,True)
        require(f[:12]==(BACK_PEER+BACK_GW if out else BACK_GW+BACK_PEER),"liaison privée aval")
        seen_back[s,d,body,hop]+=1
    require(seen_back==routed and len(back)>0,"identité IP/UDP des transferts de part et d’autre du routeur")
    require(set(sent)==received,"toutes les réponses livrées")
    active=int(case[-1]);other=6 if active==4 else 4
    expected={(v,ip(v,1),False,b"direct") for v in (4,6)}|{(v,ip(v,4),True,b"routed") for v in (4,6)}
    expected.update({(active,ip(active,1),True,b"live-tcp-A"),(other,ip(other,1),False,b"BREADY")})
    require(jobs==expected,"deux changements d'adresse, deux applications, des sockets simultanées")
    require(len(routed_streams)==2 and {v for v,_ in routed_streams}=={4,6},"deux flux TCP routés")
    for log in routed_streams.values():
        require(log[0][0] and log[0][3]==2 and not log[1][0] and log[1][3]==18,"handshake routé")
        expected={True:(log[0][1]+1)&0xffffffff, False:(log[1][1]+1)&0xffffffff}
        payloads={True:b"",False:b""}
        for out,seq,ack,flags,data in log[2:]:
            require(seq==expected[out] and ack==expected[not out],"ordre et acquittements TCP routés")
            payloads[out]+=data
            expected[out]=(seq+len(data))&0xffffffff
        require(payloads=={True:b"via-gatewaydone",False:b"via-gateway"} and log[-1][3]==20,"contenu et fin du flux routé")
    streams=verify_frames(tcp)
    return dict(front=len(front),back=len(back),tcp_routes=len(routed_streams),udp_rtt=rtts,udp=len(sent),tcp=streams,ports=sorted({k[-1] for k in sent}),
                resolutions=len(resolved))
if __name__=="__main__":
    import sys
    print(json.dumps(verify(sys.argv[1],sys.argv[2]),indent=2))
