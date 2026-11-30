"""Reconstitution indépendante des espaces de séquence depuis le PCAP seul."""
from collections import defaultdict
import hashlib
from ipaddress import ip_address
from pathlib import Path
import struct
from relire_ipv4 import checksum_valid, timed_frames, require
from relire_socle import parse as discovery, Seen

GUEST=bytes.fromhex("525400123456")
PEER=bytes.fromhex("024e56000001")
MASK=(1<<32)-1

def verify(capture, ledger=None):
    return verify_frames(timed_frames(capture),ledger)

def verify_frames(records, ledger=None):
    flows=defaultdict(list)
    neighbours=set()
    bad_reset=denied_port=0
    times=[]
    for index,(timestamp,f) in enumerate(records):
        times.append(timestamp)
        outward=f[6:12]==GUEST
        if f[12:14]==b"\x08\x06" or (f[12:14]==b"\x86\xdd" and f[20]==58):
            parsed=discovery(f)
            require(isinstance(parsed,Seen),"ARP/NDP invalide")
            if not outward:neighbours.add(len(parsed.sip))
            continue
        require(f[:12]==(PEER+GUEST if outward else GUEST+PEER),"MAC")
        v=f[14]>>4
        if v==4:
            total=int.from_bytes(f[16:18],"big")
            require(f[12:15]==b"\x08\x00\x45" and f[23]==6 and f[22] and not(int.from_bytes(f[20:22],"big")&0xbfff)
                    and checksum_valid(f[14:34]) and len(f)==max(60,14+total) and not any(f[14+total:]),"IPv4")
            src,dst,body=f[26:30],f[30:34],f[34:14+total]
        else:
            require(f[12:14]==b"\x86\xdd" and v==6 and f[20]==6 and f[21] and
                    len(f)==54+int.from_bytes(f[18:20],"big"),"IPv6")
            src,dst,body=f[22:38],f[38:54],f[54:]
        prefix="192.0.2." if v==4 else "2001:db8:1::"
        a,b=(ip_address(prefix+c).packed for c in ("1","2"))
        require((src,dst)==((a,b) if outward else (b,a)) and len(src) in neighbours,"adresses et résolution")
        n=len(body)
        pseudo=src+dst+(struct.pack("!BBH",0,6,n) if v==4 else struct.pack("!I3xB",n,6))
        require(n>=20,"taille TCP")
        if not checksum_valid(pseudo+body):
            require(not outward and n==20 and body[13]==20 and int.from_bytes(body[2:4],"big")==42101,"checksum TCP")
            bad_reset+=1
            continue
        sport,dport,seq,ack,off,flags,win,_c,urg=struct.unpack_from("!HHIIBBHHH",body)
        header=(off>>4)*4
        require(20<=header<=n and off&15==0 and urg==0,"en-tête TCP")
        if ledger is not None:
            ledger.append((index,timestamp-times[0],v,sport,dport,seq,ack,flags,win,n-header))
        local,remote=(sport,dport) if outward else (dport,sport)
        if local==42103 and remote==43100 and not outward and flags==16 and n==20:
            denied_port+=1;continue
        require(local in (42101,42102) and remote==43100,"ports")
        flows[v,local].append((index,outward,seq,ack,flags,win,body[header:]))
    require((bad_reset,denied_port)==(1,1),"témoins de refus")
    require(len(flows)==2 and len({v for v,p in flows})==2 and len({p for v,p in flows})==2,"multiplexage")
    results=[]
    starts=[];ends=[]
    for (v,port),packets in sorted(flows.items()):
        initial=port==42101
        first=packets[0]
        packets=[p for j,p in enumerate(packets) if j==0 or not(p[1]==first[1] and p[2]==first[2] and p[4]==2)]
        require([p[1] for p in packets[:3]]==[initial,not initial,initial] and
                [p[4] for p in packets[:3]]==[2,18,16],"handshake")
        starts.append(packets[2][0])
        syn={p[1]:p[2] for p in packets[:2]}
        require(all(p[3]==(syn[not p[1]]+1)&MASK for p in packets[1:3]),"acquittement SYN")
        streams={True:{},False:{}};duplicates={True:0,False:0};reordered=False;fin={};reset=False
        for index,outward,seq,ack,flags,win,body in packets[2:]:
            offset=(seq-syn[outward]-1)&MASK
            require(offset<3000,"séquence hors du transfert de qualification")
            s=streams[outward]
            if body:
                if offset and offset-1 not in s and not outward:reordered=True
                if all(offset+i in s for i in range(len(body))):duplicates[outward]+=1
                for i,b in enumerate(body):require(s.setdefault(offset+i,b)==b,"substitution à séquence identique")
            if flags&1:fin[outward]=seq
            if flags&4:reset=not outward
        def reassemble(s):
            require(set(s)==set(range(len(s))),"trou de séquence")
            return bytes(s[i] for i in range(len(s)))
        sent,received=(reassemble(streams[d]) for d in (True,False))
        require(reordered and duplicates[False]>0,"désordre et duplication du pair")
        if initial:
            z=next(i for i,p in enumerate(packets) if not p[1] and p[5]==0)
            probe=next(p for p in packets[z+1:] if p[1] and p[6])
            reopen=next(p for p in packets[z+1:] if not p[1] and p[5]>0)
            require(len(probe[6])==1 and probe[0]<reopen[0] and probe[2]==packets[z][3]==reopen[3],"sonde de fenêtre nulle")
            require(len(received)==1847 and duplicates[True]>0 and len(fin)==2 and not reset,"perte, retransmission et FIN")
            h=0xcbf29ce484222325
            for b in received:h=((h^b)*0x100000001b3)&0xffffffffffffffff
            require(sent==bytes((i*73+11)&255 for i in range(2053))+h.to_bytes(8,"big"),"flux A")
            require(packets[-1][1] and packets[-1][4]==16 and packets[-1][3]==(fin[False]+1)&MASK,"acquittement final")
        else:
            require(reset and len(received)==1691 and sent==bytes(b^0x5a for b in received),"flux B et reset")
        ends.append(packets[-1][0])
        results.append(dict(ip=v,port=port,handshake_us=times[packets[2][0]]-times[packets[0][0]],
                            flux_us=times[packets[-1][0]]-times[packets[0][0]],octets_tx=len(sent),octets_rx=len(received),doublons_tx=duplicates[True],
                            doublons_rx=duplicates[False],sha256_tx=hashlib.sha256(sent).hexdigest(),
                            sha256_rx=hashlib.sha256(received).hexdigest()))
    require(max(starts)<min(ends),"connexions simultanées")
    return results

if __name__=="__main__":
    import sys
    print(verify(Path(sys.argv[1])))
