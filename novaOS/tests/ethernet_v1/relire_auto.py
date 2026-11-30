"""Relecture PCAP indépendante des encodeurs du pair et de l'invité."""
import ipaddress
import struct
from collections import Counter
from relire_ipv4 import timed_frames, require

def csum(b):
    if len(b)%2:b+=b"\0"
    total=sum(x[0] for x in struct.iter_unpack("!H",b))
    while total>>16:total=(total&65535)+(total>>16)
    return total==65535

def options4(payload):
    offset = 240
    result = {}
    while offset < len(payload):
        code = payload[offset]
        offset += 1
        if code == 255:
            require(not any(payload[offset:]), "remplissage DHCPv4")
            return result
        if code == 0:
            continue
        require(offset < len(payload), "taille de l’option DHCPv4")
        length = payload[offset]
        offset += 1
        require(code not in result and length <= len(payload) - offset, "option DHCPv4 tronquée ou répétée")
        result[code] = payload[offset:offset + length]
        offset += length
    raise ValueError("fin des options DHCPv4 absente")

def dns_question(payload):
    offset = 12
    labels = []
    while offset < len(payload) and payload[offset]:
        size = payload[offset]
        offset += 1
        require(0 < size <= 63 and size <= len(payload) - offset, "label DNS")
        labels.append(payload[offset:offset + size].decode("ascii"))
        offset += size
    require(len(payload) >= offset + 5, "question DNS tronquée")
    kind, qclass = struct.unpack_from("!HH", payload, offset + 1)
    require(qclass == 1 and kind in (1, 28), "type ou classe DNS")
    return ".".join(labels), kind, offset + 5

def check_dns_answer(payload, offset, name, kind, flags, answers):
    if name == "missing.test":
        require(flags & 15 == 3 and answers == 0, "NXDOMAIN")
    elif name == "truncated.test":
        require(flags & 0x0200 and not answers, "réponse DNS tronquée")
    else:
        require(flags & 0x020f == 0 and answers == 1 and payload[offset:offset+2] == b"\xc0\x0c",
                "réponse DNS compressée du pair")
        rr, rrclass, ttl, size = struct.unpack_from("!HHIH", payload, offset + 2)
        data = payload[offset + 12:]
        require(rrclass == 1 and size == len(data), "longueur du RR")
        if name == "alias.test":
            require(rr == 5 and ttl == 7 and data == b"\x04node\x04test\x00", "CNAME et TTL")
        else:
            expected = ipaddress.ip_address("203.0.113.42" if kind == 1 else "2001:db8:42::2a")
            require(rr == kind and data == expected.packed and ttl == (2 if name == "short.test" else 60),
                    "adresse et TTL de la réponse du serveur")

def options6(data):
    options={}
    while data:
        require(len(data)>=4,"en-tête option DHCPv6")
        code,n=struct.unpack_from("!HH",data)
        require(n<=len(data)-4 and code not in options,"taille/unicité option DHCPv6")
        options[code]=data[4:4+n];data=data[4+n:]
    return options

def association6(ia):
    require(len(ia)>=12,"identité d’association DHCPv6")
    return struct.unpack_from("!III",ia), options6(ia[12:])

def verify(path,serial):
    station=bytes.fromhex("525400123456")
    events=Counter()
    questions={}
    counts=Counter()
    requests4=set();requests6=set();offered4=set();offered6=set()
    matched4=set();matched6=set()
    duid_client=b"\x00\x03\x00\x01"+station
    duid_server=bytes.fromhex("000200000009")+b"NovaOS-lab"
    prefix=ipaddress.ip_address("2001:db8:100::").packed
    replies=0
    dns_latency=[]
    for stamp,f in timed_frames(path):
        tx=f[6:12]==station
        v=4 if f[12:14]==b"\x08\x00" else 6
        if v==4:
            n=struct.unpack_from("!H",f,16)[0]
            require(csum(f[14:34]) and f[14]==69 and f[23]==17 and f[20:22] in (b"\0\0",b"@\0"),"IPv4")
            d=f[34:14+n]; a,b=f[26:30],f[30:34]
        else:
            require(f[12:14]==b"\x86\xdd" and f[20]==17,"IPv6")
            n=struct.unpack_from("!H",f,18)[0];d=f[54:54+n];a,b=f[22:38],f[38:54]
        src,dst,n,check=struct.unpack_from("!4H",d)
        pseudo=a+b+(struct.pack("!BBH",0,17,n) if v==4 else struct.pack("!I3xB",n,17))
        require(check and n==len(d) and csum(pseudo+d),"UDP checksum")
        payload=d[8:]
        if (src,dst) in ((68,67),(67,68)):
            require(v==4 and payload[236:240]==bytes.fromhex("63825363"),"DHCP4")
            opt=options4(payload)
            kind=opt[53][0]
            xid=payload[4:8];leased=payload[16:20]
            require(payload[28:34]==station and payload[:3]==bytes([1 if tx else 2,1,6]),"identité BOOTP")
            if tx:
                requests4.add((xid,kind))
                if kind==3 and 50 in opt:
                    require((xid,opt[50]) in offered4 and opt[50][-1] in (1,4) and opt[54]==bytes([192,0,2,2]),"sélection OFFER4 admise")
            else:
                require((xid,{2:1,5:3}[kind]) in requests4 and opt[54]==bytes([192,0,2,2]),"XID et serveur DHCP4")
                if kind==2:offered4.add((xid,leased))
                elif kind==5:
                    require(leased[-1] in (1,4) and opt[1]==bytes([255,255,255,248]) and opt[6]==bytes([192,0,2,2]),"ACK4 et DNS")
                    require(opt[121] == bytes([24,198,51,100,192,0,2,3]) and opt[3] == opt[121][-4:],
                            "route et passerelle admises")
                    t1,t2,life=(int.from_bytes(opt[n],"big") for n in (58,59,51))
                    require(0 < t1 < t2 < life, "échéances DHCPv4 de l’ACK")
                    matched4.add(leased[-1])
            if tx and kind==3 and payload[12:16]!=bytes(4):
                events["rebind4" if b==b"\xff"*4 else "renew4"]+=1
            if not tx and payload[19]==99:events["offre4_refusee"]+=1
            events[f"dhcp4_{kind}"]+=1
        elif (src,dst) in ((546,547),(547,546)):
            require(v==6,"DHCP6");kind=payload[0];xid=payload[1:4];opt=options6(payload[4:])
            events[f"dhcp6_{kind}"]+=1
            require(opt[1]==duid_client,"DUID client")
            if kind not in (1,6):require(opt[2]==duid_server,"DUID serveur non dérivé de la MAC")
            if tx:
                requests6.add((xid,kind))
                if kind in (3,5,6,8):
                    ident,children=association6(opt[3]);pd,children_pd=association6(opt[25])
                    candidate=children[5][:16]
                    require(ident[0]==1 and pd[0]==2 and candidate in offered6 and
                            children_pd[26][8:]==bytes([56])+prefix,"sélection IA_NA et IA_PD")
            elif kind==2 and (xid,1) not in requests6:
                events["annonce6_xid_non_associe"]+=1
            elif 3 in opt:
                require((xid,1) in requests6 if kind==2 else any((xid,k) in requests6 for k in (3,5,6)),"XID DHCP6")
                ident,children=association6(opt[3]);pd,children_pd=association6(opt[25])
                candidate=children[5][:16]
                require(ident[0]==1 and pd[0]==2 and children_pd[26][8:]==bytes([56])+prefix,"préfixe délégué")
                if kind==2:offered6.add(candidate)
                else:matched6.add(candidate[-1])
            else:require((xid,8) in requests6 and opt[13][:2]==bytes(2),"réponse RELEASE6")
        else:
            port=src if tx else dst
            require((dst if tx else src)==53 and port>=49168,"ports DNS")
            xid,flags,qd,an,_,_=struct.unpack_from("!6H",payload)
            require(qd==1 and bool(flags&0x8000)!=tx,"sens DNS")
            name,typ,offset=dns_question(payload)
            key=(xid,port,b if tx else a,name,typ)
            if tx:
                questions[key]=stamp;counts[name,typ,str(ipaddress.ip_address(b))]+=1
            elif key in questions:
                check_dns_answer(payload,offset,name,typ,flags,an)
                dns_latency.append(stamp-questions.pop(key));replies+=1
            else:
                events["dns_xid_non_associe"]+=1
    require(matched4==matched6=={1,4},"deux attributions par famille avec le même ELF")
    for marker in ("bound 192.0.2.4","bound 192.0.2.1","discover 192.0.2.1 0 s",
                   "bound 2001:db8:1::4","bound 2001:db8:1::1","discover 2001:db8:1::1 0 s",
                   "IA_PD 2001:db8:100::/56","No delegated prefix","No DNS server",
                   "alias.test A 203.0.113.42 TTL","(41)","(43)","(8)","(44)","(5)"):
        require(marker in serial,marker)
    for requirement in ("annonce6_xid_non_associe","dhcp4_1","dhcp4_2","dhcp4_3","dhcp4_5","dhcp4_7","renew4","rebind4",
                        "dhcp6_1","dhcp6_2","dhcp6_3","dhcp6_5","dhcp6_6","dhcp6_7","dhcp6_8",
                        "offre4_refusee","dns_xid_non_associe"):
        require(events[requirement]>0,requirement)
    expected={
        ("node.test",1,"192.0.2.2"):2,("node.test",1,"2001:db8:1::2"):1,
        ("node.test",28,"2001:db8:1::2"):1,("failover.test",28,"192.0.2.2"):1,
        ("failover.test",28,"2001:db8:1::2"):1,("short.test",1,"192.0.2.2"):2,
        ("timeout.test",1,"192.0.2.2"):1,("timeout.test",1,"2001:db8:1::2"):1,
        ("alias.test",1,"192.0.2.2"):1,("truncated.test",1,"192.0.2.2"):1,
        ("missing.test",1,"192.0.2.2"):1,
    }
    for k,n in expected.items():require(counts[k]==n,f"questions {k} = {n}")
    require(sum(v for (name,typ,_),v in counts.items() if name=="second.test" and typ==28)>=1,"application C++")
    require(sum(v for (name,typ,_),v in counts.items() if len(name)==253 and typ==1)>=1,"SDK C11 multifragment")
    require("applications=[Exit(0), Exit(0)]" in serial,"applicatifs")
    return dict(dhcp=dict(events),dns_questions={" ".join(map(str,k)):n for k,n in counts.items()},
                reponses_dns_associees=replies,latences_pair_us=dns_latency)
