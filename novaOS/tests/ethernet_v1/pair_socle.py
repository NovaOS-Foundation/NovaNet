"""Deux voisins d'un même lien Ethernet privé. Aucun socket réseau n'est créé ici."""
import gzip
import hashlib
from ipaddress import ip_address
import json
import secrets
import struct
import time

from pair_ipv4 import LOCAL, PEER, Pair as Base, checksum, packet, receive

LINKS = (PEER, bytes.fromhex("024e56000002"))
TEXT = b"NovaOS dual stack"
BROADCAST = b"\xff"*6


def group(target):
    return bytes.fromhex("ff0200000000000000000001ff")+target[-3:], b"\x33\x33\xff"+target[-3:]


def arp(src, dst, source, target, reply):
    payload = struct.pack("!HHBBH6s4s6s4s", 1, 0x800, 6, 4, 2 if reply else 1,
                          src, source, dst if reply else bytes(6), target)
    return (dst+src+b"\x08\x06"+payload).ljust(60,b"\0")


def ip6(src, dst, source, target, body, hop):
    size = len(body)
    pseudo = source+target+struct.pack("!I3xB",size,58)
    checked = body[:2]+struct.pack("!H",checksum(pseudo+body))+body[4:]
    return dst+src+b"\x86\xdd"+struct.pack("!IHBB",6<<28,size,58,hop)+source+target+checked


def discover(src, dst, source, target, reply):
    if len(source)==4:
        return arp(src, dst if reply else BROADCAST, source, target, reply)
    dip, dmac = (target,dst) if reply else group(target)
    body = struct.pack("!BBHI16sBB6s", 136 if reply else 135, 0, 0, 0x60000000 if reply else 0,
                       source if reply else target, 2 if reply else 1, 1, src)
    return ip6(src,dmac,source,dip,body,255)


def echo(src,dst,source,target,reply,ident,seq,data):
    if len(source)==4:
        return packet(dst,src,source,target,0 if reply else 8,ident,seq,data)
    return ip6(src,dst,source,target,struct.pack("!BBHHH",129 if reply else 128,0,0,ident,seq)+data,64)


def changed(raw, offset, value):
    return raw[:offset]+bytes([value])+raw[offset+1:]


class Pair(Base):
    def run(self):
        try:
            with self.sock.makefile("rb") as stream, gzip.open(self.out/"pair.pcap.gz","xb") as trace:
                trace.write(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1))

                def record(label,data):
                    stamp=time.time_ns()//1000
                    trace.write(struct.pack("<4I",stamp//1000000,stamp%1000000,len(data),len(data))+data)
                    self.events.append(dict(action=label,ns=time.monotonic_ns(),sha256=hashlib.sha256(data).hexdigest()))

                def inject(label,data):
                    record(label,data)
                    self.sock.sendall(struct.pack("!I",len(data))+data)
                    self.rx_seul+=1

                def expect(label,want):
                    actual=receive(stream)
                    if actual is None:
                        raise ValueError("fermeture avant "+label)
                    record(label,actual)
                    if want!=actual:
                        raise ValueError("écart en émission "+label)
                    self.frames+=1
                    self.octets+=len(actual)

                self.first=time.monotonic_ns()
                for index in range(4):
                    ipv6=index%2
                    host=2+index//2
                    prefix="2001:db8:1::" if ipv6 else "192.0.2."
                    local=ip_address(prefix+"1").packed
                    peer=ip_address(prefix+str(host)).packed
                    # L'adresse L2 n'est pas calculable à partir de l'adresse IP.
                    mac=LINKS[(index//2+ipv6+(self.out.parent.name=="arm"))%2]
                    expect("probe",discover(LOCAL,None,local,peer,False))
                    adv=discover(mac,LOCAL,peer,local,True)
                    if self.cas.endswith("-revocation"):
                        inject("binding",adv)
                        expect("first",echo(LOCAL,mac,local,peer,False,0x4e56,1,TEXT))
                        break
                    other=ip_address(prefix+("6" if index<2 else "2")).packed
                    if index==0:
                        inject("ethertype",changed(adv,12,0x88))
                        inject("arp-sha",changed(adv,22,0x10))
                    elif index==1:
                        inject("nd-hop",changed(adv,21,64))
                        inject("extension",changed(adv,20,0))
                    elif index==2:
                        inject("mac",changed(adv,6,0x10))
                        inject("fragment",packet(LOCAL,mac,peer,local,8,10,20,TEXT,frag=0x2000))
                    else:
                        inject("nd-option",ip6(mac,LOCAL,peer,local,adv[54:56]+bytes(2)+adv[58:79]+bytes(1)+adv[80:],255))
                        inject("icmp6-checksum",changed(adv,56,adv[56]^1))
                    inject("unsolicited" if index<2 else "conflicting",discover(mac,LOCAL,other,local,True))
                    inject("binding",adv)
                    seq=2*index+1
                    expect("first",echo(LOCAL,mac,local,peer,False,0x4e56,seq,TEXT))
                    inject("peer-probe",discover(mac,None,peer,local,False))
                    expect("guest-advert",discover(LOCAL,mac,local,peer,True))
                    data=secrets.token_bytes(1452 if self.cas.endswith("-data") else 47)
                    ident, number=struct.unpack("!HH",data[:4])
                    inject("challenge",echo(mac,LOCAL,peer,local,False,ident,number,data))
                    expect("answer",echo(LOCAL,mac,local,peer,True,ident,number,data))
                    inject("first-reply",echo(mac,LOCAL,peer,local,True,0x4e56,seq,TEXT))
                    expect("cached",echo(LOCAL,mac,local,peer,False,0x4e56,seq+1,TEXT))
                    inject("cached-reply",echo(mac,LOCAL,peer,local,True,0x4e56,seq+1,TEXT))
                self.last=time.monotonic_ns()
                if receive(stream) is not None:
                    raise ValueError("émission supplémentaire")
        except Exception as exc:
            self.error=str(exc)
        finally:
            (self.out/"echo.json").write_text(json.dumps(self.events,indent=2)+"\n")
