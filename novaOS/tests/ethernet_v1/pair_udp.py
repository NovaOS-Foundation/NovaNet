"""Application distante du banc UDP. Le transport hôte est une socketpair privée."""
import gzip
from ipaddress import ip_address
import json
import re
import secrets
import struct
import time

from pair_ipv4 import LOCAL, PEER, Pair as Base, checksum, receive
from pair_socle import discover


def addresses(family):
    prefix = "192.0.2." if family == 4 else "2001:db8:1::"
    return tuple(ip_address(prefix + h).packed for h in ("1", "2"))


def packet(src, dst, sip, dip, sport, dport, payload, fault=None):
    length = len(payload) + 8
    datagram = struct.pack("!4H", sport, dport, length + (fault == "length"), 0) + payload
    pseudo = sip + dip + (struct.pack("!BBH", 0, 17, length) if len(sip)==4 else struct.pack("!I3xB",length,17))
    value = checksum(pseudo + datagram) or 65535
    if fault == "zero":
        value = 0
    elif fault == "checksum":
        value = value - 1 if value > 1 else 2
    datagram = datagram[:6] + struct.pack("!H",value) + datagram[8:]
    if len(sip)==4:
        header=struct.pack("!BBHHHBBH4s4s",69,0,20+length,0,0x4000,64,17,0,sip,dip)
        ip=header[:10]+struct.pack("!H",checksum(header))+header[12:]
        return (dst+src+b"\x08\x00"+ip+datagram).ljust(60,b"\0")
    ip=struct.pack("!IHBB16s16s",6<<28,length,17,64,sip,dip)
    return dst+src+b"\x86\xdd"+ip+datagram


class Pair(Base):
    def run(self):
        challenges = {}
        complete = set()
        bound = set()
        survivor = False
        try:
            with self.sock.makefile("rb") as stream, gzip.open(self.out/"pair.pcap.gz","xb") as trace:
                trace.write(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1))
                def record(f):
                    stamp=time.time_ns()//1000
                    trace.write(struct.pack("<IIII",stamp//1000000,stamp%1000000,len(f),len(f))+f)
                def inject(f):
                    record(f)
                    self.sock.sendall(struct.pack("!I",len(f))+f)
                    self.rx_seul+=1
                def challenge(family, port):
                    local, peer = addresses(family)
                    def incoming(data, fault=None):
                        return packet(PEER, LOCAL, peer, local, 43000, port, data, fault)
                    hello = b"NUDP" + bytes((65 + port - 42001, family))
                    data = hello + secrets.token_bytes((1472 if family == 4 else 1452) - len(hello))
                    if (family, port) == (4, 42001):
                        inject(incoming(b"invalid-checksum", "checksum"))
                    elif family == 6:
                        inject(incoming(b"invalid-zero", "zero"))
                        inject(incoming(b"invalid-length", "length"))
                    challenges[family, port] = (data, time.monotonic_ns())
                    inject(incoming(data, "zero" if (family, port) == (4, 42002) else None))

                while (f:=receive(stream)) is not None:
                    record(f)
                    self.frames+=1
                    self.octets+=len(f)
                    family=4 if f[12:14] in (b"\x08\x00",b"\x08\x06") else 6
                    local,peer=addresses(family)
                    if f==discover(LOCAL,None,local,peer,False):
                        if family in bound: raise ValueError("résolution répétée")
                        bound.add(family)
                        inject(discover(PEER,LOCAL,peer,local,True))
                        challenge(family, 42001)
                        continue
                    offset=34 if family==4 else 54
                    sport,=struct.unpack_from("!H",f,offset)
                    if sport not in (42001,42002) or family not in bound: raise ValueError("source UDP")
                    key=(family,sport)
                    hello=b"NUDP"+bytes([65+sport-42001,family])
                    def outgoing(payload):return packet(LOCAL,PEER,local,peer,sport,43000,payload)
                    def incoming(payload,fault=None):return packet(PEER,LOCAL,peer,local,43000,sport,payload,fault)
                    if sport == 42002 and key not in challenges and f == outgoing(hello):
                        challenge(family, sport)
                    elif key in challenges and key not in complete and f==outgoing(challenges[key][0]):
                        self.events.append(dict(ip=family,port=sport,challenge_ns=time.monotonic_ns()-challenges[key][1]))
                        complete.add(key)
                        inject(incoming(b""))
                    elif key==(6,42001) and (6,42002) in complete and key in complete and not survivor and f==outgoing(b"after-revocation"):
                        survivor=True
                        inject(incoming(b""))
                    else:raise ValueError("charge, multiplexage ou checksum émis incorrect")
            if not survivor or len(complete)!=4 or self.frames!=9 or self.rx_seul!=16:
                raise ValueError("parcours incomplet")
        except Exception as e:
            self.error=repr(e)
        finally:
            (self.out/"udp.json").write_text(json.dumps(self.events,indent=2)+"\n")


def verify(report,peer,serial):
    if peer.thread.is_alive() or peer.error or len(peer.events)!=4:
        raise ValueError(f"pair UDP incomplet {peer.error}")
    if any(s not in serial for s in ("UDP applications=[Exit(0), Exit(0)]","acteurs=[Exit(0), Exit(0), Exit(0)]",
                                     "materiel=Ok(()) retrait=Ok(","ETH3 drainage tx=9 rx=16 ","deux racines fermees")):
        raise ValueError("fin des cinq processus ou drainage incomplet")
    arm=report["arch"]=="arm"
    if arm:
        if not report["volume_relu_identique"] or "NET ARM bilan Ok(())" not in serial or report["domaines"]["slots_retenus"]:
            raise ValueError("restitution ARM ou intégrité du témoin")
    elif ("NET Q35 etat=Ok(())" not in serial or not report["temoin_q35"]["intact"]
          or not report["preuve_qi"]["racine_vide"] or report["preuve_qi"]["cookie"]!=3 or report["dma"]["bme_final"]):
        raise ValueError("restitution Q35 ou intégrité du témoin")
    def numbers(pattern):
        m=re.search(pattern,serial)
        if not m:raise ValueError(pattern)
        return list(map(int,m.groups()))
    report["fermeture"]=numbers(r"RESEAU fermeture credits=(\d+) rx=(\d+) rendus=(\d+) tx_complets=(\d+)")
    if report["fermeture"]!=[8,16,16,9]:raise ValueError("crédits réseau")
    report["decode"]=numbers(r"UDP reception invalides=(\d+) quota=(\d+) livres=(\d+) hors_socket=(\d+)")
    if report["decode"]!=[5,0,9,0]:raise ValueError("refus du service UDP")
    report["memoire_sessions_octets"],=numbers(r"UDP memoire_sessions=(\d+)")
    report["pages_4k"]=numbers(r"pages_ouverture=(\d+) pages_publication=(\d+)")
    app=re.search(r"UDP IPC A=(\[[^\]]+\]) B=(\[[^\]]+\])",serial)
    net=re.search(r"ETH3 IPC colonnes=.* client=(\[[^\]]+\]) service=(\[[^\]]+\]) pilote=(\[[^\]]+\])",serial)
    report["ipc"]={name:json.loads(row) for name,row in zip(("A","B","IP","Ethernet","pilote"),app.groups()+net.groups())}
    transport,=numbers(r"E3B transport_client=Some\((\d+)\)")
    if transport!=(1 if peer.cas=="udp-data" else 3) or (sum(report["ipc"]["IP"][2:4])==0)!=(transport==1):
        raise ValueError("négociation ou transferts Ethernet")
    report["transport_client"]=transport
    actors=re.findall(r"UDP application=(\d+) pid=(\d+) service=(\d+) racines=(\d+)",serial)
    if len(actors)!=2 or {a[0] for a in actors}!={"0","1"} or len({a[2] for a in actors})!=1 or len({a[1] for a in actors}|{actors[0][2]})!=3 or any(a[3]!="2" for a in actors):
        raise ValueError("identités ou racines IPC des titulaires")
    report["applications"]=actors
    report["latences"]=peer.events
    return True
