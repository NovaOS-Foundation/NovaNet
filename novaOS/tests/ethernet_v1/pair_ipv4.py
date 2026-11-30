"""Pair IPv4 autonome du banc Ethernet v1. Uniquement le socketpair hérité."""
import gzip
import hashlib
import json
import re
import secrets
import struct
import threading
import time

LOCAL, PEER = bytes.fromhex("525400123456"), bytes.fromhex("024e56000001")
IP_LOCAL, IP_PEER = bytes((192, 0, 2, 1)), bytes((192, 0, 2, 2))
GUEST_TEXT = b"NovaOS ICMP Echo!"


def private_link(args, fd):
    """Refuser un autre backend, même en présence du bon descripteur hérité."""
    if (args.count("-netdev") != 1 or args.count("-nic") != 1 or "-net" in args
            or args[args.index("-nic")+1] != "none"
            or not re.fullmatch(rf"socket,id=[a-z0-9]+,fd={fd}", args[args.index("-netdev")+1])):
        raise ValueError("le pair doit être l'unique socket privé hérité")


def checksum(data):
    padded = data + bytes(len(data) % 2)
    value = sum(int.from_bytes(padded[p:p+2], "big") for p in range(0, len(padded), 2))
    while value > 65535:
        value = (value >> 16) + (value & 65535)
    return value ^ 65535


def packet(dst, src, src_ip, dst_ip, kind, ident, sequence, data,
           version=0x45, frag=0x4000, ttl=64, protocol=1, code=0, ethertype=0x0800):
    icmp = struct.pack("!BBHHH", kind, code, 0, ident, sequence) + data
    icmp = icmp[:2] + struct.pack("!H", checksum(icmp)) + icmp[4:]
    header = struct.pack("!BBHHHBBH4s4s", version, 0, 20 + len(icmp), sequence, frag,
                         ttl, protocol, 0, src_ip, dst_ip)
    ip = header[:10] + struct.pack("!H", checksum(header)) + header[12:]
    return (dst + src + struct.pack("!H", ethertype) + ip + icmp).ljust(60, b"\0")


def receive(stream):
    header = stream.read(4)
    if not header:
        return None
    if len(header) != 4:
        raise ValueError("préfixe QEMU incomplet")
    n, = struct.unpack("!I", header)
    if not 60 <= n <= 1514:
        raise ValueError("longueur Ethernet hors profil")
    frame = stream.read(n)
    if len(frame) != n:
        raise ValueError("trame tronquée")
    return frame


def identifier(frame):
    if frame[:14] != PEER + LOCAL + b"\x08\x00":
        raise ValueError("origine ou destination inattendue")
    total = struct.unpack_from("!H", frame, 16)[0]
    if not 28 <= total <= 1500 or len(frame) != max(60, 14 + total):
        raise ValueError("longueur IPv4")
    if checksum(frame[14:34]) or checksum(frame[34:14+total]):
        raise ValueError("checksum émis par l’invité")
    return struct.unpack_from("!HH", frame, 38)


class Pair:
    def __init__(self, sock, out, cas):
        self.sock, self.out, self.cas = sock, out, cas
        self.frames = self.octets = self.first = self.last = 0
        self.rx_perf = self.rx_seul = self.filtrees = 0
        self.error = None
        self.events = []
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        try:
            with self.sock.makefile("rb") as stream, gzip.open(self.out/"pair.pcap.gz", "xb") as trace:
                trace.write(struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))

                def record(label, data):
                    stamp = time.time_ns() // 1000
                    trace.write(struct.pack("<IIII", stamp//1000000, stamp%1000000, len(data), len(data)) + data)
                    self.events.append(dict(action=label, ns=time.monotonic_ns(), sha256=hashlib.sha256(data).hexdigest()))

                def inject(label, data):
                    record(label, data)
                    self.sock.sendall(struct.pack("!I", len(data)) + data)
                    self.rx_seul += 1

                expect = packet(PEER, LOCAL, IP_LOCAL, IP_PEER, 8, 0x4e56, 1, GUEST_TEXT)
                actual = receive(stream)
                if actual != expect:
                    raise ValueError("requête invitée différente de l’oracle")
                ident, seq = identifier(actual)
                record("guest-request", actual)
                self.frames = 1
                self.octets = len(actual)
                self.first = time.monotonic_ns()
                if self.cas != "ipv4-revocation":
                    def incoming(**kw):
                        args = dict(dst=LOCAL, src=PEER, src_ip=IP_PEER, dst_ip=IP_LOCAL,
                                    kind=0, ident=ident, sequence=seq, data=GUEST_TEXT)
                        args.update(kw)
                        return packet(**args)
                    # Les demandes négatives qui traversent L2 ne doivent jamais susciter de réponse.
                    for label, fields in [
                        ("mac", dict(src=bytes.fromhex("024e56000002"))),
                        ("ethertype", dict(ethertype=0x88b5)),
                        ("version", dict(version=0x65)), ("ihl", dict(version=0x46)),
                        ("ttl",dict(ttl=0)), ("protocole",dict(protocol=17)),
                        ("adresse",dict(src_ip=bytes((192,0,2,3)))),
                        ("fragment",dict(frag=0x2000)), ("code",dict(code=1)),
                    ]:
                        inject(label, incoming(kind=8, **fields))
                    for label, offset in [("longueur", 17), ("checksum-ip", 24), ("checksum-icmp", 36)]:
                        corrupt = bytearray(incoming(kind=8))
                        corrupt[offset] ^= 1
                        inject(label, bytes(corrupt))
                    inject("identifiant-sans-demande",incoming(ident=ident+1))
                    inject("contenu-sans-demande",incoming(data=GUEST_TEXT[::-1]))
                    # Un défi propre au démarrage rend observable la copie effective des données reçues.
                    challenge = secrets.token_bytes(1472 if self.cas == "ipv4-data" else 47)
                    rid, rs = struct.unpack("!HH", challenge[:4])
                    req = incoming(kind=8, ident=rid, sequence=rs, data=challenge)
                    inject("peer-request", req)
                    answer = receive(stream)
                    if answer != packet(PEER,LOCAL,IP_LOCAL,IP_PEER,0,rid,rs,challenge):
                        raise ValueError("réponse au défi différente de l’oracle")
                    identifier(answer)
                    record("guest-reply", answer)
                    self.frames += 1
                    self.octets += len(answer)
                    inject("peer-reply", incoming())
                self.last = time.monotonic_ns()
                if receive(stream) is not None:
                    raise ValueError("émission supplémentaire hors parcours")
        except Exception as exc:
            self.error = str(exc)
        finally:
            (self.out/"echo.json").write_text(json.dumps(self.events,indent=2) + "\n")


def verify(report, peer, serial):
    revoked = peer.cas.endswith("-revocation")
    dual = peer.cas.startswith("reseau")
    arm = report["arch"] == "arm"
    selection = re.search(r"E3B transport_client=Some\((\d+)\)", serial)
    result = re.search(r"ETH3 IPC colonnes=.* client=(\[[^\]]+\]) service=(\[[^\]]+\]) pilote=(\[[^\]]+\])", serial)
    if not result or not selection:
        raise ValueError("compteurs IPC ou négociation absents")
    report["ipc"] = {name:json.loads(row) for name,row in zip(("reseau" if dual else "ipv4","ethernet","pilote"), result.groups())}
    report["transport_client"] = int(selection[1])
    if report["transport_client"] != (1 if peer.cas.endswith("-data") else 3):
        raise ValueError("transport inattendu")
    client = report["ipc"]["reseau" if dual else "ipv4"]
    if (sum(client[2:4]) == 0) != (peer.cas.endswith("-data")):
        raise ValueError("données et compteurs PUT/TAKE incohérents")
    mem = re.search(r"pages_ouverture=(\d+) pages_publication=(\d+)", serial)
    if not mem:
        raise ValueError("mesures mémoire absentes")
    report["pages_4k_port"] = dict(ouverture=int(mem[1]),publication=int(mem[2]))
    if dual:
        mem_net = re.search(r"RESEAU mem voisins=(\d+)/(\d+) requetes=(\d+)/(\d+) etat=(\d+)",serial)
        if not mem_net:
            raise ValueError("mémoire du service absente")
        report["memoire_etat_reseau"] = dict(zip(("voisins","cache_octets","requetes","correlations_octets","etat_octets"),map(int,mem_net.groups())))
    if peer.thread.is_alive() or peer.error or peer.frames != ((2 if dual else 1) if revoked else (20 if dual else 2)):
        raise ValueError("capture du pair incomplète: "+str(peer.error))
    if arm and not report["volume_relu_identique"]:
        raise ValueError("volume P9 modifié")
    if not arm and not report["temoin_q35"]["intact"]:
        raise ValueError("écriture sur le témoin SATA")
    if not arm and (not report["preuve_qi"]["racine_vide"] or report["preuve_qi"]["cookie"] != 3
                    or report["dma"]["bme_final"]):
        raise ValueError("reçu VT-d ou fermeture BME absent")
    if revoked:
        if ("acteurs=[Exit(10), Exit(0), Exit(0)]" not in serial or "materiel=Err(5)" not in serial
            or ("tx_publies=2" if dual else "tx_publies=1") not in serial):
            raise ValueError("preuve de révocation du titulaire incomplète")
        if arm:
            if ("rendus=8 quarantaine=14 detache=false" not in serial or
                "quarantaine disque_lisible=true cadres_retenus=23" not in serial or
                len(report["domaines"]["slots_retenus"]) != 14):
                raise ValueError("propriétaire ou pages en quarantaine indéterminés")
        elif "NET Q35 retrait cookie=3 racine_vide=true rendus=27 permanents=3" not in serial:
            raise ValueError("restitution VT-d non prouvée")
    else:
        attendu = "NET ARM bilan Ok(())" if arm else "NET Q35 etat=Ok(())"
        if (attendu not in serial or "acteurs=[Exit(0), Exit(0), Exit(0)]" not in serial
            or "materiel=Ok(()) retrait=Ok(" not in serial or ("ETH3 drainage tx=20 rx=32 " if dual else "ETH3 drainage tx=2 rx=16 ") not in serial):
            raise ValueError("restitution nominale incomplète")
        counts = re.search(r"(?:IPV4|RESEAU) decode invalides=(\d+) sans_demande=(\d+) correspondances=(\d+) reponses=(\d+)", serial)
        if not counts or tuple(map(int, counts.groups())) != ((6, 4, 8, 4) if dual else (10, 2, 1, 1)):
            raise ValueError("comptages du décodeur et de la corrélation")
        closure = re.search(r"(?:IPV4|RESEAU) fermeture credits=(\d+) rx=(\d+) rendus=(\d+) tx_complets=(\d+)", serial)
        if not closure or tuple(map(int, closure.groups())) != ((8, 30, 30, 20) if dual else (8, 14, 14, 2)):
            raise ValueError("crédits ou reçus à la fermeture")
        report["fermeture"] = dict(zip(("credits","rx","rendus","tx_complets"),map(int,closure.groups())))
        report["reception_reseau" if dual else "reception_ipv4"] = dict(zip(("invalides","sans_demande","correspondances","reponses"),map(int,counts.groups())))
        event = {e["action"]:e["ns"] for e in peer.events}
        if dual:
            starts = [e["ns"] for e in peer.events if e["action"]=="challenge"]
            ends = [e["ns"] for e in peer.events if e["action"]=="answer"]
            report["aller_retour_pair_ns"] = [b-a for a,b in zip(starts,ends,strict=True)]
        else:
            report["aller_retour_pair_ns"] = event["guest-reply"] - event["peer-request"]
    return True
