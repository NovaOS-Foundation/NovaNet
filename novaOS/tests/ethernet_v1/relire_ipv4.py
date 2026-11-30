"""Relire les captures de qualification sur fichier, indépendamment du pair et de l'invité."""
import argparse
import gzip
import hashlib
import json
from pathlib import Path
import struct

STATION = bytes.fromhex("525400123456")
PAIR = bytes.fromhex("024e56000001")
A, B = bytes((192, 0, 2, 1)), bytes((192, 0, 2, 2))


def require(test, label):
    if not test:
        raise ValueError(label)


def timed_frames(path):
    with gzip.open(path, "rb") as pcap:
        header = struct.unpack("<IHHIIII", pcap.read(24))
        require(header[:3] == (0xa1b2c3d4, 2, 4) and header[-1] == 1, "PCAP Ethernet")
        while raw := pcap.read(16):
            sec, usec, stored, actual = struct.unpack("<4I", raw)
            require(usec < 1_000_000 and stored == actual and 14 <= actual <= 1514, "record PCAP")
            frame = pcap.read(stored)
            require(len(frame) == stored, "capture tronquée")
            yield sec * 1_000_000 + usec, frame


def frames(path):
    for _, frame in timed_frames(path):
        yield frame


def checksum_valid(data):
    padded = data + (b"\0" if len(data) % 2 else b"")
    total = sum(n for n, in struct.iter_unpack("!H", padded))
    return total != 0 and total % 65535 == 0


def inspect(frame, outgoing):
    src, dst, src_ip, dst_ip = (STATION, PAIR, A, B) if outgoing else (PAIR, STATION, B, A)
    if frame[:12] != dst + src:
        return "mac", None
    if frame[12:14] != b"\x08\x00":
        return "ethertype", None
    header = frame[14:34]
    if len(header) < 20:
        return "longueur", None
    vi, _, size, _, frag, ttl, proto, _, source, dest = struct.unpack("!BBHHHBBH4s4s", header)
    # Une longueur IP altérée peut aussi invalider la somme d’en-tête.
    checks = ((vi >> 4 == 4, "version"), (vi & 15 == 5, "ihl"),
              (28 <= size <= 1500 and len(frame) == max(60, 14+size) and not any(frame[14+size:]), "longueur"),
              (proto == 1, "protocole"), (ttl != 0, "ttl"), (frag in (0, 0x4000), "fragment"),
              ((source, dest) == (src_ip, dst_ip), "adresse"), (checksum_valid(header), "checksum-ip"))
    for ok, reason in checks:
        if not ok:
            return reason, None
    body = frame[34:14+size]
    kind, code, _, ident, seq = struct.unpack_from("!BBHHH", body)
    if kind not in (0, 8) or code:
        return "code", None
    if not checksum_valid(body):
        return "checksum-icmp", None
    return "valide", (kind, ident, seq, body[8:])


def verify(capture):
    packet_list = list(frames(capture))
    if "historique-88b5" in capture.parts:
        require(len(packet_list) == 32 and all(f[:6] == STATION for f in packet_list), "filtre historique")
        require(sum(inspect(f, False)[0] == "valide" for f in packet_list) == 4, "témoins IPv4 historiques")
        require(all(f[:14] == STATION+PAIR+b"\x88\xb5" for f in packet_list[16:]), "témoins admis")
        return
    events = json.loads(capture.with_name("echo.json").read_text())
    revoked = "ipv4-revocation" in capture.parts
    require(len(events) == len(packet_list) == (1 if revoked else 18), "nombre de trames")
    accepted = {}
    invalid = {"mac", "ethertype", "version", "ihl", "ttl", "protocole", "adresse",
               "fragment", "code", "longueur", "checksum-ip", "checksum-icmp"}
    for event, frame in zip(events, packet_list, strict=True):
        label = event["action"]
        require(event["sha256"] == hashlib.sha256(frame).hexdigest(), "empreinte de trame")
        result, echo = inspect(frame, label.startswith("guest-"))
        if label in invalid:
            # Le vecteur longueur raccourcit ou allonge un datagramme de taille Ethernet minimale.
            if label == "longueur" and result == "checksum-ip":
                require(int.from_bytes(frame[16:18], "big") != 45, "longueur annoncée intacte")
            else:
                require(result == label, f"{label}: {result}")
            invalid.remove(label)
        else:
            require(result == "valide" and label not in accepted, f"trame {label}")
            accepted[label] = echo
    request = accepted["guest-request"]
    require(request == (8, 0x4e56, 1, b"NovaOS ICMP Echo!"), "requête invitée")
    if revoked:
        return
    require(not invalid and len(accepted) == 6, "couverture du trafic")
    challenge = accepted["peer-request"]
    size = 1472 if "ipv4-data" in capture.parts else 47
    require(challenge[0] == 8 and len(challenge[3]) == size, "défi du pair")
    require(accepted["guest-reply"] == (0, *challenge[1:]), "réponse au défi du pair")
    require(accepted["peer-reply"] == (0, *request[1:]), "réponse à la requête invitée")
    require(accepted["identifiant-sans-demande"][1] != request[1] and
            accepted["contenu-sans-demande"][3] != request[3], "contrôles de corrélation")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("capture", nargs="+", type=Path)
    for path in parser.parse_args().capture:
        verify(path)
        print("OK", path)
