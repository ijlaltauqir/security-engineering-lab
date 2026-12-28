"""Build packets and capture files in code, so that no real traffic is ever in this repository.

This file does not use netsentry. If the tests built packets with the same code that reads
them, one wrong idea could be on both sides, and no test would notice.

    python tests/captures.py     writes eight .pcapng files into the current folder
"""

import base64
import random
import struct
from ipaddress import ip_address
from pathlib import Path

FIN, SYN, RST, PSH, ACK, URG = 1, 2, 4, 8, 16, 32
IPV4, IPV6, ARP = 0x0800, 0x86DD, 0x0806
TCP, UDP = 6, 17
ETHERNET = 1
START = 1_767_225_600  # 2026-01-01 00:00:00 UTC

CLIENT, SERVER, RESOLVER, ATTACKER = "192.0.2.10", "198.51.100.20", "192.0.2.53", "203.0.113.7"
CLIENT6, ATTACKER6 = "2001:db8::10", "2001:db8:bad::7"

# The local network, with the MAC addresses of its devices.
ROUTER, NEIGHBOUR, LIAR = "192.0.2.1", "192.0.2.11", "192.0.2.66"
CLIENT_MAC, ROUTER_MAC, NEIGHBOUR_MAC, LIAR_MAC = (
    bytes.fromhex(f"0200000000{last}") for last in ("10", "01", "11", "66")
)
EVERYBODY = b"\xff" * 6


def tcp(sport, dport, flags, data=b"", words=5, seq=1000):
    return struct.pack(">HHIIHHHH", sport, dport, seq, 0, words << 12 | flags, 64240, 0, 0) + data


def udp(sport, dport, data=b"", length=None):
    length = 8 + len(data) if length is None else length
    return struct.pack(">HHHH", sport, dport, length, 0) + data


def dns(name, *, answer=False):
    """A DNS question for the address of a name, or the answer to it."""
    labels = name if isinstance(name, tuple) else name.encode().split(b".")
    text = b"".join(bytes([len(label)]) + label for label in labels) + b"\0"
    message = struct.pack(">HHHHHH", 7, 0x8180 if answer else 0x0100, 1, answer, 0, 0)
    message += text + struct.pack(">HH", 1, 1)
    if answer:
        # 0xC00C means "the name that is at byte 12", so that it is not written twice.
        message += struct.pack(">HHHIH", 0xC00C, 1, 1, 60, 4) + ip_address(SERVER).packed
    return message


def say(message, *, at=0.0, client=CLIENT, server=RESOLVER, sport=50000):
    """Send any bytes to the port of DNS."""
    build = ipv6 if ":" in client else ipv4
    return [(at, ethernet(build(client, server, UDP, udp(sport, 53, message))))]


def ask(name, **fields):
    """Send one question to a DNS server."""
    return say(dns(name), **fields)


def carry(data, domain="t.example.com", size=110):
    """Write data into names of a domain, as the tunnel programs do."""
    names = []
    for start in range(0, len(data), size):
        text = base64.b32encode(data[start : start + size]).decode().rstrip("=").lower()
        labels = [text[at : at + 60] for at in range(0, len(text), 60)]
        names.append(".".join([*labels, domain]))
    return names


def ipv4(
    source, destination, protocol, content, *, length=None, fragment=0, more=False, first=0x45
):
    length = 20 + len(content) if length is None else length
    header = struct.pack(
        ">BBHHHBBH", first, 0, length, 1, more << 13 | fragment // 8, 64, protocol, 0
    )
    return header + ip_address(source).packed + ip_address(destination).packed + content


def ipv6(source, destination, next_header, content, *, length=None):
    length = len(content) if length is None else length
    header = struct.pack(">IHBB", 6 << 28, length, next_header, 64)
    return header + ip_address(source).packed + ip_address(destination).packed + content


def fragment6(next_header, content, *, offset=0, more=False):
    """The IPv6 fragment header. In IPv6, this is protocol 44."""
    return struct.pack(">BBHI", next_header, 0, offset | more, 1) + content


def options6(next_header, content=b""):
    """An empty options header. As "hop-by-hop" this is protocol 0, for the destination 60."""
    return bytes([next_header, 0, 1, 4, 0, 0, 0, 0]) + content


def ethernet(content, network=None, vlans=(), by=ROUTER_MAC, to=CLIENT_MAC):
    if network is None:
        network = IPV6 if content[0] >> 4 == 6 else IPV4
    tags = b"".join(struct.pack(">HH", 0x8100, vlan) for vlan in vlans)
    frame = to + by + tags + struct.pack(">H", network) + content
    return frame.ljust(60, b"\0")  # a network card fills up short frames


def arp(mac, address, target, *, question=False, kind=None, to=None, by=None, hardware=1):
    """One ARP message in its frame: "I have this address, and my network card is mac"."""
    kind = kind or (1 if question else 2)
    to = to or (EVERYBODY if question else CLIENT_MAC)
    content = struct.pack(">HHBBH", hardware, IPV4, 6, 4, kind)
    content += mac + ip_address(address).packed
    content += (b"\0" * 6 if question else to) + ip_address(target).packed
    return ethernet(content, ARP, by=by or mac, to=to)


def segment(source, destination, sport, dport, flags, data=b"", seq=1000):
    """One TCP packet in its frame."""
    build = ipv6 if ":" in source else ipv4
    return ethernet(build(source, destination, TCP, tcp(sport, dport, flags, data, seq=seq)))


def probe(source, target, port, *, at=0.0, flags=SYN, answer="closed", sport=40000, data=b""):
    """One question of a scanner, and what the target says to it."""
    frames = [(at, segment(source, target, sport, port, flags, data))]
    if answer == "closed":
        frames.append((at + 0.01, segment(target, source, port, sport, RST | ACK, seq=0)))
    if answer == "open":
        frames.append((at + 0.01, segment(target, source, port, sport, SYN | ACK)))
        # The computer of the scanner knows nothing about the question of nmap, so it says no.
        frames.append((at + 0.02, segment(source, target, sport, port, RST)))
    return frames


def talk(client, server, port, *, at=0.0, sport=50000, sent=b"GET /", received=b"200 OK"):
    """A normal conversation. An empty text is not sent."""
    frames = [
        segment(client, server, sport, port, SYN),
        segment(server, client, port, sport, SYN | ACK),
        segment(client, server, sport, port, ACK),
    ]
    if sent:
        frames.append(segment(client, server, sport, port, PSH | ACK, sent))
        frames.append(segment(server, client, port, sport, ACK))
    if received:
        frames.append(segment(server, client, port, sport, PSH | ACK, received))
    frames.append(segment(client, server, sport, port, FIN | ACK))
    frames.append(segment(server, client, port, sport, FIN | ACK))
    frames.append(segment(client, server, sport, port, ACK))
    return [(at + step / 100, frame) for step, frame in enumerate(frames)]


def connect(client, server, port, *, at=0.0, sport=50000, seq=1000, answered=True):
    """Only the beginning of a connection."""
    frames = [(at, segment(client, server, sport, port, SYN, seq=seq))]
    if answered:
        frames.append((at + 0.01, segment(server, client, port, sport, SYN | ACK)))
        frames.append((at + 0.02, segment(client, server, sport, port, ACK, seq=seq + 1)))
    return frames


def send(*pieces, at=0.0, client=CLIENT, server=SERVER, port=80, sport=50000, seq=1000):
    """A connection where the client sends these pieces, each one in its own packet."""
    frames = connect(client, server, port, at=at, sport=sport, seq=seq)
    seq += 1  # the SYN counts like one byte
    for number, piece in enumerate(pieces):
        frame = segment(client, server, sport, port, PSH | ACK, piece, seq=seq % 2**32)
        frames.append((at + 0.03 + number / 100, frame))
        seq += len(piece)
    return frames


def web(line, *headers, body=b""):
    """An HTTP request."""
    head = [line + b" HTTP/1.1", b"Host: example.com", *headers]
    if body:
        head.append(b"Content-Length: %d" % len(body))
    return b"\r\n".join(head) + b"\r\n\r\n" + body


def basic(user, password):
    return b"Authorization: Basic " + base64.b64encode(user + b":" + password)


def handed_to(hop, frames, client=CLIENT, client_mac=CLIENT_MAC):
    """The same IPv4 packets, but the client gives them to this device, and gets them from it."""
    result = []
    for at, frame in frames:
        is_from_client = frame[26:30] == ip_address(client).packed
        link = hop + client_mac if is_from_client else client_mac + hop
        result.append((at, link + frame[12:]))
    return result


def browse(hop, *, at=0.0, websites=6, first=0):
    """The client opens some websites, and every packet goes over this device."""
    frames = []
    for number in range(first, first + websites):
        host, sport = f"198.51.100.{20 + number}", 50000 + number
        frames += talk(CLIENT, host, 443, at=at + number - first, sport=sport)
    return handed_to(hop, frames)


def pcap(frames, *, order="<", nano=False, link=ETHERNET):
    """frames: a list of (seconds after START, bytes), and maybe the length in the network."""
    ticks = 1_000_000_000 if nano else 1_000_000
    magic = 0xA1B23C4D if nano else 0xA1B2C3D4
    parts = [struct.pack(order + "IHHiIII", magic, 2, 4, 0, 0, 262_144, link)]
    for seconds, data, *length in frames:
        whole, fraction = divmod(START * ticks + round(seconds * ticks), ticks)
        sizes = len(data), *(length or [len(data)])
        parts += struct.pack(order + "IIII", whole, fraction, *sizes), data
    return b"".join(parts)


def block(block_type, body, *, order="<", length=None):
    body += b"\0" * (-len(body) % 4)
    length = struct.pack(order + "I", 12 + len(body) if length is None else length)
    return struct.pack(order + "I", block_type) + length + body + length


def section(order="<", major=1):
    return block(0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, major, 0, -1), order=order)


def interface(link=ETHERNET, options=b"", order="<"):
    return block(1, struct.pack(order + "HHI", link, 0, 0) + options, order=order)


def option(code, value, order="<"):
    return struct.pack(order + "HH", code, len(value)) + value + b"\0" * (-len(value) % 4)


def packet_block(seconds, data, *, number=0, ticks=1_000_000, order="<", saved=None):
    time = START * ticks + round(seconds * ticks)
    saved = len(data) if saved is None else saved
    fields = number, time >> 32, time & 0xFFFFFFFF, saved, len(data)
    return block(6, struct.pack(order + "IIIII", *fields) + data, order=order)


def pcapng(frames):
    return section() + interface() + b"".join(packet_block(*frame) for frame in frames)


def demo():
    """A client asks for an address, opens a website, and finds one closed port."""

    def out(content, protocol=TCP, server=SERVER):
        return ethernet(ipv4(CLIENT, server, protocol, content))

    def back(content, protocol=TCP, server=SERVER):
        return ethernet(ipv4(server, CLIENT, protocol, content))

    return [
        (0.0, out(udp(50001, 53, dns("example.com")), UDP, RESOLVER)),
        (0.012, back(udp(53, 50001, dns("example.com", answer=True)), UDP, RESOLVER)),
        (0.02, out(tcp(50002, 443, SYN))),
        (0.05, back(tcp(443, 50002, SYN | ACK))),
        (0.051, out(tcp(50002, 443, ACK))),
        (0.052, out(tcp(50002, 443, PSH | ACK, b"x" * 300))),
        (0.09, back(tcp(443, 50002, PSH | ACK, b"y" * 1200))),
        (0.1, out(tcp(50002, 443, FIN | ACK))),
        (0.13, back(tcp(443, 50002, FIN | ACK))),
        (0.131, out(tcp(50002, 443, ACK))),
        (0.2, out(tcp(50003, 8443, SYN))),
        (0.23, back(tcp(8443, 50003, RST | ACK, seq=0))),
    ]


def scans():
    """Three scans, and a normal client who talks to more computers than the scanners."""
    frames = []
    for number in range(40):
        frames += talk(CLIENT, f"198.51.100.{100 + number}", 443, at=number, sport=50000 + number)
    for port in range(20, 45):
        answer = "open" if port in (22, 25) else "closed"
        frames += probe(ATTACKER, SERVER, port, at=5 + port / 10, answer=answer)
    for host in range(101, 131):
        answer = "open" if host == 107 else "silent"
        frames += probe("192.0.2.66", f"192.0.2.{host}", 445, at=10 + host / 10, answer=answer)
    for port in (22, 80, 3389):
        flags = FIN | PSH | URG
        frames += probe("203.0.113.99", SERVER, port, at=30 + port / 1000, flags=flags)
    return sorted(frames, key=lambda frame: frame[0])


def spoofing():
    """The client opens websites. Then the liar says that he is the router, and gets them."""
    frames = [
        (0.0, arp(CLIENT_MAC, CLIENT, ROUTER, question=True)),
        (0.001, arp(ROUTER_MAC, ROUTER, CLIENT)),
        *browse(ROUTER_MAC, at=1),
        # The router looks for the client from time to time, and so its real address is seen.
        (25.0, arp(ROUTER_MAC, ROUTER, CLIENT, question=True)),
        (25.001, arp(CLIENT_MAC, CLIENT, ROUTER, to=ROUTER_MAC)),
        *browse(LIAR_MAC, at=30.5, first=6),
    ]
    for number in range(15):
        at = 20.5 + 2 * number
        frames.append((at, arp(LIAR_MAC, ROUTER, CLIENT)))
        frames.append((at + 0.001, arp(LIAR_MAC, CLIENT, ROUTER, to=ROUTER_MAC)))
    return sorted(frames, key=lambda frame: frame[0])


def tunnel():
    """A client looks up 60 normal names, and a program on it sends 5,000 secret bytes out."""
    frames = []
    for number in range(60):
        frames += ask(f"img{number}.cdn.example.net", at=number)
    secret = random.Random(1).randbytes(5000)  # noqa: S311  it only has to look random
    for number, name in enumerate(carry(secret)):
        frames += ask(name, at=10.5 + number, sport=50001)
    return sorted(frames, key=lambda frame: frame[0])


def beacon():
    """A person opens a website 40 times, and a program calls its master every 50 to 60 seconds."""
    chance = random.Random(2)  # noqa: S311  not for a secret
    frames = []
    at = 0.0
    for number in range(40):
        frames += talk(CLIENT, SERVER, 443, at=at, sport=50000 + number)
        at += chance.expovariate(1 / 40)
    at = 5.0
    for number in range(30):
        frames += talk(CLIENT, ATTACKER, 443, at=at, sport=51000 + number)
        at += chance.uniform(50, 60)
    return sorted(frames, key=lambda frame: frame[0])


SECRET = b"never-show-this"


def passwords():
    """The same password goes to a router, to a website and to an FTP server."""
    form = b"Content-Type: application/x-www-form-urlencoded"
    page = web(b"GET /status", basic(b"admin", SECRET))
    login = web(b"POST /login", form, body=b"user=alice&password=" + SECRET)
    head, body = login[:-20], login[-20:]  # the cut is in the middle of the password field
    return [
        *send(page, page, server=ROUTER),
        *send(web(b"GET /"), head, body, at=5, sport=50001),
        *send(b"USER alice\r\n", b"PASS " + SECRET + b"\r\n", at=9, port=21, sport=50002),
        *send(b"USER anonymous\r\n", b"PASS me@example.com\r\n", at=12, port=21, sport=50003),
    ]


def later(seconds, frames):
    return [(at + seconds, frame) for at, frame in frames]


def incident():
    """All of them, one after the other, as in one long attack of 40 minutes."""
    frames = [
        *later(60, scans()),
        *later(300, spoofing()),
        *later(335, passwords()),
        *later(420, beacon()),
        *later(1500, tunnel()),
    ]
    return sorted(frames, key=lambda frame: frame[0])


def hostile():
    """Tricks that hide something, or that make a reader see something false."""
    syn, fake = tcp(40000, 22, SYN), tcp(22, 40000, SYN)
    # The flags of the SYN are in the second half (nmap -f does this).
    first_half = ipv4(ATTACKER, SERVER, TCP, syn[:8], more=True)
    second_half = ipv4(ATTACKER, SERVER, TCP, syn[8:], fragment=8)
    # The middle of a message looks like a TCP header, and an empty options header is before it.
    fake_ports = ipv6(ATTACKER6, CLIENT6, 0, options6(44, fragment6(TCP, fake, offset=1232)))
    wrong_length = ipv4(ATTACKER, SERVER, TCP, syn, length=1400)
    honest = ethernet(ipv4(ATTACKER, SERVER, TCP, syn))
    return b"".join(
        [
            section(),
            interface(),
            packet_block(0, ethernet(first_half)),
            packet_block(0, ethernet(second_half)),
            packet_block(1, ethernet(fake_ports)),
            packet_block(2, ethernet(wrong_length)),
            block(3, struct.pack("<I", len(honest)) + honest),  # saved without a time
            packet_block(3, honest),
            block(99, b"", length=0),  # hides everything that comes after it
            packet_block(4, honest),
        ]
    )


if __name__ == "__main__":
    Path("demo.pcapng").write_bytes(pcapng(demo()))
    Path("scans.pcapng").write_bytes(pcapng(scans()))
    Path("spoofing.pcapng").write_bytes(pcapng(spoofing()))
    Path("tunnel.pcapng").write_bytes(pcapng(tunnel()))
    Path("beacon.pcapng").write_bytes(pcapng(beacon()))
    Path("passwords.pcapng").write_bytes(pcapng(passwords()))
    Path("incident.pcapng").write_bytes(pcapng(incident()))
    Path("hostile.pcapng").write_bytes(hostile())
    print("wrote demo, scans, spoofing, tunnel, beacon, passwords, incident and hostile (.pcapng)")
