"""A working day in a small office, made in code. Everybody in it is honest.

So every alert here is a false one, and measure.py counts them. The numbers below are my choice.
Real traffic is personal data, so there is none in this repository.
"""

from itertools import count
from string import ascii_lowercase, digits

from captures import (
    RESOLVER,
    ROUTER,
    ROUTER_MAC,
    SYN,
    arp,
    ask,
    dns,
    ethernet,
    ipv4,
    probe,
    segment,
    talk,
    udp,
    web,
)

DAY = 8 * 3600.0
PEOPLE = [f"192.0.2.{number}" for number in range(100, 120)]
SPECIAL = "192.0.2.150"  # the computer with one of the programs at the end of this file

PAUSE = 25.0  # seconds between two pages. Half of the pauses are shorter
STAYS = 0.7  # so often, the next page is on the same website
BREAK = 0.04  # and so often, a meeting or a coffee comes first
KEEPS_NAME = 300.0  # seconds. So long, a computer does not ask for the same name again
ASKS_ROUTER = 240.0  # seconds between two ARP questions of one computer

# A few websites are very popular, and most of them are not.
POPULARITY = [1 / (number + 1) for number in range(240)]

# What happens to a connection. All others are normal.
DEAD = 0.02  # no answer
CLOSED = 0.01  # "this port is closed"
UNUSED = 0.05  # the browser opens it just in case, and never needs it

FORM = b"Content-Type: application/x-www-form-urlencoded"


def day(chance):
    """All traffic of one day, but not yet in the right order."""
    frames = []
    for address in PEOPLE:
        frames += keep_contact(address, mac_of(address), 0, DAY, chance)
        frames += browse(address, chance)
    for number in range(200, 205):
        frames += two_guests(f"192.0.2.{number}", number, chance)
    return frames


def mac_of(address):
    """Every local device has its own MAC address. The way to all others is the router."""
    network, _, last = address.rpartition(".")
    is_local = network == "192.0.2" and address != ROUTER
    return bytes([2, 0, 0, 0, 1, int(last)]) if is_local else ROUTER_MAC


def with_macs(frames):
    """Write the MAC addresses into IPv4 packets. So the router is known as in a real network."""
    result = []
    for at, frame in frames:
        source, destination = (".".join(map(str, frame[i : i + 4])) for i in (26, 30))
        result.append((at, mac_of(destination) + mac_of(source) + frame[12:]))
    return result


def pages(chance):
    """When does a person open a page, and on which website?"""
    at = chance.uniform(0, 1800)
    website = 0
    while at < DAY:
        if chance.random() > STAYS:
            [website] = chance.choices(range(len(POPULARITY)), POPULARITY)
        yield at, website
        at += PAUSE * chance.lognormvariate(0, 1)
        if chance.random() < BREAK:
            at += chance.uniform(600, 3600)


def servers_of(website, chance):
    """A page comes from the server of the website, and from three that many websites share."""
    group = website % 10
    new = "".join(chance.choices(ascii_lowercase + digits, k=16))
    return [
        (f"www.site{website}.example", f"198.51.100.{website + 1}"),
        (f"img{website}.pictures{group}.example", f"203.0.113.{200 + group}"),
        (f"d{website * 48_271 % 999_983:x}.cdn.example", f"203.0.113.{220 + group}"),
        (f"{new}.ads.example", "203.0.113.240"),  # another name for every page
    ]


def browse(client, chance):
    frames = []
    ports = count(20_000)
    asked = {}
    for page, website in pages(chance):
        for number, (name, server) in enumerate(servers_of(website, chance)):
            at = page + number / 10
            if at - asked.get(name, -DAY) > KEEPS_NAME:
                asked[name] = at
                frames += look_up(name, client, at, next(ports))
            # One website in ten is old and has no encryption.
            is_old = number == 0 and website % 10 == 0
            request = {"port": 80, "sent": old_request(chance)} if is_old else {"port": 443}
            frames += visit(client, server, at + 0.05, next(ports), chance, **request)
    return with_macs(frames)


def look_up(name, client, at, sport):
    answer = udp(53, sport, dns(name, answer=True))
    return [
        *ask(name, at=at, client=client, sport=sport),
        (at + 0.02, ethernet(ipv4(RESOLVER, client, 17, answer))),
    ]


def old_request(chance):
    """Requests that everybody can read. They talk about passwords, but have none in them."""
    return chance.choice(
        [
            web(b"GET /news?page=2&user=guest"),
            web(b"GET /help/reset-password"),
            web(b"POST /search", FORM, body=b"q=how+to+change+my+password"),
            web(b"POST /newsletter", FORM, body=b"email=me%40example.com&agree=yes"),
        ]
    )


def visit(client, server, at, sport, chance, port, sent=b"\x16\x03\x01 hello"):
    """One connection. The first bytes of an encrypted one are always 16 03."""
    fate = chance.random()
    if fate < DEAD:
        # No answer, so the computer sends the same question again.
        return [
            (at + wait, segment(client, server, sport, port, SYN, seq=sport))
            for wait in (0, 1, 3, 7)
        ]
    if fate < DEAD + CLOSED:
        return probe(client, server, port, at=at, sport=sport)
    if fate < DEAD + CLOSED + UNUSED:
        return talk(client, server, port, at=at, sport=sport, sent=b"", received=b"")
    return talk(client, server, port, at=at, sport=sport, sent=sent)


def keep_contact(address, mac, start, end, chance):
    """The ARP messages of one computer: "I am here", and then it asks for the router."""
    frames = [(start, arp(mac, address, address, question=True))]
    at = start + 1
    while at < end:
        frames.append((at, arp(mac, address, ROUTER, question=True)))
        frames.append((at + 0.001, arp(ROUTER_MAC, ROUTER, address, to=mac)))
        frames.append((at + 9, arp(ROUTER_MAC, ROUTER, address, question=True)))
        frames.append((at + 9.001, arp(mac, address, ROUTER, to=ROUTER_MAC)))
        at += chance.uniform(0.5, 1.5) * ASKS_ROUTER
    return frames


def two_guests(address, number, chance):
    """A guest leaves, and the next one gets the same address. This is not an attack."""
    leaves = chance.uniform(0.2, 0.6) * DAY
    comes = leaves + chance.uniform(600, 7200)
    return [
        *keep_contact(address, bytes([2, 0, 0, 0, 2, number]), 0, leaves, chance),
        *keep_contact(address, bytes([2, 0, 0, 0, 3, number]), comes, DAY, chance),
    ]


# Good programs that can look like an attack. Each one runs for one day, without the people.


def mail_program(chance):
    """Looks for new mail every 5 minutes."""
    return every(300, chance, lambda at, port: [("203.0.113.25", 993, at, port)])


def hourly_update(chance):
    """Looks for a new version once an hour."""
    return every(3600, chance, lambda at, port: [("203.0.113.26", 443, at, port)])


def monitoring(chance):
    """Tries every 5 minutes if 30 servers still accept a connection, and says nothing to them."""

    def check(at, port):
        return [(f"198.51.100.{number}", 443, at + number, port) for number in range(30)]

    return every(300, chance, check, sent=b"", received=b"")


def every(seconds, chance, calls, **messages):
    """One program makes these calls again and again, at regular times."""
    frames = []
    at = chance.uniform(0, seconds)
    port = 20_000
    while at < DAY:
        for server, service, time, sport in calls(at, port):
            frames += talk(SPECIAL, server, service, at=time, sport=sport, **messages)
        at += seconds + chance.uniform(0, 5)
        port += 1
    return with_macs(frames)


def virus_scanner(chance):
    """Asks a server about 300 files in 10 minutes. The name has the hash of the file in it."""
    start = chance.uniform(0, DAY - 600)
    frames = []
    for number in range(300):
        name = f"{chance.getrandbits(128):032x}.files.example"
        frames += look_up(name, SPECIAL, start + 2 * number, 20_000 + number)
    return with_macs(frames)


def forgotten_password(chance):
    """Somebody clicks on "I forgot my password", on a website without encryption."""
    request = web(b"POST /account", FORM, body=b"user=alice&forgot_password=1")
    at = chance.uniform(0, DAY)
    return with_macs(talk(SPECIAL, "198.51.100.1", 80, at=at, sent=request))


def second_router(chance):
    """The router is broken, and another one takes over his address."""
    at = chance.uniform(1800, DAY)
    new = b"\2\0\0\0\0\2"
    announcements = [(at + n, arp(new, ROUTER, ROUTER, question=True)) for n in range(3)]
    return keep_contact(SPECIAL, mac_of(SPECIAL), 0, at, chance) + announcements


def broken_ipv6(chance):
    """All 20 computers try IPv6 first, and no answer comes. Then they use IPv4."""
    frames = []
    for person in range(len(PEOPLE)):
        client = f"2001:db8:0:1::{person + 1:x}"
        for number, (at, website) in enumerate(pages(chance)):
            ends = client, f"2001:db8:{website + 1:x}::1", 20_000 + number, 443
            frames.append((at, segment(*ends, SYN)))
    return frames


PROGRAMS = [
    mail_program,
    hourly_update,
    monitoring,
    virus_scanner,
    forgotten_password,
    second_router,
    broken_ipv6,
]
