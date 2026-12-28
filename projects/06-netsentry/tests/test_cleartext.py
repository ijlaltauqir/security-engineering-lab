import io
import random
from itertools import chain

import pytest
from captures import (
    ACK,
    CLIENT,
    CLIENT6,
    NEIGHBOUR,
    PSH,
    ROUTER,
    SECRET,
    SERVER,
    SYN,
    TCP,
    basic,
    demo,
    ethernet,
    ipv4,
    passwords,
    pcap,
    scans,
    segment,
    send,
    talk,
    tcp,
    web,
)

from netsentry.arp import ArpWatch
from netsentry.cleartext import MAX_SHOWN, MAX_SIZE, CleartextWatch, Rule, find_logins, hide
from netsentry.flows import collect_flows
from netsentry.reader import Summary, read_packets

FORM = b"Content-Type: application/x-www-form-urlencoded"
JSON = b"Content-Type: application/json; charset=utf-8"
PAGE = web(b"GET /status", basic(b"admin", SECRET))
LOGIN = web(b"POST /login", FORM, body=b"user=alice&password=" + SECRET + b"&ok=1")
FTP = b"USER alice\r\nPASS " + SECRET + b"\r\n"


def watch(*groups, **options):
    # Real bytes and not finished messages, so that a mistake in between is found too.
    summary = Summary()
    watcher = CleartextWatch(summary, **options)
    packets = read_packets(io.BytesIO(pcap(list(chain(*groups)))), summary)
    collect_flows(watcher.follow(ArpWatch(summary).follow(packets)), summary)
    assert summary.bad == 0
    return watcher, summary


def found_in(*groups, **options):
    watcher, summary = watch(*groups, **options)
    services = watcher.find_services()
    assert SECRET.decode() not in repr(services)
    assert summary.unread == 0
    return services


def short(service):
    return sorted(service.rules), service.logins, list(service.users)


# What a login looks like


@pytest.mark.parametrize(
    ("message", "login"),
    [
        (PAGE, (Rule.BASIC, b"admin")),
        (LOGIN, (Rule.FORM, b"alice")),
        (FTP, (Rule.FTP, b"alice")),
        (b"user alice\npass x\n", (Rule.FTP, b"alice")),
        (b"USER alice\r\nPASS x", (Rule.FTP, b"alice")),  # the end is not there yet
        (b"USER \r\nPASS x\r\n", (Rule.FTP, b"")),
        (web(b"GET /", basic(b"key-without-password", b"")), (Rule.BASIC, b"key-without-password")),
        (web(b"GET /", b"AUTHORIZATION:basic " + b"YTpi"), (Rule.BASIC, b"a")),
        (web(b"CONNECT a:443", b"Proxy-Authorization: Basic YTpi"), (Rule.BASIC, b"a")),
        # Damaged, but somebody sent something.
        (web(b"GET /", b"Authorization: Basic YTp"), (Rule.BASIC, None)),
        (web(b"GET /", b"Authorization: Basic aHVudGVyMg=="), (Rule.BASIC, None)),  # no colon
        (web(b"GET /", b"Authorization: Basic \xff\xfe"), (Rule.BASIC, None)),
        (web(b"GET /login?name=a&mail=bob%40example.com&pwd=x"), (Rule.URL, b"bob@example.com")),
        (web(b"GET http://example.com/?pass=x"), (Rule.URL, None)),
        (web(b"POST /", FORM, body=b"u%5Blogin%5D=eve&u%5Bpassword%5D=x"), (Rule.FORM, b"eve")),
        (web(b"P /", FORM, body=b"\xff=\xfe&user=\xe9%C3&password=\xff"), (Rule.FORM, b"\xe9\xc3")),
        (web(b"P /", JSON, body=b'{"a":1, "login": "bob", "pwd" : "x\\"y"}'), (Rule.FORM, b"bob")),
        (web(b"PUT /", JSON, body=b'{"new": {"passwd":"x"'), (Rule.FORM, None)),
        # This is what fetch() in a browser sends, if the programmer forgets the header.
        (web(b"P /", b"Content-Type: text/plain", body=b' [{"pass":"x"}]'), (Rule.FORM, None)),
        (web(b"P /", body=b'{"pass":"x"}'), (Rule.FORM, None)),
    ],
)  # fmt: skip
def test_a_login(message, login):
    assert list(find_logins(message)) == [login]


@pytest.mark.parametrize(
    "name",
    [
        "password",
        "PASSWORD",
        "passwd",
        "pwd",
        "pass",
        "j_password",
        "new-pass",
        "password2",
        "pass1",
        "wp.pwd",
        # "user" or "login" is in these names too. The password must not be shown as the user.
        "userPassword",
        "loginpwd",
        "user[password]",
        "user[pass2]",
    ],
)
def test_the_names_of_password_fields(name):
    message = web(b"POST /", FORM, body=name.encode() + b"=x")
    assert list(find_logins(message)) == [(Rule.FORM, None)]
    message = web(b"POST /", JSON, body=b'{"%s": "x", "user": "bob"}' % name.encode())
    assert list(find_logins(message)) == [(Rule.FORM, b"bob")]


@pytest.mark.parametrize(
    "message",
    [
        b"",
        b"GET /",
        web(b"GET /"),
        web(b"GET /password=x"),  # a path and not a field
        web(b"POST /login", FORM, body=b"user=alice&password="),  # empty
        web(b"POST /", FORM, body=b"compass=north&password_hint=dog&passport=x&q=password"),
        web(b"POST /", JSON, body=b'{"password": null, "text": "password", "bypass": "x"}'),
        web(b"POST /upload", b"Content-Type: text/plain", body=b"&password=x&"),  # a document
        web(b"POST /upload", b"Content-Type: text/plain", body=b'See {"password": "x"}'),
        web(b"POST /upload", body=basic(b"a", b"b") + b"\r\n"),  # not in the header
        web(b"GET /", b"Authorization: Bearer YTpi"),
        web(b"GET /", b'Authorization: Digest username="a", response="0123"'),  # only a hash
        web(b"GET /", b"X-Authorization: Basic YTpi"),
        PAGE.replace(b"HTTP/1.1", b"HTTPS"),
        b"USER anonymous\r\nPASS me@example.com\r\n",  # everybody can read a public server
        b"user FTP \r\npass x\r\n",
        b"USER alice\r\n",
        b"USER alice\r\nAUTH TLS\r\n",
        b"PASS test_one\r\nPASS test_two\r\n",  # the output of a test program
        b"\x16\x03\x01USER alice\r\nPASS x\r\n",
    ],
)
def test_no_login(message):
    assert list(find_logins(message)) == []


def test_two_kinds_of_login_in_one_request():
    # The new password is in the form twice, but this is one login.
    message = web(b"POST /?pwd=a", FORM, basic(b"bob", SECRET), body=b"pass=b&pass2=b")
    rules = [rule for rule, _ in find_logins(message)]
    assert rules == [Rule.BASIC, Rule.URL, Rule.FORM]


# From packets to messages


def test_the_demo():
    router, website, ftp = found_in(passwords())
    assert (str(router.server), router.port) == (ROUTER, 80)
    assert (str(website.server), website.port) == (SERVER, 80)
    assert (str(ftp.server), ftp.port) == (SERVER, 21)
    assert short(router) == (["basic"], 2, ["ad***"])
    assert short(website) == (["form"], 1, ["al***"])
    assert short(ftp) == (["ftp"], 1, ["al***"])
    assert (router.last - router.first).total_seconds() == 0.01
    assert {str(client) for service in (router, website, ftp) for client in service.clients} == {
        CLIENT
    }


@pytest.mark.parametrize(("message", "begin"), [(PAGE, 4), (LOGIN, 5), (FTP, 5)])
def test_a_message_that_is_cut_into_two_packets_anywhere(message, begin):
    whole = [short(service) for service in found_in(send(message))]
    assert whole
    for cut in range(begin, len(message)):
        parts = send(message[:cut], message[cut:])
        assert [short(service) for service in found_in(parts)] == whole


def test_one_byte_in_each_packet():
    letters = [bytes([byte]) for byte in FTP[5:]]
    (found,) = found_in(send(FTP[:5], *letters))
    assert short(found) == (["ftp"], 1, ["al***"])


def test_packets_in_the_wrong_order_and_sent_twice():
    chance = random.Random(3)  # noqa: S311
    pieces = [LOGIN[at : at + 9] for at in range(0, len(LOGIN), 9)]
    connect, (first, *rest) = send(*pieces)[:3], send(*pieces)[3:]
    for _ in range(50):
        mixed = rest + chance.sample(rest, 5) + [first]
        chance.shuffle(mixed)
        (found,) = found_in(connect, [first], mixed)
        assert short(found) == (["form"], 1, ["al***"])


@pytest.mark.parametrize(("start", "end"), [(30, 60), (30, 70), (25, 60), (10, 999)])
def test_a_lost_packet_comes_again_in_another_size(start, end):
    frames = send(LOGIN[:30], LOGIN[30:60], LOGIN[60:])
    del frames[4]
    again = segment(CLIENT, SERVER, 50000, 80, PSH | ACK, LOGIN[start:end], seq=1001 + start)
    (found,) = found_in(frames, [(1, again)])
    assert short(found) == (["form"], 1, ["al***"])


def test_a_short_copy_does_not_replace_a_long_piece():
    frames = send(LOGIN[:30], LOGIN[30:])
    short_copy = segment(CLIENT, SERVER, 50000, 80, PSH | ACK, LOGIN[30:40], seq=1031)
    long_copy = segment(CLIENT, SERVER, 50000, 80, PSH | ACK, LOGIN[30:], seq=1031)
    for copies in ([short_copy], [short_copy, long_copy]):
        watcher, summary = watch(frames, [(1, copy) for copy in copies])
        assert next(iter(watcher.messages.values())).size == len(LOGIN)
        assert short(watcher.find_services()[0]) == (["form"], 1, ["al***"])
        assert summary.unread == 0


def test_the_sequence_number_begins_again_at_zero():
    for seq in range(2**32 - len(LOGIN) - 2, 2**32, 7):
        (found,) = found_in(send(LOGIN[:50], LOGIN[50:90], LOGIN[90:], seq=seq))
        assert short(found) == (["form"], 1, ["al***"])


def test_data_in_the_first_packet():
    # TCP Fast Open: the SYN has data already.
    frames = [
        (0, segment(CLIENT, SERVER, 5, 80, SYN, LOGIN[:60], seq=1000)),
        (1, segment(CLIENT, SERVER, 5, 80, ACK, LOGIN[60:], seq=1061)),
    ]
    (found,) = found_in(frames)
    assert short(found) == (["form"], 1, ["al***"])


def test_every_request_of_a_long_connection():
    body = LOGIN.replace(b"alice", b"bob")
    (found,) = found_in(send(PAGE, web(b"GET /"), LOGIN[:50], LOGIN[50:], body, FTP, PAGE))
    assert short(found) == (["basic", "form", "ftp"], 5, ["ad***", "al***", "bo***"])


def test_the_same_request_sent_again_is_one_login():
    frames = send(PAGE)
    (found,) = found_in(frames, frames[-1:], frames[-1:])
    assert found.logins == 1


def test_any_port_and_ipv6():
    ends = {"client": CLIENT6, "server": "2001:db8::1", "port": 8000}
    (found,) = found_in(send(PAGE, **ends))
    assert (str(found.server), found.port) == ("2001:db8::1", 8000)


def test_one_service_is_one_alert():
    clients = [f"192.0.2.{number}" for number in range(1, 151)]
    frames = [
        send(web(b"GET /", basic(b"%03d" % number, SECRET)), client=client, at=number)
        for number, client in enumerate(clients)
    ]
    (found,) = found_in(*frames)
    assert found.logins == 150
    assert [str(client) for client in found.clients] == clients[:MAX_SHOWN]
    assert list(found.users) == [f"{number:02}***" for number in range(15)]
    assert (found.last - found.first).total_seconds() == 149


def test_the_list_of_users_has_an_end():
    pages = [web(b"GET /", basic(bytes([number, 65]), SECRET)) for number in range(200)]
    (found,) = found_in(send(*pages))
    assert (len(found.users), found.logins) == (MAX_SHOWN, 200)


def test_the_oldest_service_is_first():
    late = send(PAGE, at=9)
    early = send(PAGE, at=1, server=NEIGHBOUR)
    assert [str(service.server) for service in found_in(late, early)] == [NEIGHBOUR, SERVER]


def test_normal_traffic():
    assert found_in(demo(), scans()) == []
    # An answer of a server can show a login page, or this README.
    page = b"HTTP/1.1 200 OK\r\n\r\n" + LOGIN + PAGE + FTP
    assert found_in(talk(CLIENT, SERVER, 80, received=page)) == []


# Never a secret in the result


@pytest.mark.parametrize(
    ("user", "shown"),
    [
        (b"alice", "al***"),
        (b"a-very-long-key-0123456789", "a-***"),
        (b"x", "x***"),
        (b"\x1b[2J", "\\027\\091***"),  # this would delete the screen
        (b"\xc3\xa9va", "\\195\\169***"),
    ],
)
def test_only_the_beginning_of_a_user_is_shown(user, shown):
    assert hide(user) == shown


# Bad and hostile input


def test_a_missing_packet_is_not_a_pass():
    frames = send(web(b"GET /"), LOGIN[:50], LOGIN[50:90], LOGIN[90:])
    del frames[5]
    watcher, summary = watch(frames)
    assert watcher.find_services() == []
    assert summary.unread == 1
    # The number of the first packet of this request. A person can find it in Wireshark.
    assert summary.problems == [(5, "a request is cut, so a password can be hidden")]
    assert not summary.complete


def test_pieces_around_a_missing_packet_are_not_joined():
    # Without the middle, this would look like a login that never happened.
    frames = send(b"USER a\r\n", b"QUIT\r\n", b"PASS x")
    del frames[4]
    watcher, summary = watch(frames)
    assert watcher.find_services() == []
    assert summary.unread == 1


def test_a_login_before_the_missing_packet_is_still_found():
    frames = send(PAGE + b"x" * 10, b"y" * 10, b"z" * 10)
    del frames[4]
    watcher, summary = watch(frames)
    assert short(watcher.find_services()[0]) == (["basic"], 1, ["ad***"])
    assert summary.unread == 1


@pytest.mark.parametrize(
    ("port", "saved", "unread"),
    [
        (80, 54, 1),  # tcpdump -s 54 saves only the headers
        (21, 54, 1),
        (443, 54, 0),  # nobody can read this anyway
        (8080, 54 + 20, 1),  # this begins with POST, so it is HTTP
        (80, 54 + 20, 1),
        (8080, 54, 0),
    ],
)
def test_a_packet_that_was_not_saved_completely(port, saved, unread):
    frame = segment(CLIENT, SERVER, 5, port, PSH | ACK, LOGIN)
    watcher, summary = watch([(0, frame[:saved], len(frame))])
    assert watcher.find_services() == []
    assert (summary.unread, len(summary.problems)) == (unread, unread)


def test_a_packet_without_data_hides_nothing():
    # Only the options of the TCP header are missing.
    frame = ethernet(ipv4(CLIENT, SERVER, TCP, tcp(5, 80, ACK, b"\1" * 12, words=8)))
    _, summary = watch([(0, frame[:54], len(frame))])
    assert summary.unread == 0


def test_a_request_in_two_ip_fragments():
    content = tcp(5, 80, PSH | ACK, LOGIN)
    first = ipv4(CLIENT, SERVER, TCP, content[:80], more=True)
    second = ipv4(CLIENT, SERVER, TCP, content[80:], fragment=80)
    watcher, summary = watch([(0, ethernet(first)), (0, ethernet(second))])
    assert watcher.find_services() == []
    assert summary.unread == 1


def upload(size, step=1400):
    return [b"x" * step for _ in range(size // step)]


def test_a_large_upload_needs_little_memory():
    head = web(b"PUT /film", b"Content-Type: video/mp4")
    watcher, summary = watch(send(head, *upload(400_000)))
    (message,) = watcher.messages.values()
    assert message.size == MAX_SIZE
    assert len(message.text()) == MAX_SIZE
    assert watcher.find_services() == []
    assert summary.unread == 0  # it is too long, but it is not cut


def test_limit_a_login_that_is_too_late_in_the_message():
    for size, logins in ((MAX_SIZE - 200, 1), (MAX_SIZE, 0)):
        line = b"X-Long: " + b"x" * size
        message = web(b"GET /", line, basic(b"admin", SECRET))
        pieces = [message[at : at + 1400] for at in range(0, len(message), 1400)]
        assert len(found_in(send(*pieces))) == logins


def test_a_flood_of_pieces_that_overlap():
    # Each one is at a new place, so it is no copy. Together they would be 8 MB in each connection.
    frames = [
        (0, segment(CLIENT, SERVER, 5, 80, ACK, LOGIN[:20] + b"x" * 1400, seq=0)),
        *(
            (1, segment(CLIENT, SERVER, 5, 80, ACK, b"x" * 1400, seq=number))
            for number in range(1, 6000)
        ),
    ]
    watcher, summary = watch(frames)
    (message,) = watcher.messages.values()
    assert MAX_SIZE < sum(map(len, message.pieces.values())) <= 2 * MAX_SIZE
    watcher.find_services()
    assert summary.unread == 1  # what was thrown away could have a password in it


def test_many_open_requests():
    frames = [send(PAGE, server=f"198.51.100.{number}", at=number) for number in range(200)]
    watcher, _ = watch(*frames, max_messages=10)
    assert len(watcher.messages) == 10
    assert len(watcher.find_services()) == 200  # the old ones were read before they were forgotten


def test_only_the_oldest_request_is_forgotten():
    first, second, third = (send(FTP[:12], FTP[12:], sport=sport) for sport in (1, 2, 3))
    frames = [*first[:4], *second[:4], *third[:4], *first[4:], *second[4:], *third[4:]]
    (found,) = found_in(frames, max_messages=2)
    assert found.logins == 2


def test_random_damage():
    # Nothing may stop the program, and no password may be in the result.
    chance = random.Random(7)  # noqa: S311
    for _ in range(3000):
        message = bytearray(
            chance.choice([PAGE, LOGIN, FTP, web(b"PUT /", JSON, body=b'{"a":"b"}')])
        )
        for _ in range(chance.randint(1, 5)):
            message[chance.randrange(len(message))] = chance.randrange(256)
        cuts = sorted(chance.sample(range(len(message)), 2))
        pieces = [bytes(message[: cuts[0]]), bytes(message[cuts[0] : cuts[1]])]
        watcher, _ = watch(send(*pieces, bytes(message[cuts[1] :])))
        assert SECRET.decode() not in repr(watcher.find_services())


def test_a_message_that_wants_to_be_slow():
    # Some patterns need years for such a text. The test would never end then.
    for text in (b'"a"' + b" " * MAX_SIZE, b'"a":"' * 3000, b"pwd" * 5000, b'"\\' * 8000):
        list(find_logins(web(b"POST /", JSON, body=text)))
        list(find_logins(web(b"POST /", FORM, body=text + b"=x")))
        list(find_logins(b"USER " + text))
