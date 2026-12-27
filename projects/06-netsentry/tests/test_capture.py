import io
import struct
from datetime import UTC, datetime, timedelta

import pytest
from captures import (
    START,
    block,
    interface,
    option,
    packet_block,
    pcap,
    pcapng,
    section,
)

from netsentry.capture import MAX_BLOCK, MAX_PACKET, BadPacket, CaptureError, Frame, read_frames

BEGIN = datetime(2026, 1, 1, tzinfo=UTC)
FRAMES = [(0, b"first"), (0.25, b"second"), (90, b"")]


def read(data):
    return list(read_frames(io.BytesIO(data)))


def read_until_error(data):
    """Return what could be read, and the error that stopped it."""
    frames = []
    with pytest.raises(CaptureError) as error:
        for frame in read_frames(io.BytesIO(data)):
            frames.append(frame)
    return frames, str(error.value)


def content(frames):
    return [(frame.time - BEGIN, frame.data) for frame in frames]


@pytest.mark.parametrize("order", "<>")
@pytest.mark.parametrize("nano", [False, True])
def test_pcap_in_all_four_variants(order, nano):
    frames = read(pcap(FRAMES, order=order, nano=nano, link=113))
    assert content(frames) == [(timedelta(seconds=time), data) for time, data in FRAMES]
    assert {frame.link_type for frame in frames} == {113}


@pytest.mark.parametrize("order", "<>")
def test_pcapng_in_both_byte_orders(order):
    data = section(order) + interface(113, order=order)
    data += b"".join(packet_block(*frame, order=order) for frame in FRAMES)
    frames = read(data)
    assert content(frames) == [(timedelta(seconds=time), data) for time, data in FRAMES]
    assert {frame.link_type for frame in frames} == {113}


def test_a_shortened_packet_keeps_its_real_length():
    (frame,) = read(pcap([(0, b"beginning", 1514)]))
    assert (frame.data, frame.length) == (b"beginning", 1514)


def test_the_link_type_is_only_the_lower_half():
    # The upper half says that every packet ends with 4 bytes of checksum.
    (frame,) = read(pcap([(0, b"data")], link=0x4400_0001))
    assert frame.link_type == 1


@pytest.mark.parametrize(
    ("options", "ticks"),
    [
        (b"", 1_000_000),
        (option(9, b"\x09"), 1_000_000_000),
        (option(9, b"\x00"), 1),
        (option(9, b"\x8b"), 2048),  # highest bit: 2^11
        (option(2, b"eth0") + option(9, b"\x03"), 1_000),
        (option(3, b"odd size") + option(9, b"\x03") + option(0, b""), 1_000),
        (option(0, b"") + option(9, b"\x03"), 1_000_000),  # nothing counts after the end
    ],
)
def test_the_clock_of_an_interface(options, ticks):
    data = section() + interface(options=options) + packet_block(2, b"data", ticks=ticks)
    assert content(read(data)) == [(timedelta(seconds=2), b"data")]


@pytest.mark.parametrize("hours", [5, -5])
def test_the_offset_of_an_interface(hours):
    options = option(14, struct.pack("<q", hours * 3600))
    data = section() + interface(options=options) + packet_block(0, b"data")
    assert content(read(data)) == [(timedelta(hours=hours), b"data")]


def test_every_interface_has_its_own_clock_and_type():
    data = section() + interface(1) + interface(113, option(9, b"\x09"))
    data += packet_block(1, b"a") + packet_block(2, b"b", number=1, ticks=10**9)
    frames = read(data)
    assert content(frames) == [(timedelta(seconds=1), b"a"), (timedelta(seconds=2), b"b")]
    assert [frame.link_type for frame in frames] == [1, 113]


def test_a_new_section_forgets_the_interfaces_and_the_byte_order():
    data = pcapng([(0, b"a")])
    data += section(">") + interface(113, order=">") + packet_block(1, b"b", order=">")
    data += section() + packet_block(2, b"c")
    first, second, third = read(data)
    assert (first.link_type, second.link_type) == (1, 113)
    assert str(third) == "it belongs to an interface that is not in the file"


def test_blocks_without_packets_are_skipped():
    data = section() + block(4, b"names") + interface() + block(0x0BAD, b"own") + block(5, b"")
    assert len(read(data + packet_block(0, b"data"))) == 1


@pytest.mark.parametrize(
    ("reason", "bad"),
    [
        ("saved without a time", block(3, struct.pack("<I", 4) + b"data")),
        ("old packet block", block(2, struct.pack("<IIIII", 0, 0, 0, 4, 4) + b"data")),
        ("not in the file", packet_block(0, b"data", number=1)),
        ("longer than its block", packet_block(0, b"data", saved=5)),
        ("too short", block(6, b"\0" * 16)),
        ("impossible time", block(6, struct.pack("<IIIII", 0, 2**32 - 1, 0, 0, 0))),
    ],
)
def test_a_bad_packet_is_reported_and_the_next_one_is_read(reason, bad):
    data = section() + interface() + packet_block(0, b"a") + bad + packet_block(1, b"b")
    first, problem, last = read(data)
    assert isinstance(problem, BadPacket)
    assert reason in str(problem)
    assert content([first, last]) == [(timedelta(0), b"a"), (timedelta(seconds=1), b"b")]


def test_an_impossible_fraction_of_a_second():
    good = pcap([(0, b"a")])
    bad = struct.pack("<IIII", START, 1_000_000, 1, 1) + b"b"
    first, problem, last = read(good + bad + good[24:])
    assert str(problem) == "impossible time"
    assert (first.data, last.data) == (b"a", b"a")


@pytest.mark.parametrize(
    # A pcapng file can also end after its section or its interface.
    ("data", "boundaries"),
    [(pcap(FRAMES), 3), (pcapng(FRAMES), 4)],
    ids=["pcap", "pcapng"],
)
def test_a_file_that_is_cut_inside_a_packet_never_looks_complete(data, boundaries):
    whole = read(data)
    unnoticed = 0
    for size in range(len(data)):
        try:
            frames = read(data[:size])
        except CaptureError:
            frames, _ = read_until_error(data[:size])
        else:
            unnoticed += 1
        assert frames == whole[: len(frames)]
    # Between two packets, nothing is missing that a reader could notice.
    assert unnoticed == boundaries


@pytest.mark.parametrize("length", [0, 4, 8, 13, 16, MAX_BLOCK + 4, 2**32 - 4])
def test_a_block_with_a_false_length_does_not_hide_the_rest(length):
    # The library dpkt reads a block with the length 0 as "the rest of the file", without error.
    data = pcapng([(0, b"a")]) + block(99, b"some data", length=length) + packet_block(1, b"b")
    frames, error = read_until_error(data)
    assert content(frames) == [(timedelta(0), b"a")]
    assert "block" in error


@pytest.mark.parametrize("length", [12, 16, 24])
def test_a_section_that_is_too_short(length):
    data = section()[:4] + struct.pack("<I", length) + section()[8:]
    assert "claims to have" in read_until_error(data)[1]


def test_a_packet_cannot_ask_for_all_memory():
    asked = []

    class Stream(io.BytesIO):
        def read(self, size=-1):
            asked.append(size)
            return super().read(size)

    for size in (MAX_PACKET + 1, 2**32 - 1):
        data = pcap([]) + struct.pack("<IIII", START, 0, size, size) + b"data"
        with pytest.raises(CaptureError, match="claims to have"):
            list(read_frames(Stream(data)))
    assert max(asked) < 100
    assert min(asked) >= 0  # read(-1) means everything


def test_the_largest_allowed_packet():
    (frame,) = read(pcap([(0, b"x" * MAX_PACKET)]))
    assert len(frame.data) == MAX_PACKET


@pytest.mark.parametrize(
    ("data", "reason"),
    [
        (b"", "not a pcap"),
        (b"\xd4\xc3", "not a pcap"),
        (b"Jan  1 00:00:02 web1 sshd[7]: text", "not a pcap"),
        (b"\x1f\x8b\x08\x00", "compressed"),
        (pcap([])[:4] + struct.pack("<HH", 3, 0) + pcap([])[8:], "version 3.0"),
        (section(major=2), "version 2"),
        (section()[:8] + b"\x01\x02\x03\x04" + section()[12:], "unknown byte order"),
        (section() + interface(options=option(9, b"")), "interface is damaged"),
        (section() + interface(options=option(9, b"ab")), "interface is damaged"),
        (section() + interface(options=option(14, b"1234")), "interface is damaged"),
        (section() + block(1, b""), "interface is damaged"),
    ],
)
def test_files_that_cannot_be_read(data, reason):
    frames, error = read_until_error(data)
    assert frames == []
    assert reason in error


def test_an_empty_capture_has_no_frames_and_no_error():
    assert read(pcap([])) == read(pcapng([])) == read(section()) == []


def test_a_time_in_nanoseconds_is_exact():
    # As a float, this time would be 0.123457 seconds after START.
    data = pcap([(0, b"")], nano=True)[:-12] + struct.pack("<III", 123_456_999, 0, 0)
    assert read(data) == [Frame(BEGIN + timedelta(microseconds=123_456), 1, b"", 0)]
