# netsentry

Reads a recording of network traffic and shows who talked to whom. It works offline: it only
reads files, and it never listens on a network or sends anything.

**In progress.** Today it turns packets into flows, and it refuses packets that it cannot trust.
Finding port scans, ARP spoofing, DNS tunnels and more in these flows are the next steps in the
[roadmap](../../ROADMAP.md).

A flow is one conversation between two programs. Here is a computer that asks for an address
(port 53), opens a website (port 443), and tries a port that is closed (8443):

```console
$ python tests/captures.py
wrote demo.pcapng and hostile.pcapng
$ netsentry flows demo.pcapng
{"protocol": "udp", "source": "192.0.2.10", "source_port": 50001, "destination": "192.0.2.53", "destination_port": 53, "start": "2026-01-01T00:00:00+00:00", "seconds": 0.012, "sent": {"packets": 1, "bytes": 57}, "received": {"packets": 1, "bytes": 73}}
{"protocol": "tcp", "source": "192.0.2.10", "source_port": 50002, "destination": "198.51.100.20", "destination_port": 443, "start": "2026-01-01T00:00:00.020000+00:00", "seconds": 0.111, "sent": {"packets": 5, "bytes": 500, "flags": ["FIN", "SYN", "PSH", "ACK"]}, "received": {"packets": 3, "bytes": 1320, "flags": ["FIN", "SYN", "PSH", "ACK"]}}
{"protocol": "tcp", "source": "192.0.2.10", "source_port": 50003, "destination": "198.51.100.20", "destination_port": 8443, "start": "2026-01-01T00:00:00.200000+00:00", "seconds": 0.03, "sent": {"packets": 1, "bytes": 40, "flags": ["SYN"]}, "received": {"packets": 1, "bytes": 40, "flags": ["RST", "ACK"]}}
netsentry: packets 12, in 3 flows 12, not IP 0, later fragments 0, bad 0
```

12 packets became 3 lines. The last one is what a port scan looks like, a thousand times: one
`SYN` as a question, and `RST` ("closed") as the answer. Finding this is the next step.

## Captures that lie

Every byte in a capture was written by the sender, and the sender may be the attacker. The file
`hostile.pcapng` has five tricks and one honest packet:

```console
$ netsentry flows hostile.pcapng
{"protocol": "tcp", "source": "203.0.113.7", "source_port": 40000, "destination": "198.51.100.20", "destination_port": 22, "start": "2026-01-01T00:00:03+00:00", "seconds": 0.0, "sent": {"packets": 1, "bytes": 40, "flags": ["SYN"]}, "received": {"packets": 0, "bytes": 0, "flags": []}}
netsentry: packets 6, in 1 flows 1, not IP 0, later fragments 1, bad 4
netsentry: the result is incomplete:
  packet 1: the TCP header is cut, so ports or flags are hidden
  packet 2: a later fragment has a part of the TCP header
  packet 4: the length in the IP header is wrong
  packet 5: saved without a time
  stopped after packet 6: a block claims to have 0 bytes
```

| Packet | Trick | Result |
|---|---|---|
| 1, 2 | The first fragment has the ports, but the flags are in the second one (`nmap -f`) | Both refused. The scan cannot hide in silence |
| 3 | An IPv6 fragment. The middle of a message looks like a header with port 22 | Counted as a later fragment. The false port is never read |
| 4 | The IP header claims 1,400 bytes, but there are 46 | Refused |
| 5 | The packet is saved in a block that has no time | Refused, because "10 ports in one minute" needs a time |
| 6 | A block with the length 0, and one more packet behind it | Stopped, with an error |

## Install and run

Needs Python 3.11 or newer. There are no runtime dependencies.

```bash
cd projects/06-netsentry
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

sudo tcpdump -i eth0 -w my.pcap          # stop it with Ctrl+C. Only in your own network!
netsentry flows my.pcap
zcat old.pcap.gz | netsentry flows -     # a packed file
netsentry flows my.pcap | jq -c 'select(.received.packets == 0)'    # questions without an answer
```

A capture shows which websites you visit, and sometimes passwords. Do not share it. In this
repository, Git ignores `*.pcap` and `*.pcapng`.

It reads pcap and pcapng, in both byte orders, with times in microseconds or nanoseconds, and
packets from Ethernet (with VLANs), `tcpdump -i any`, tunnels (`tun0`) and the loopback of macOS.

| Field | Meaning |
|---|---|
| `source`, `destination` | `source` is the side that began |
| `source_port`, `destination_port` | `null` if the protocol has no ports, such as `icmp` |
| `start`, `seconds` | The first packet (UTC), and the time until the last one |
| `sent`, `received` | Traffic from the source, and back to it. `bytes` includes the IP header |
| `flags` | Every TCP flag that was seen in this direction. Only TCP has it |

After a pause of 5 minutes, the same addresses and ports are a new flow. Flows go to standard
output and the summary to standard error.

| Exit code | Meaning |
|---|---|
| 0 | The whole capture was understood |
| 2 | Usage error |
| 3 | A part could not be read or trusted, or there was no IP packet |

Code 1 is kept for "attack found".

## How it works

1. **Read the file** (`capture.py`). A capture file is a list: time, length, bytes. Nothing in it
   is loaded before its length is checked.
2. **Read the headers** (`packets.py`). Ethernet, then IP, then TCP or UDP. Each header is one
   line of `struct`, and each length must fit to the bytes that are really there.
3. **Group** (`flows.py`). A question and its answer have the same two ends, in the other order.
   So the key of a flow is a set, which has no order.
4. **Count** (`reader.py`). Every packet is in a flow, skipped or bad. Nothing disappears.

I recorded real traffic between two virtual network cards: downloads, pings, large packets in
fragments, and five kinds of `nmap` scan. netsentry and Wireshark's `tshark` read the same
addresses, ports, flags, sizes and times in every packet that netsentry accepts. The same is true
for 4,000 made packets, half of them IPv6.

A capture with 1,000,000 packets (670 MB) took 7 seconds and 21 MB of memory.

## Security decisions

| Decision | Reason |
|---|---|
| A bad packet is reported and gives exit code 3 | "Nothing found" in packets that nobody could read is a lie |
| A file that is cut, or that has an impossible length in it, stops the program | After a wrong length, nobody knows where the next packet begins |
| A packet can have 262,144 bytes, a block 16 MB, and there can be 1,000,000 flows | A length in the file is only a claim. 16 bytes could ask for 4 GB |
| Later fragments never give ports | They have none. Whatever is in this place was chosen by the sender |
| A TCP header that is split over two fragments is refused | No normal program sends this. The second one can hide the flags, or replace them ([RFC 1858](https://www.rfc-editor.org/rfc/rfc1858)) |
| `SYN+ACK`, and `RST+ACK` with the sequence number 0, are always answers | If the question is missing, the scanned server would look like the attacker. This happened in my test with `nmap -f` |
| Every network card in a file has its own clock and type | With the clock of the first one, a packet can be 50,000 years in the future |
| Output is only JSON, and errors never quote the capture | Nothing from a packet can reach the terminal as a command |

### Why not dpkt

The plan was to use the library [dpkt](https://github.com/kbandla/dpkt). I tested version 1.9.8
with damaged files first:

- Its pcapng reader skips packets without a time, and ends at a block with the length 0. No error.
- Its pcap reader returns the half of a cut packet as if it was a whole one.
- It uses the clock of the first network card for all others.
- It read port 22 from the middle of an IPv6 message (packet 3 above).
- It crashed on 342 of my 4,000 made packets, and they were all correct.
- It believes a false length in the IP and TCP header.

For many programs this is fine. For a tool that looks for attackers, each point is a place to
hide. What netsentry needs from these headers is small, so it reads them itself.

## Limits

- **It does not detect attacks yet.** It only prepares the flows.
- **It does not put fragments together.** They are counted, but nobody looks into them.
- **It does not check checksums, or options inside a header.** The receiver throws such a packet
  away, but netsentry counts it. An attacker can use this to add packets that never arrived. In
  captures from the sending computer, wrong checksums are normal, so they prove nothing.
- It does not know which packets are missing. tcpdump says at its end how many it lost
  ("dropped by kernel"), but does not write this into the file.
- It does not look into tunnels such as GRE, VXLAN, PPPoE or MPLS. The first two are a flow
  between the ends of the tunnel, the others are counted as "not IP".
- Wi-Fi in monitor mode and other link types are refused, with exit code 3.
- The answer to a ping is in its flow, but an error message from a router is a flow of its own.
- If a flow began before the capture and there is no sure answer in it, the first sender is the
  source, and this can be wrong. And an attacker can send an answer without a question. Then the
  other side is the source, but with 0 packets in `sent`.
- `tcpdump -i any` on a router saves a packet twice, when it comes in and when it goes out. Both
  are counted.
- Everything is printed at the end. 1,000,000 flows need 1 GB of memory.

## Tests

```bash
pytest
```

There is no capture file in this repository. `tests/captures.py` builds every packet in code, with
example addresses only, and it does not use any code from netsentry. The tests cut a file at every
byte, and damage packets and files in 23,000 random ways. None may stop the program, and every
packet must still be counted. The examples on this page are compared with the real output.
