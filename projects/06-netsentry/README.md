# netsentry

Reads a recording of network traffic and finds port scans in it. It works offline: it only
reads files, and it never listens on a network or sends anything.

**In progress.** Today it turns packets into flows, finds scans in them, and refuses packets that
it cannot trust. ARP spoofing, DNS tunnels and more are the next steps in the
[roadmap](../../ROADMAP.md).

```console
$ python tests/captures.py
wrote demo.pcapng, scans.pcapng and hostile.pcapng
$ netsentry detect scans.pcapng
{"alert": "port_scan", "technique": "T1046", "rules": ["vertical"], "source": "203.0.113.7", "source_addresses": 1, "first": "2026-01-01T00:00:07+00:00", "last": "2026-01-01T00:00:09.400000+00:00", "probes": {"syn": 25}, "most_ports": {"host": "198.51.100.20", "ports": 25}, "most_hosts": {"port": 20, "hosts": 1}, "open": [{"host": "198.51.100.20", "port": 22}, {"host": "198.51.100.20", "port": 25}], "open_total": 2}
{"alert": "port_scan", "technique": "T1046", "rules": ["horizontal"], "source": "192.0.2.66", "source_addresses": 1, "first": "2026-01-01T00:00:20.100000+00:00", "last": "2026-01-01T00:00:23+00:00", "probes": {"syn": 30}, "most_ports": {"host": "192.0.2.101", "ports": 1}, "most_hosts": {"port": 445, "hosts": 30}, "open": [{"host": "192.0.2.107", "port": 445}], "open_total": 1}
{"alert": "port_scan", "technique": "T1046", "rules": ["strange_flags"], "source": "203.0.113.99", "source_addresses": 1, "first": "2026-01-01T00:00:30.022000+00:00", "last": "2026-01-01T00:00:33.389000+00:00", "probes": {"xmas": 3}, "most_ports": {"host": "198.51.100.20", "ports": 3}, "most_hosts": {"port": 22, "hosts": 1}, "open": [], "open_total": 0}
netsentry: port scans 3
netsentry: packets 450, in 98 flows 450, not IP 0, later fragments 0, bad 0
```

Three scans, and each one is one line:

1. 203.0.113.7 tried 25 ports of one host. Two of them are open: 22 and 25.
2. 192.0.2.66 tried port 445 (Windows file sharing) on 30 computers of its own network. One of them
   is open. This is what an infected computer does.
3. 203.0.113.99 sent only three packets, but no normal program sends packets like these.

A client is in this capture too. He talked to 40 computers, more than any scanner, and gets no
alert. He really talked to them.

## What it finds

A scanner asks a TCP port "are you open?" and does not want to talk. So the first step is to find the
flows that are only a question. Such a flow is called a **probe** here:

| Flow | Probe? |
|---|---|
| No answer, or "closed" (`RST`) | Yes |
| "Open" (`SYN+ACK`), but the asker goes away without a word (`nmap -sS` and `-sT`) | Yes |
| The other side sent data, or it said "open" and then got data | No, this is a conversation |
| The first packet has none of `SYN`, `ACK`, `RST`, or it has `SYN` together with `FIN` or `URG` | Always |
| Only an answer is there, and the question is missing | Yes, with the name `unseen` |

Then the probes of one source are counted, in a window of 5 minutes that slides over the capture:

| Rule | Broken when |
|---|---|
| `vertical` | Probes to 15 different ports of one host |
| `horizontal` | Probes to one port on 25 different hosts |
| `strange_flags` | One FIN, NULL, Xmas or similar packet |

All rules are [T1046](https://attack.mitre.org/techniques/T1046/) Network Service Discovery in
MITRE ATT&CK. 15 and 25 are a choice: a normal program can also fail at a few ports, and one with
a list of old addresses fails at many. But no normal program sends the packets of the third rule,
so one is enough.

**One scan is one alert.** A scan of 20 ports on each of 30 hosts breaks a limit 50 times. It is
still one alert, and it ends when the source was quiet for 60 minutes.

| Field | Meaning |
|---|---|
| `source` | Who asked. If one IPv6 network used several addresses, the network |
| `source_addresses` | How many addresses that were |
| `first`, `last` | The time of the first and the last probe (UTC) |
| `probes` | How many, and of which kind: `syn`, `fin`, `null`, `xmas`, `other` or `unseen` |
| `most_ports` | The host with the most different ports, and how many |
| `most_hosts` | The port that was tried on the most different hosts, and how many |
| `open`, `open_total` | What the scanner found: the first 100 ports that said "open", and the number of all |

`open` can only list ports that gave an answer. With FIN, NULL and Xmas, an open port is silent,
and a firewall is silent too.

## Flows

`detect` works on flows, and `flows` shows them. A flow is one conversation between two programs.
Here is a computer that asks for an address (port 53), opens a website (port 443), and tries a
port that is closed (8443):

```console
$ netsentry flows demo.pcapng
{"protocol": "udp", "source": "192.0.2.10", "source_port": 50001, "destination": "192.0.2.53", "destination_port": 53, "start": "2026-01-01T00:00:00+00:00", "seconds": 0.012, "sent": {"packets": 1, "bytes": 57}, "received": {"packets": 1, "bytes": 73}}
{"protocol": "tcp", "source": "192.0.2.10", "source_port": 50002, "destination": "198.51.100.20", "destination_port": 443, "start": "2026-01-01T00:00:00.020000+00:00", "seconds": 0.111, "sent": {"packets": 5, "bytes": 500, "flags": ["FIN", "SYN", "PSH", "ACK"]}, "received": {"packets": 3, "bytes": 1320, "flags": ["FIN", "SYN", "PSH", "ACK"]}}
{"protocol": "tcp", "source": "192.0.2.10", "source_port": 50003, "destination": "198.51.100.20", "destination_port": 8443, "start": "2026-01-01T00:00:00.200000+00:00", "seconds": 0.03, "sent": {"packets": 1, "bytes": 40, "flags": ["SYN"]}, "received": {"packets": 1, "bytes": 40, "flags": ["RST", "ACK"]}}
netsentry: packets 12, in 3 flows 12, not IP 0, later fragments 0, bad 0
```

12 packets became 3 lines. The last one is a probe: one `SYN` as a question, and `RST` ("closed")
as the answer. One of them is normal, and a port scan is a thousand of them.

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
netsentry detect my.pcap
zcat old.pcap.gz | netsentry detect -    # a packed file
netsentry flows my.pcap | jq -c 'select(.received.packets == 0)'    # questions without an answer
```

A capture shows which websites you visit, and sometimes passwords. Do not share it. In this
repository, Git ignores `*.pcap` and `*.pcapng`.

It reads pcap and pcapng, in both byte orders, with times in microseconds or nanoseconds, and
packets from Ethernet (with VLANs), `tcpdump -i any`, tunnels (`tun0`) and the loopback of macOS.

One line of `flows` has these fields:

| Field | Meaning |
|---|---|
| `source`, `destination` | `source` is the side that began |
| `source_port`, `destination_port` | `null` if the protocol has no ports, such as `icmp` |
| `start`, `seconds` | The first packet (UTC), and the time until the last one |
| `sent`, `received` | Traffic from the source, and back to it. `bytes` includes the IP header |
| `flags` | Every TCP flag that was seen in this direction. Only TCP has it |

After a pause of 5 minutes, the same addresses and ports are a new flow. Flows and alerts go to
standard output and the summary to standard error.

| Exit code | Meaning |
|---|---|
| 0 | The whole capture was understood. With `detect`: and there is no attack |
| 1 | `detect` found an attack |
| 2 | Usage error |
| 3 | A part could not be read or trusted, or there was no IP packet |

Code 3 wins over code 1, because then the list of attacks may be too short. The attacks that were
found are still printed.

## How it works

1. **Read the file** (`capture.py`). A capture file is a list: time, length, bytes. Nothing in it
   is loaded before its length is checked.
2. **Read the headers** (`packets.py`). Ethernet, then IP, then TCP or UDP. Each header is one
   line of `struct`, and each length must fit to the bytes that are really there.
3. **Group** (`flows.py`). A question and its answer have the same two ends, in the other order.
   So the key of a flow is a set, which has no order.
4. **Count** (`reader.py`). Every packet is in a flow, skipped or bad. Nothing disappears.
5. **Detect** (`scans.py`). `kind_of_probe` decides for each flow if it is only a question. Then a
   `Window` moves over the probes of each source and keeps running totals, so the last port of a
   scan costs the same as the first one.

I scanned a server between two virtual network cards with nmap 7.94, and recorded it:

| Scan | Result |
|---|---|
| `-sS`, `-sT`, `masscan` | `vertical`, with the right open ports |
| `-sF`, `-sN`, `-sX`, `--scanflags PSH`, `--scanflags SYNFIN` | `vertical` and `strange_flags` |
| `-sN` with only 3 ports | `strange_flags` |
| One port on 60 hosts, closed or open, with `-sS`, `-sT` and `--data-length 30` | `horizontal` |
| `-f` (the questions in small pieces) | `vertical` with 100 `unseen` probes, and exit code 3 |
| False answers first, then `-sS` from the same port | `vertical`. In the flows the victim is the source, in the alert the scanner |
| `-D` with two false addresses | Three alerts. The capture does not show which address is real |
| 180 downloads from 60 hosts, and 5 closed ports | No alert, as it should be |
| `-sA`, `-sM`, `-sU`, `-sn`, or only 14 ports | No alert, see Limits |

For the flows, I recorded real traffic in the same way: downloads, pings, large packets in
fragments, and five kinds of `nmap` scan. netsentry and Wireshark's `tshark` read the same
addresses, ports, flags, sizes and times in every packet that netsentry accepts. The same is true
for 4,000 made packets, half of them IPv6.

A capture with 1,000,000 packets (670 MB) took 7 seconds and 21 MB of memory. The worst case is a
scan where every packet is a new flow: 1,000,000 of them took 20 seconds and 1.2 GB.

## Security decisions

| Decision | Reason |
|---|---|
| A bad packet is reported and gives exit code 3 | "Nothing found" in packets that nobody could read is a lie |
| A file that is cut, or that has an impossible length in it, stops the program | After a wrong length, nobody knows where the next packet begins |
| A packet can have 262,144 bytes, a block 16 MB, and there can be 1,000,000 flows | A length in the file is only a claim. 16 bytes could ask for 4 GB |
| Later fragments never give ports | They have none. Whatever is in this place was chosen by the sender |
| A TCP header that is split over two fragments is refused | No normal program sends this. The second one can hide the flags, or replace them ([RFC 1858](https://www.rfc-editor.org/rfc/rfc1858)) |
| `SYN+ACK`, and `RST+ACK` with the sequence number 0, are always answers | If the question is missing, the scanned server would look like the attacker. This happened in my test with `nmap -f` |
| What the asker sends does not make it a conversation. The other side must send something too | The asker may be an attacker who wants to look normal. An `ACK` and some data to a closed port are free |
| Every flow is looked at from both sides | An attacker can begin with a false answer (`SYN+ACK`). Then the victim is the source of the flow |
| Every mix of flags without `SYN`, `ACK` and `RST` is a scan, not only the famous three | `nmap --scanflags PSH` works as well as an Xmas scan |
| The time of a probe is the time of the question, not of the flow | Packets that were sent long before could make a fast scan look slow |
| An IPv6 source is a /64 network, not an address | One customer gets 2^64 addresses, enough for a new one for every question |
| An alert shows at most 100 open ports | A computer can say "open" for all 65,535 ports, to make the list useless |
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

- **An alert is a reason to look, not a proof.** A monitoring system that opens and closes a port on
  25 servers does the same as a scanner. A program with many dead addresses, such as BitTorrent, can
  also look like one, and so can an office with broken IPv6, because its /64 is one source.
- **The source can be false.** The sender writes his own address, so somebody can be blamed for a scan
  that he did not do. Be most careful with `unseen`: there, only the other side says that a question
  existed. Do not block addresses automatically because of these alerts.
- **A slow or small scan is not seen**: one port every 22 seconds, or 14 ports on each of 24 hosts.
  The same is true for a scan from many IPv4 addresses that share the work.
- **Some scans look like the end of an old connection**: `nmap -sA` and `-sM`. They are not found. UDP
  scans and ping sweeps are not found either.
- If a scanner opens a connection and the server speaks first, as SSH does, this can look like a
  short conversation. If the scanner sends a real request to an open port, he is a client.
- `detect` needs both directions. If the capture has only the packets of a client and not the answers,
  all his connections look like probes.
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
- In `flows`, if a flow began before the capture and there is no sure answer in it, the first sender
  is the source, and this can be wrong. And an attacker can send an answer without a question. Then
  the other side is the source. `detect` looks at the question and not at this field.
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
packet must still be counted. The scans are tested exactly at each limit, and together with tricks
that hide them or blame the victim. What it cannot see has tests too, so this page stays true. The
examples on this page are compared with the real output.
