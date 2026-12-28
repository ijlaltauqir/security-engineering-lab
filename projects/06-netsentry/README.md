# netsentry

Reads a recording of network traffic and finds port scans, ARP spoofing, DNS tunnels, programs that
call an attacker at regular times, and passwords that are sent without encryption. It works offline:
it only reads files, and it never listens on a network or sends anything.

```console
$ python tests/captures.py
wrote demo, scans, spoofing, tunnel, beacon, passwords, incident and hostile (.pcapng)
$ netsentry detect --format html incident.pcapng > report.html
```

![The HTML report: a summary, then a timeline with one bar for each alert, then the details](docs/report.png)

This made attack takes 40 minutes. Somebody looks for open ports, a device says that it is the router and
reads passwords, a program calls its master every minute, and at the end a file goes out in DNS names.

By default, every alert is one line of JSON:

```console
$ netsentry detect scans.pcapng
{"alert": "port_scan", "technique": "T1046", "rules": ["vertical"], "source": "203.0.113.7", "source_addresses": 1, "first": "2026-01-01T00:00:07+00:00", "last": "2026-01-01T00:00:09.400000+00:00", "probes": {"syn": 25}, "most_ports": {"host": "198.51.100.20", "ports": 25}, "most_hosts": {"port": 20, "hosts": 1}, "open": [{"host": "198.51.100.20", "port": 22}, {"host": "198.51.100.20", "port": 25}], "open_total": 2}
{"alert": "port_scan", "technique": "T1046", "rules": ["horizontal"], "source": "192.0.2.66", "source_addresses": 1, "first": "2026-01-01T00:00:20.100000+00:00", "last": "2026-01-01T00:00:23+00:00", "probes": {"syn": 30}, "most_ports": {"host": "192.0.2.101", "ports": 1}, "most_hosts": {"port": 445, "hosts": 30}, "open": [{"host": "192.0.2.107", "port": 445}], "open_total": 1}
{"alert": "port_scan", "technique": "T1046", "rules": ["strange_flags"], "source": "203.0.113.99", "source_addresses": 1, "first": "2026-01-01T00:00:30.022000+00:00", "last": "2026-01-01T00:00:33.389000+00:00", "probes": {"xmas": 3}, "most_ports": {"host": "198.51.100.20", "ports": 3}, "most_hosts": {"port": 22, "hosts": 1}, "open": [], "open_total": 0}
netsentry: port scans 3, ARP spoofing 0, DNS tunnels 0, beacons 0, cleartext passwords 0
netsentry: no ARP in this capture, so nobody can see spoofing
netsentry: no DNS in this capture, so nobody can see tunnels
netsentry: this capture is too short to see beacons
netsentry: packets 450, in 98 flows 450, ARP 0, not IP 0, later fragments 0, bad 0
```

Three scans, and each one is one line:

1. 203.0.113.7 tried 25 ports of one host. Two of them are open: 22 and 25.
2. 192.0.2.66 tried port 445 (Windows file sharing) on 30 computers of its own network. One of them
   is open. This is what an infected computer does.
3. 203.0.113.99 sent only three packets, but no normal program sends packets like these.

A client is in this capture too. He talked to 40 computers, more than any scanner, and gets no
alert. He really talked to them.

## Reports

| `--format` | For | Notes |
|---|---|---|
| `lines` | Other programs, such as `jq` | The default. One alert in each line |
| `json` | Keeping it, or sending it to a system | One object. It also says if the whole capture was read, and what it cannot show |
| `html` | Reading it, or sending it to a person | One page without scripts. It loads nothing, so it also works offline |

```console
$ netsentry detect --format json incident.pcapng 2>/dev/null | jq -c '.complete, .found'
true
{"port_scan":3,"arp_spoofing":1,"dns_tunnel":1,"beacon":1,"cleartext_password":3}
```

All three have the same field names and the same exit code. The page shows at most 100 alerts of each kind, the
heaviest ones, and says how many are missing. It is in the order of time, because one attack is often the first
step of the next one. Each bar goes from `first` to `last`. If a part
of the capture could not be read, the page has a red border and does not begin with `No alert`, but with:

```text
INCOMPLETE: a part of the capture could not be read. An attack may be missing
```

| Field of `json` | Meaning |
|---|---|
| `complete` | `false`: a part could not be read, so an attack can be missing |
| `problems`, `stopped` | The first 10 packets that could not be read, and why the rest of the file was not read |
| `first`, `last` | The time of the oldest and of the newest packet (UTC) |
| `packets`, `flows` | What happened to all packets |
| `notes` | What this capture cannot show, such as spoofing if there is no ARP in it |
| `found`, `alerts` | How many alerts of each kind, and all of them |

## How many alerts are false?

A tool that gives an alert for everything finds every attack, and nobody reads its alerts. So I made working days
in code ([`tests/office.py`](tests/office.py)): 20 people open websites for 8 hours, about 200,000 packets in
each day. Some servers do not answer, guests come and go, advertisements have random names, and old websites
have no encryption. Everybody is honest, so every alert is false. Then the same day again, with the attack from
above hidden in it:

```console
$ python tests/measure.py 100
20 people, 8 hours             days with an alert  alerts for each day
only people                    0 of 100            none
people, and the attack         100 of 100          port scans 3, ARP spoofing 1, DNS tunnels 1, beacons 1, cleartext passwords 3

one good program, 8 hours      days with an alert  alerts for each day
mail_program                   100 of 100          beacons 1
hourly_update                  0 of 100            none
monitoring                     100 of 100          port scans 1, beacons 30
virus_scanner                  100 of 100          DNS tunnels 1
forgotten_password             100 of 100          cleartext passwords 1
second_router                  99 of 100           ARP spoofing 0.99
broken_ipv6                    99 of 100           port scans 0.99

only people, smaller limits    days with an alert  alerts for each day
port scans, 10 ports or hosts  4 of 100            alerts 0.04
port scans, 5 ports or hosts   100 of 100          alerts 22.5
DNS tunnels, 250 bytes         0 of 100            none
DNS tunnels, 100 bytes         100 of 100          alerts 1
beacons, 14 of 20 pauses       12 of 100           alerts 0.12
beacons, 12 of 20 pauses       92 of 100           alerts 2.16
beacons, 10 of 20 pauses       100 of 100          alerts 17.5
```

**People cause no false alerts here, but good programs do, nearly every day.** This is the important part. If all 20
people have a mail program that looks every 5 minutes, there are 20 false alerts a day, and a real beacon is
rare. The rule says "this is regular", and not "this is evil". So look at each server once, and leave
out the ones that you know:

```bash
netsentry detect my.pcap | jq -c 'select(.alert != "beacon" or .server != "203.0.113.25")'
```

How to read these numbers:

- **0 of 100 is not "never".** If 3% of all such days had a false alert, there would still be a chance of 5% to see
  none in 100 days. So the true rate is most likely below 3%, and more cannot be said.
- **The last table shows that the days are not too easy.** With smaller limits, normal people do cause alerts. The
  limits for DNS and scans have a lot of room. The one for beacons has less: with 14 of 20 pauses and not 16, 12 of
  100 days have a false alert.
- `second_router` was missed on one day. The router had been silent for more than 5 minutes, and without the traffic of
  the people nobody knew that it is a router. Together with the people, it is an alert on this day too.
- **I made this traffic, so it has only what I thought of.** I chose all numbers in it, such as 25 seconds for the
  typical pause between two pages. A real network has programs that I do not know. The limits were chosen before this
  measurement, and I did not change them after it.

## Port scans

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

## ARP spoofing

In a local network, a computer knows the IP address of the router, but it needs the address of his
network card (the MAC address). So it asks everybody: "who has 192.0.2.1?" This is ARP. Nobody
checks the answer, so a liar can say "that is me". Then all packets for the internet go to him.
He reads them and hands them on, and the victim does not notice it.

```console
$ netsentry detect spoofing.pcapng
{"alert": "arp_spoofing", "technique": "T1557.002", "rules": ["gateway", "two_owners", "unasked"], "suspect": "02:00:00:00:00:66", "sent_by": ["02:00:00:00:00:66"], "first": "2026-01-01T00:00:20.500000+00:00", "last": "2026-01-01T00:00:48.501000+00:00", "gets_traffic": true, "addresses": [{"address": "192.0.2.1", "rules": ["gateway", "two_owners", "unasked"], "owners": ["02:00:00:00:00:01"], "claims": 15, "unasked": 15, "told": ["192.0.2.10"]}, {"address": "192.0.2.10", "rules": ["two_owners", "unasked"], "owners": ["02:00:00:00:00:10"], "claims": 15, "unasked": 13, "told": ["192.0.2.1"]}], "addresses_total": 2}
netsentry: port scans 0, ARP spoofing 1, DNS tunnels 0, beacons 0, cleartext passwords 0
netsentry: no DNS in this capture, so nobody can see tunnels
netsentry: this capture is too short to see beacons
netsentry: packets 142, in 12 flows 108, ARP 34, not IP 0, later fragments 0, bad 0
```

The device `02:00:00:00:00:66` told the client that it is the router, and told the router that it is the
client. It is in the middle now. And the attack worked: `gets_traffic` says that the packets of
the client really went to it.

This is [T1557.002](https://attack.mitre.org/techniques/T1557/002/) ARP Cache Poisoning in MITRE
ATT&CK. There are three rules:

| Rule | Broken when |
|---|---|
| `two_owners` | Two devices say within 5 minutes that they have the same address. If the first one is a router, the time does not matter |
| `gateway` | And it is the address of the router |
| `unasked` | 10 answers in 5 minutes, and nobody asked in the 5 seconds before them |

After 5 minutes of silence, a new owner is normal: a guest left, and somebody else got his address.
But a router does not leave.

**How does it know the router?** Not from ARP, because there everybody can say anything. It looks at who
receives the packets. If packets for 5 different IPv4 addresses were handed to one network card, it is
a router. You can also say it yourself, and this is much stronger:

```bash
netsentry detect --gateway 192.0.2.1=02:00:00:00:00:01 my.pcap
```

Then one false message is enough for an alert, and nobody can put the blame on the real router.
Take the MAC address from the label of the router, and not from `arp -a`: during an attack,
`arp -a` shows the liar. For a second router or a second MAC address, use the option again.

**One liar is one alert**, also if he lies to a hundred computers.

| Field | Meaning |
|---|---|
| `suspect` | The device that most likely lies |
| `sent_by` | Who sent the frames. If this is not the suspect, somebody lies in the name of another device |
| `first`, `last` | The time of its first and last message about these addresses (UTC) |
| `gets_traffic` | `true`: others hand it their packets as if it was a router. `null`: the capture does not say who received a packet |
| `addresses`, `addresses_total` | The first 100 addresses that it took, and the number of all |
| `owners` | Who most likely has this address. Empty if nobody else was seen |
| `claims`, `unasked` | How often it said "this is my address", and how often without a question |
| `told` | The first 100 computers that it told this |

**Who of the two is the liar?** This is only a good guess. It takes the one with more answers that nobody
asked for, then the one that fights about more addresses, and then the one that came later. "The
later one" alone would be wrong: if you start the capture during the attack, the liar is there first.

## DNS tunnels

Nearly every network lets DNS out, also when everything else is blocked. If I own `example.com`, my
server gets every question for a name that ends with `example.com`. So a program can cut a stolen
file into pieces, and ask for `<piece 1>.example.com`, `<piece 2>.example.com` and so on. The DNS
server of the victim itself carries them out. The answers can bring orders back.

In this capture, a client looks up 60 normal names, and a program on it sends 5,000 secret bytes out:

```console
$ netsentry detect tunnel.pcapng
{"alert": "dns_tunnel", "technique": "T1071.004", "rules": ["names"], "domain": "example.com", "sources": ["192.0.2.10"], "servers": ["192.0.2.53"], "first": "2026-01-01T00:00:10.500000+00:00", "last": "2026-01-01T00:00:55.500000+00:00", "messages": 46, "bytes": 4925, "longest_label": 60, "entropy": 4.99, "example": "ekzc3zieojbt2lse73mlnobvpzcm2mjjsa5mdvcvs6ref7prd6hswgrz6pb6.neyrini5zpwua7r6nnqfxgpigbw5u5ekmhqctkfd6qk3ajfbi3hq3gfjryop.tglgd6lhxwx56dttg5baye7y6xka63haphi3tbzxn4d3zoasq764rqby.t.example.com"}
netsentry: port scans 0, ARP spoofing 0, DNS tunnels 1, beacons 0, cleartext passwords 0
netsentry: no ARP in this capture, so nobody can see spoofing
netsentry: this capture is too short to see beacons
netsentry: packets 106, in 2 flows 106, ARP 0, not IP 0, later fragments 0, bad 0
```

46 questions, and they could carry 4,925 bytes. The 60 normal names are not in the alert.

**How it decides.** Long names, random names and many names are all signs of a tunnel, but each one alone
is weak. An attacker can use short names, or words from a dictionary, or only a few names. So netsentry
has no limit for each sign. It multiplies them, and the result is what the attacker really wants: bytes.

```text
bytes in one name = letters before the domain x entropy / 8
```

Entropy says how many bits one letter carries: 0 for `aaaaaaaa`, 4 for random hex, 5 for random base32. The
domain itself does not count, because it is always the same. Then all **different** names of one client for one
domain are added up, in a window of 5 minutes that slides over the capture. The same name again says
nothing new, so it does not count.

| Rule | Broken when | MITRE ATT&CK |
|---|---|---|
| `names` | One client told one domain 1,000 bytes in 5 minutes | [T1071.004](https://attack.mitre.org/techniques/T1071/004/) DNS |
| `not_dns` | One client sent 10,000 bytes to port 53 of one server, and they are not DNS | [T1571](https://attack.mitre.org/techniques/T1571/) Non-Standard Port |

1,000 bytes are about 10 long names or 200 short ones. This number is a choice between two mistakes. The
tunnel program `iodine` needs 1,400 bytes only to connect. And a browser would need about 150 different
names of one domain in 5 minutes, such as `d3k9x0q2m7v1ab.example.net`. The idea to measure
information, and not to look for a known tool, is from
[Paxson and others, USENIX Security 2013](https://www.usenix.org/conference/usenixsecurity13/technical-sessions/presentation/paxson).
The second rule is for programs that use port 53 only because the firewall lets it through, such as a VPN.

**One domain is one alert**, with all clients that broke the limit.

| Field | Meaning |
|---|---|
| `domain` | What somebody can own: `example.com`, or `example.com.pk`. `null` if it is not DNS |
| `sources` | The first 100 addresses that used the tunnel |
| `servers` | The first 100 DNS servers that they asked. If this is not your own one, look there first |
| `first`, `last` | The time of the first and the last message (UTC) |
| `messages`, `bytes` | How many, and how much they could carry. This is an estimate |
| `longest_label` | The longest part between two dots. 63 is the maximum in DNS |
| `entropy` | Bits per letter over all names together. About 4 is hex, 5 is base32, 6 is base64 |
| `example` | The name with the most data. A strange byte is written as a number, such as `\\046` |

## Beacons

A firewall stops connections that come from outside. So the program of an attacker, inside the network,
calls him: "any orders for me?" Then it sleeps, and calls again. Such a regular call is a **beacon**. The
connection is encrypted and looks like a website. But people open websites at random times, and a
program does not.

In this capture, a person opens one website 40 times, and a program calls its master 30 times. It sleeps
50 to 60 seconds:

```console
$ netsentry detect beacon.pcapng
{"alert": "beacon", "technique": "T1071", "rules": ["regular"], "source": "192.0.2.10", "server": "203.0.113.7", "port": 443, "first": "2026-01-01T00:00:05+00:00", "last": "2026-01-01T00:27:15.140915+00:00", "interval": 55.5, "connections": 30, "answered": 30}
netsentry: port scans 0, ARP spoofing 0, DNS tunnels 0, beacons 1, cleartext passwords 0
netsentry: no ARP in this capture, so nobody can see spoofing
netsentry: no DNS in this capture, so nobody can see tunnels
netsentry: this capture is long enough for beacons that call every 5 to 92 seconds
netsentry: packets 630, in 70 flows 630, ARP 0, not IP 0, later fragments 0, bad 0
```

The person is not in the alert. This is [T1071](https://attack.mitre.org/techniques/T1071/) Application
Layer Protocol in MITRE ATT&CK, which is part of Command and Control.

**How it decides.** All connections from one client to one port of one server are put in a row. What
counts is the pause between them. 20 pauses are compared with the middle one of them (the median):

| Limit | Value | Why |
|---|---|---|
| Close to the middle one | At most 30% longer or shorter | Attackers sleep a random time on purpose. This finds a program that sleeps up to 50% less |
| So many must be close | 16 of 20 | A call can be missing, or the user opened the same server too |
| The middle pause | At least 5 seconds | A program that downloads one file after the other is also very regular |
| One visit | Calls with less than 1 second between them | A program can open two connections each time |

Then the window moves on by one pause. So a beacon is also found if it is only regular at night, when nobody
uses the computer.

These numbers are measured, with calls that I made in code. My first idea was the usual one: the median of the
differences must be small. "16 of 20" finds a program that sleeps up to 50% less just as well, but it gives fewer
false alerts:

| 400 recordings each | 16 of 20 | Median of the differences |
|---|---|---|
| A program that sleeps up to 50% less, 21 calls | 92% found | 91% found |
| The same, 61 calls | 100% found | 100% found |
| Up to 70% less, 61 calls | 47% found | 90% found |
| 1,000 calls at random times, on average every 0.5, 4, 7, 60 or 600 seconds | 0% false alerts | 0% to 19% false alerts |

**A short capture cannot show a slow beacon.** For one call in an hour, 20 hours are needed. So `detect` always
says which beacons it could see in this capture.

| Field | Meaning |
|---|---|
| `source`, `server`, `port` | Who calls whom |
| `first`, `last` | The time of the first and the last regular call (UTC) |
| `interval` | The middle pause in seconds. If the program changed its sleep time, one of the two, and not a number between them |
| `connections` | All connections between `first` and `last` |
| `answered` | How many of them the server accepted. 0 means that the server is gone, but the program is still there |

## Passwords without encryption

HTTP and FTP send a password as it is. Everybody on the way can read it: a computer in the same Wi-Fi, a
false router (see above), the provider. This is not an attack, but it makes the attack
[T1040](https://attack.mitre.org/techniques/T1040/) Network Sniffing easy.

```console
$ netsentry detect passwords.pcapng
{"alert": "cleartext_password", "technique": "T1040", "rules": ["basic"], "sources": ["192.0.2.10"], "server": "192.0.2.1", "port": 80, "first": "2026-01-01T00:00:00.030000+00:00", "last": "2026-01-01T00:00:00.040000+00:00", "logins": 2, "users": ["ad***"]}
{"alert": "cleartext_password", "technique": "T1040", "rules": ["form"], "sources": ["192.0.2.10"], "server": "198.51.100.20", "port": 80, "first": "2026-01-01T00:00:05.040000+00:00", "last": "2026-01-01T00:00:05.040000+00:00", "logins": 1, "users": ["al***"]}
{"alert": "cleartext_password", "technique": "T1040", "rules": ["ftp"], "sources": ["192.0.2.10"], "server": "198.51.100.20", "port": 21, "first": "2026-01-01T00:00:09.030000+00:00", "last": "2026-01-01T00:00:09.030000+00:00", "logins": 1, "users": ["al***"]}
netsentry: port scans 0, ARP spoofing 0, DNS tunnels 0, beacons 0, cleartext passwords 3
netsentry: no ARP in this capture, so nobody can see spoofing
netsentry: no DNS in this capture, so nobody can see tunnels
netsentry: this capture is too short to see beacons
netsentry: packets 21, in 4 flows 21, ARP 0, not IP 0, later fragments 0, bad 0
```

The first one is the web page of a router, the second one a login form, and the third one an FTP server.
**One server and port is one alert**, because there is one thing to do: turn on HTTPS or SFTP there, and
then change the passwords.

| Rule | How the password was sent |
|---|---|
| `basic` | In the header `Authorization: Basic` of HTTP. It looks like a secret code, but it is only Base64, and everybody can read this |
| `form` | In a form or in JSON, in the body of an HTTP request |
| `url` | In the address, such as `/login?password=...`. This is the worst place, because it is also in the history of the browser and in the log of the server |
| `ftp` | With the commands `USER` and `PASS`. The mail protocol POP3 has the same ones |

| Field | Meaning |
|---|---|
| `sources` | The first 100 addresses that sent a password |
| `server`, `port` | Who got it |
| `logins` | How many logins were sent. With `basic`, every request is one |
| `users` | The first two letters of the first 100 user names |

**The password is in no alert and in no error message.** The user name is only shown in part, because it can be
a secret too: some services take a key as the user name, and people type their password into the wrong field.

## Flows

`detect` looks for scans in flows, and `flows` shows them. A flow is one conversation between two programs.
Here is a computer that asks for an address (port 53), opens a website (port 443), and tries a
port that is closed (8443):

```console
$ netsentry flows demo.pcapng
{"protocol": "udp", "source": "192.0.2.10", "source_port": 50001, "destination": "192.0.2.53", "destination_port": 53, "start": "2026-01-01T00:00:00+00:00", "seconds": 0.012, "sent": {"packets": 1, "bytes": 57}, "received": {"packets": 1, "bytes": 73}}
{"protocol": "tcp", "source": "192.0.2.10", "source_port": 50002, "destination": "198.51.100.20", "destination_port": 443, "start": "2026-01-01T00:00:00.020000+00:00", "seconds": 0.111, "sent": {"packets": 5, "bytes": 500, "flags": ["FIN", "SYN", "PSH", "ACK"]}, "received": {"packets": 3, "bytes": 1320, "flags": ["FIN", "SYN", "PSH", "ACK"]}}
{"protocol": "tcp", "source": "192.0.2.10", "source_port": 50003, "destination": "198.51.100.20", "destination_port": 8443, "start": "2026-01-01T00:00:00.200000+00:00", "seconds": 0.03, "sent": {"packets": 1, "bytes": 40, "flags": ["SYN"]}, "received": {"packets": 1, "bytes": 40, "flags": ["RST", "ACK"]}}
netsentry: packets 12, in 3 flows 12, ARP 0, not IP 0, later fragments 0, bad 0
```

12 packets became 3 lines. The last one is a probe: one `SYN` as a question, and `RST` ("closed")
as the answer. One of them is normal, and a port scan is a thousand of them.

## Captures that lie

Every byte in a capture was written by the sender, and the sender may be the attacker. The file
`hostile.pcapng` has five tricks and one honest packet:

```console
$ netsentry flows hostile.pcapng
{"protocol": "tcp", "source": "203.0.113.7", "source_port": 40000, "destination": "198.51.100.20", "destination_port": 22, "start": "2026-01-01T00:00:03+00:00", "seconds": 0.0, "sent": {"packets": 1, "bytes": 40, "flags": ["SYN"]}, "received": {"packets": 0, "bytes": 0, "flags": []}}
netsentry: packets 6, in 1 flows 1, ARP 0, not IP 0, later fragments 1, bad 4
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
netsentry detect --gateway 192.0.2.1=02:00:00:00:00:01 my.pcap    # you know your router
netsentry detect --format html my.pcap > report.html    # then open it in a browser
zcat old.pcap.gz | netsentry detect -    # a packed file
netsentry detect my.pcap | jq -c 'select(.domain != "example.net")'    # you know this domain
netsentry detect my.pcap | jq -c 'select(.alert == "beacon" and .answered == 0)'    # calls a dead server
netsentry flows my.pcap | jq -c 'select(.received.packets == 0)'    # questions without an answer
```

A capture shows which websites you visit, and sometimes passwords. Do not share it. In this
repository, Git ignores `*.pcap` and `*.pcapng`.

It reads pcap and pcapng, in both byte orders, with times in microseconds or nanoseconds, and
packets from Ethernet (with VLANs), `tcpdump -i any`, tunnels (`tun0`) and the loopback of macOS.
Use the name of the network card and not `any`: only then the capture says who received a packet.

One line of `flows` has these fields:

| Field | Meaning |
|---|---|
| `source`, `destination` | `source` is the side that began |
| `source_port`, `destination_port` | `null` if the protocol has no ports, such as `icmp` |
| `start`, `seconds` | The first packet (UTC), and the time until the last one |
| `sent`, `received` | Traffic from the source, and back to it. `bytes` includes the IP header |
| `flags` | Every TCP flag that was seen in this direction. Only TCP has it |

After a pause of 5 minutes, the same addresses and ports are a new flow. For TCP, so is a new `SYN` with a new
number. Flows, alerts and reports go to standard output, and the summary to standard error.

| Exit code | Meaning |
|---|---|
| 0 | The whole capture was understood. With `detect`: and there is nothing to report |
| 1 | `detect` found an attack, or a password without encryption |
| 2 | Usage error |
| 3 | A part could not be read or trusted, or there was no IP or ARP packet. With `detect`: or a message to port 53 is not DNS, or a part of a web request is missing |

Code 3 wins over code 1, because then the list of attacks may be too short. The attacks that were
found are still printed.

## How it works

1. **Read the file** (`capture.py`). A capture file is a list: time, length, bytes. Nothing in it
   is loaded before its length is checked.
2. **Read the headers** (`packets.py`). Ethernet, then IP, then TCP or UDP. Each header is one
   line of `struct`, and each length must fit to the bytes that are really there.
3. **Group** (`flows.py`). A question and its answer have the same two ends, in the other order.
   So the key of a flow is a set, which has no order.
4. **Count** (`reader.py`). Every packet is in a flow, ARP, skipped or bad. Nothing disappears.
5. **Listen to ARP** (`arp.py`). `ArpWatch` sees every packet on its way to the flows. It remembers
   who said "this is my address" and when, who asked, and who gets packets for whom. Who is the liar
   is decided at the end, when everything is known.
6. **Listen to DNS** (`dns.py` and `tunnels.py`). `read_name` reads the name in a question. `split_name`
   cuts it into the domain and the part that the client chose. `DnsWatch` keeps one `Talk` for each client
   and domain, with all names of the last 5 minutes and their sum.
7. **Listen to HTTP and FTP** (`cleartext.py`). TCP cuts a request into packets, and the cut can be in the
   middle of a password. So `Message` collects the pieces, and puts them in order by their TCP number. Then
   `find_logins` looks for a password, but it returns only the rule and the user.
8. **Detect scans** (`scans.py`). `kind_of_probe` decides for each flow if it is only a question. Then a
   `Window` moves over the probes of each source and keeps running totals, so the last port of a
   scan costs the same as the first one.
9. **Detect beacons** (`beacons.py`). `find_beacons` takes the start of every connection from the flows, and
   `_is_regular` compares 20 pauses.
10. **Report** (`detect.py`, `alerts.py`, `report.py`, `webpage.py`). `detect` runs all steps and returns one
    `Report`. Every alert in it is a dictionary, and all three formats are made from the same ones. In the HTML page,
    `tag` builds each element and escapes everything that it did not build itself, and `place` calculates where a
    bar begins and how long it is.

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

For ARP, I built a small network with a router, two clients, an attacker and a web server with 21
addresses. I recorded it at the victim, in the switch, and with `tcpdump -i any`:

| Traffic | Result |
|---|---|
| Two clients open websites, pings, 10 announcements | No alert, as it should be |
| `arpspoof` against the client and the router | One alert. All three rules, and `gets_traffic` is true |
| The same, but the capture began during the attack | One alert, with the right suspect. On the network card of the victim only `unasked`, because the real router was never seen |
| `arpspoof` without a victim, so it lies to everybody | One alert, with all three rules |
| When `arpspoof` ends, it sends the true address 5 times | The router gets no blame |
| A second router takes the address, and this is no attack | One alert, without `unasked`. With both MAC addresses in `--gateway`: none |
| All of these with `tcpdump -i any` | The same alerts, but without `gateway`, and `gets_traffic` is `null` |

For DNS, I used two real tunnel programs, `iodine` 0.7.0 and `dns2tcp` 0.5.2, in a small virtual network with
a client, a DNS server (dnsmasq or unbound) and a computer of the attacker:

| Traffic | Result |
|---|---|
| A file of 600,000 bytes goes out | One alert after 20 questions. `bytes` says 612,586 (iodine) and 623,168 (dns2tcp) |
| The same file comes in | One alert, but `bytes` is only 25,741 and 10,934. The file is in the answers, and nobody counts them |
| iodine only connects, and then does nothing | One alert, while it connects |
| dns2tcp only connects, and then does nothing | One alert after 99 seconds |
| iodine talks to its own server directly. Then it does not use DNS any more, only the port | `not_dns`, and exit code 3 |
| The same, but only 20 pings | No alert, but exit code 3 |
| 3,000 normal lookups of 300 names, before and behind a DNS server that changes the case (`NEwS.SItE51.exAMPLe`) | No alert. The largest sum is 110 of 1,000 bytes |
| `nmap -sL` looks up the names of 256 addresses | No alert |
| `nmap -sL` looks up the names of 4,096 addresses | One alert, see Limits |

In all 26,587 messages of these recordings and in 100,000 damaged ones, netsentry and the library
dnspython read the same names. The only difference: in an "update" message, dnspython does not call the name
a question.

For passwords, I sent 11 logins with real programs (curl, wget, Python, the `ftp` command) to nginx and
vsftpd, each one to another address or port. Two of them were made to be difficult: one has 6,000 bytes before
the login, and one has the password in its second packet, after 11,000 bytes, in the fourth request of a connection.

| Traffic | Result |
|---|---|
| 5 times Basic (one through a proxy), 2 forms, 1 JSON, 1 URL, 3 times FTP | All 11 found, with the right rule |
| 40 downloads, 2 logins over HTTPS, a public FTP server, 2 uploads, a Digest login, a search for "reset password" | No alert |
| Any of the passwords in the output | Never |

Wireshark's `tshark` finds a password at the same 11 places, and at the public FTP server.

For beacons, eight programs called a server at the same time, for 7 minutes:

| Program | Calls | Result |
|---|---|---|
| Sleeps 8 seconds | 54 | Alert, `interval` is 8.0 |
| Sleeps a random time from 6 to 12 seconds | 50 | Alert, 8.2 |
| Always uses the same source port, every 7 seconds | 62 | Alert, 7.0. Before my fix in `flows.py`, this was one flow |
| Calls a server that never answers, and Linux sends every `SYN` again | 24 | Alert, 18.0 with `answered` 0 |
| Opens two connections each time | 86 | Alert, 10.0 |
| Calls at random times, on average every 7 seconds | 47 | No alert |
| Downloads a file every 1.5 seconds | 286 | No alert, because it is too fast |
| Opens one server like a person, with short and long pauses | 33 | No alert |

For the report, I recorded a client and a server for 140 seconds: 16 downloads at random times, a program that calls
every 6 seconds, one `nmap -sS`, and one login with a password. The page has three alerts, and the scan and
the login are at the times that I wrote down. Then I put HTML with a script into every text of an alert, and opened the page in Chromium.
Nothing ran. I also turned off the escaping, as if I had forgotten it. Then the Content-Security-Policy blocked
every script, style and picture. Without the policy too, the script did run, so this test can really fail.

For the flows, I recorded real traffic in the same way: downloads, pings, large packets in
fragments, and five kinds of `nmap` scan. netsentry and Wireshark's `tshark` read the same
addresses, ports, flags, sizes and times in every packet that netsentry accepts. The same is true
for 4,000 made packets, half of them IPv6.

A capture with 1,000,000 packets (720 MB) took 8 seconds and 16 MB of memory. The worst case is a
scan where every packet is a new flow: 1,000,000 of them took 21 seconds and 1.2 GB. An ARP flood
with a new device in every message took 21 seconds and 1 GB, until it stopped at the limit. 1,000,000
normal DNS questions took 15 seconds and 19 MB. A flood of new domains with very long names took 9 seconds and
1.3 GB, until it stopped at the limit. 1,000,000 web requests with a password took 30 seconds and 21 MB, and
1,000,000 calls of one beacon took 21 seconds and 1 GB. With 20,000 false MAC addresses, the JSON has 15 MB, but the
page only 110 KB.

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
| The router is known from the packets that others give it, not from what it says | In ARP, a liar can say everything |
| "The first one is right" is not used to find the liar | If the capture began during the attack, this would blame the real router |
| A question with a false address counts like an answer | Linux also learns from questions, I tried this too. So an attacker does not need answers |
| Both hardware types of ARP (1 and 6) are read, and an unknown kind of message is a bad packet | Linux believes both, I tried it. An attacker could hide behind the one that is skipped |
| `detect` says it if there was no ARP or no DNS in the capture | "ARP spoofing 0" must not sound like "I looked, and there was nothing" |
| The bytes in the names are the limit, not the length, the entropy or the number alone | An attacker can make each one small. But all three together are his stolen file, and he does not want to make this small |
| Every new name counts at least 1 byte | `a`, `aa`, `aaa` has no entropy, but the number of letters can be the message |
| The domain is compared in lower case, but the names are not | DNS does not care about case. With `ExAmPlE.com` a tunnel could look like many domains. But in the names of dns2tcp, `a` and `A` are different data |
| Only endings that are in the Public Suffix List, such as `co.uk`, have a longer domain | With a guess like "`com` and two letters", the owner of such a domain gets a new "domain" for every question |
| An IPv6 client is a /64 network here too | It can use a new address for every question |
| A message to port 53 that is not DNS gives exit code 3 | "0 tunnels" is a lie if nobody could read the messages |
| A cut message is never called "not DNS" | The capture is guilty, and not the client |
| A cut TCP packet to port 53 is never "read", also if there is a good question in it | More questions can be in the part that is missing, for example in a second fragment |
| No pointer in a question is followed | A pointer that points to itself never ends. In a question there is nothing to point to |
| At most 200,000 names in 5 minutes | An attacker can invent as many as he wants, and each one needs memory |
| A name in an alert has only letters, digits and `-_+/=`. All others are written as numbers | The attacker chooses every byte. It could be a command for your terminal, or a dot that makes one name look like another |
| `find_logins` returns the rule and the user, but not the password. Errors do not have it either | The alerts go into tickets and logs. A tool that finds a password must not send it to more people |
| Only two letters of a user name are shown | It can be a key, or a password in the wrong field. This is enough to find the account |
| A field with a name like `userPassword` is never the user | It has "user" in it, and the first letters of the password would be in the alert |
| HTTP and FTP are known by their first word, on every port | Many web pages of devices use port 8080 or 8000 |
| A request with a missing piece gives exit code 3 | "0 passwords" is a lie if nobody could read the request. The same is true for ports 80 and 21, if the capture saved only the headers |
| Only 16 KB of a request are kept, and 50,000 requests | A request can be a whole film. And pieces that overlap could fill the memory |
| JSON is not parsed, only searched | A body with thousands of brackets stops the parser of Python |
| A new `SYN` with a new number is a new flow. With the same number, it is not | A program that always uses the same source port would be one long flow, and no beacon. But a `SYN` that got no answer is sent again, and this is no new call |
| Each IPv6 address is a client of its own here, not each /64 | A whole office is one /64. Its calls together would hide the beacon of one computer |
| The summary says which beacons this capture can show | "beacons 0" in a recording of 5 minutes proves almost nothing |
| A wrong `--gateway` stops the program | If it was ignored, you would think that your router is protected |
| At most 500,000 devices, addresses and questions | An attacker can invent a new one for every message |
| Every network card in a file has its own clock and type | With the clock of the first one, a packet can be 50,000 years in the future |
| In the terminal, output is only JSON, and errors never quote the capture | Nothing from a packet can reach the terminal as a command |
| In the page, all text is escaped, and a Content-Security-Policy forbids scripts and everything from outside | An attacker can ask for a DNS name with `<script>` in it. Two defences, because one can have a mistake |
| The page shows at most 100 alerts of each kind, the heaviest ones, and says how many are missing | If it showed the first 100, an attacker could cause 100 small ones and hide behind them |
| The first line of a report never says "No alert" if a part could not be read | Somebody reads this page next week, and never saw the exit code |
| `json` is one object and not one line per alert | If the disk is full, half of it is not valid JSON. Half of the lines looks like a small result |
| If standard error is closed (`2>&-`), the summary is not printed | Python would write it into the JSON. This happened to me |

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
- **The rate of false alerts is measured in traffic that I made**, and not in a real network. See above.
- **The timeline shows when, and not how bad.** Nothing says which alerts belong together. A bar is at least 0.5% of the
  width, so a short alert looks longer than it was. If one packet has a wrong time, years away, all bars are in one
  place. The exact times are in the details.
- The heaviest alerts can be false ones too. If the page says that some are not shown, look into the JSON.
- **A report has private data in it**: who talked to whom, names of domains, the beginning of user names. Treat it like
  the capture.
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
- **ARP: a normal change can look the same.** A second router that takes over with its own MAC address,
  a computer that answers for a sleeping one, or one computer with two network cards. If one capture has
  two networks (VLANs) that use the same address, this is an alert too.
- **ARP: the suspect is a guess**, and an attacker can use this. If he sends 50 true messages in the name
  of the router and only one false one, the router is the suspect. `--gateway` stops this trick.
- **ARP: a quiet liar can stay unseen.** If the real owner is not in the capture, or was silent for 5
  minutes, and the liar only answers questions or lies less than 10 times in 5 minutes, nothing is
  strange. `--gateway` helps here too.
- ARP: an attacker who invents a new MAC address for every message gets an alert for every one. With
  `jq 'select(.gets_traffic)'` you see the one who really gets packets.
- ARP is only for IPv4. The same attack in IPv6 (NDP) is not found, and also not a false router from
  DHCP, a router advertisement or an ICMP redirect.
- **DNS: a normal program can look the same.** Some virus scanners ask for the hash of a file as a name. A
  mail server asks a blocklist for every sender. Some advertisements have a new random name on every page,
  and 50 such pages in 5 minutes are enough. So are 600 reverse lookups in one /16 network. Look at `domain`,
  and leave it out with `jq` if you know it.
- **DNS: record at the clients, not behind your DNS server.** Behind it, all clients look like one, and the
  sum of a whole office can break the limit.
- **DNS: a slow tunnel is not found.** 900 bytes in 5 minutes are 260 KB in a day, and this is enough for
  many passwords. The same is true for a tunnel over many domains, or from many IPv4 addresses.
- DNS: for names with only 2 to 4 letters, the estimate is up to 4 times too low, because entropy needs
  more letters to see something. So a tunnel with tiny names can carry more than 1,000 bytes.
- **DNS: only the names are read**, and not the answers. A program that asks for one name all the time and
  gets a new order in each answer is not found.
- **DNS: a client that talks to a server of the attacker directly has more places to hide**: names without a
  common domain, or data after the question. Your firewall can stop this. Allow port 53 only to your own
  DNS server.
- DNS inside HTTPS or TLS (DoH, DoT) is encrypted, and DNS on another port than 53 is not looked at.
- DNS: over TCP, a long message is split into several packets, and only the first one can be read. The others
  count as "not DNS". This gives exit code 3, and an alert only after 10,000 bytes.
- DNS: the list of endings such as `co.uk` is short. If yours is missing, several domains are one alert.
  `example` shows the right one.
- `example` can have a piece of the stolen data in it. Be careful who can read your alerts.
- **Beacons: many good programs are regular too**: updates, mail, monitoring, a weather widget. The alert says only
  "this is a program, and not a person". Look who the server is, and leave it out with `jq` if you know it.
- **Beacons: people can look regular by accident**, if most of their pauses are of a similar length. In my
  measurement, this was 2% for a typical curve (log-normal), but 84% if no pause was under 5 seconds and most
  were only a little longer.
- **Beacons: it is easy to hide from this.** A sleep that is random by more than 60%, a new server or a new port
  for each call, less than 21 calls, more than one call in 5 seconds, or many extra calls at random times.
- **Beacons: one connection that stays open is not a beacon here**, also if a message goes over it every minute. UDP
  (also HTTP/3), DNS and ICMP have no connections, and are not looked at.
- Beacons: if a person uses the same server at the same time, his calls hide the program. This happens with
  servers that have many websites, such as a CDN.
- **Passwords: only logins with a password are found.** A cookie or a token (`Bearer`) without encryption is just as
  bad, but there is no alert. The hash of a `Digest` login is not reported either. Telnet, SMTP, IMAP and
  HTTP/2 without encryption are not read, and also not a form with files (`multipart`) or a body that is
  packed or sent in chunks.
- Passwords: a field is known by its name, such as `password` or `pwd`. With another name, such as `secret`, it is
  not found. And `forgot_password=1` is an alert, although this is no password.
- Passwords: if the first packet of a request is missing, nobody knows that the rest is a request. And after
  16 KB, or if 50,000 newer requests came, the rest is not looked at.
- `logins` does not say if the password was right.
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
that hide them or blame the victim. For ARP, 2,000 random steps of an honest network give no alert,
and one lie at any point, soon after a message of the real owner, is found. For DNS, a tunnel is tested
exactly at the limit, and with tricks that make it look small: names without entropy, a domain in
changing case, a new address or a new subdomain for every question. For beacons, each limit is tested
exactly, and random calls of four speeds give no alert. For passwords, each kind of login is cut at every
byte into two packets, and sent in the wrong order. 3,000 damaged logins do not stop the program, and no result
has a password in it. For the page, 500 random and 12 hostile texts are put into every place of a report, and its
elements must stay the same. The first of the 100 days is measured again in each run, and compared with the tables
above. What it cannot see has tests too, so this page stays true. The examples on this page are compared with the
real output.
