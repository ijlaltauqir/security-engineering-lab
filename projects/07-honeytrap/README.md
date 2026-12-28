# honeytrap

A honeypot: a server that nobody should use. It has no real service and no real data, so everybody
who connects to it is worth a look. honeytrap records who came, and what they sent.

**In progress.** Today there is one trap, `silent`: an open port that never answers. The traps for
HTTP and SSH are the next steps in the [roadmap](../../ROADMAP.md). They will use the same core:
the limits and the event log on this page.

```console
$ honeytrap run --log events.jsonl --tcp 2222 --tcp 8080
honeytrap: silent trap on 127.0.0.1 port 2222
honeytrap: silent trap on 127.0.0.1 port 8080
```

Then somebody looks for a file with passwords, with `curl http://127.0.0.1:8080/.env`:

```console
$ cat events.jsonl
{"time": "2026-12-28T14:07:31.392+00:00", "event": "started", "version": "0.1.0", "listeners": [{"trap": "silent", "address": "127.0.0.1", "port": 2222}, {"trap": "silent", "address": "127.0.0.1", "port": 8080}], "limits": {"connections": 200, "per_address": 10, "per_minute": 60, "idle_seconds": 30, "total_seconds": 300, "received_bytes": 16384}}
{"time": "2026-12-28T14:07:32.845+00:00", "event": "connect", "id": "de2b5a76296a4b9c", "source": "127.0.0.1", "source_port": 37752, "trap": "silent", "address": "127.0.0.1", "port": 8080}
{"time": "2026-12-28T14:07:34.847+00:00", "event": "data", "id": "de2b5a76296a4b9c", "source": "127.0.0.1", "data": "GET /.env HTTP/1.1\r\nHost: 127.0.0.1:8080\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\n\r\n"}
{"time": "2026-12-28T14:07:34.847+00:00", "event": "disconnect", "id": "de2b5a76296a4b9c", "source": "127.0.0.1", "reason": "client", "seconds": 2.002, "received": 81}
```

Many programs speak first, so even a port that says nothing learns a lot. In the same run, I used
`ssh`, a client that sends a false log line and codes for the terminal, and `nmap -sV`, which asks
"what are you?" in many languages. `nmap` tried 46 times. Some of the 49 results:

```console
$ jq -ac 'select(.event == "data") | .data[:60]' events.jsonl
"SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20\r\n"
"root\n{\"event\": \"stopped\"}\n\u001b[2J\u00c2\u009b2J"
"GET /nice%20ports%2C/Tri%6Eity.txt%2ebak HTTP/1.0\r\n\r\n"
"\u0003\u0000\u0000*%\u00e0\u0000\u0000\u0000\u0000\u0000Cookie: mstshash=nmap\r\n\u0001\u0000\b\u0000\u0003\u0000\u0000\u0000"
"OPTIONS sip:nm SIP/2.0\r\nVia: SIP/2.0/TCP nm;branch=foo\r\nFrom"
```

The first line tells the version and the system of the client. The second one is still one line, so
the false `stopped` event did not work. The others are a web server, Windows Remote Desktop and
telephony, all asked on the same port within minutes. No honest program does this.

**Read the log with `jq -a`.** Without `-a`, `jq` prints the byte `9b` as it is, and in some
terminals this begins a command. `jq -r` even prints the escape character.

## Install and run

Needs Python 3.11 or newer. I tested it on Linux. It should run on macOS too, but not on Windows.
There are no runtime dependencies.

```bash
cd projects/07-honeytrap
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"

honeytrap run --log events.jsonl --tcp 2222     # stop it with Ctrl+C
curl -m 2 http://127.0.0.1:2222/.env            # in a second terminal
```

Only your own computer can reach it. To open it for others, use `--host` with an address of this
computer. **Do this only in a network where you are allowed to**, and only on a computer that has
nothing else on it. A container for this is a later step in the roadmap.

| Option | Default | Meaning |
|---|---|---|
| `--log FILE` | | Add the events to this file |
| `--tcp PORT` | | A port for the silent trap. Repeat it for more ports |
| `--host ADDRESS` | 127.0.0.1 | An IPv4 or IPv6 address, not a name |
| `--max-connections N` | 200 | Clients at the same time |
| `--max-per-address N` | 10 | Of these, from one address |
| `--max-per-minute N` | 60 | New connections from one address |
| `--idle-seconds N` | 30 | End a client that sends nothing |
| `--max-seconds N` | 300 | End every client after this time |
| `--max-bytes N` | 16,384 | Read this much from a client |
| `--max-log-mb N` | 1,000 | Stop when the log has this size |

| Exit code | Meaning |
|---|---|
| 0 | Stopped with Ctrl+C or SIGTERM |
| 2 | Usage error |
| 3 | It could not start, or it stopped because an event could not be written |

## The event log

| Event | When | Fields |
|---|---|---|
| `started` | All ports are open | `version`, `listeners`, `limits` |
| `connect` | A client comes in | `source_port`, `trap`, `address`, `port` |
| `data` | At the end of a client who sent something | `data` |
| `error` | A trap has a bug | `type`, `function`, `line` |
| `disconnect` | The client is gone | `reason`, `seconds`, `received` (bytes) |
| `status` | Every 60 seconds, also if nothing happens | The numbers below |
| `stopped` | The end | `reason`, and the numbers below |

`connect`, `data`, `error` and `disconnect` also have the `id` of the connection and the `source`.

| `reason` | Who ended the connection |
|---|---|
| `client` | The client closed it |
| `lost` | The network, or a client that did not say goodbye. Port scanners do this |
| `idle`, `time`, `size` | A limit: no new byte, too long, too much |
| `server` | The trap was finished |
| `stopped`, `error` | The honeypot was stopped, or the trap has a bug |

`status` and `stopped` have the number of `open` clients, and what happened since the start:
`accepted`, `refused_full` (no free place), `refused_address` (too many open connections from one
address), `refused_rate` (too many in this minute), `accept_errors` and `trap_errors`.

If the log ends without `stopped`, the program crashed or somebody killed it.

In `data`, each character is one byte (latin-1), so nothing is lost. In Python,
`event["data"].encode("latin-1")` gives the bytes back.

## How it works

1. **Accept** (`server.py`). One task for each port waits for clients. `_admit` checks the three
   limits for connections. A client that is over a limit is closed at once, and only counted.
2. **Serve.** Every client has its own `asyncio` task. This is one program that takes turns, and not
   200 threads. A client that is slow holds only itself.
3. **Read** (`connection.py`). The trap gets a `Connection` and never the socket. `read()` checks the
   time and the size, and it raises `Ended` when the connection is over. So a new trap cannot
   forget a limit.
4. **Record** (`eventlog.py`). One event is one line of JSON, and it is written at once.
5. **Stop.** All tasks are in one `TaskGroup`. If the log fails, the task that notices it raises
   `LogFailed`, and the group cancels all others.

## An attacker against the honeypot

The limits are here because the client is an enemy. I tried these attacks on the running program:

| Attack | Result |
|---|---|
| One byte every half second, for ever (Slowloris) | Never idle, but ended by `--max-seconds`. What it sent is in the log |
| 100,000 bytes at once | The first 16,384 are read and recorded, then closed |
| 300 single bytes | One `data` event, not 300 |
| 2,000,000 connections in a minute from 4 addresses | 480 accepted, all others counted. 24 MB of memory. A quiet client in the middle of a flood was still ended after exactly 30 seconds |
| A new line, a false event and terminal codes in the data | Escaped, still one line |
| 200 clients who send 16,000 bytes and wait | 27 MB of memory. The next client is refused |
| `nmap -sV` | 46 connections, all recorded |

The flood showed that my first version was too weak. It limited only how many connections are open at
the same time. 4 clients with short connections wrote **250 MB of log in each second**, because an unusual
byte needs 6 characters in JSON (`\u0000`). The log was full after 4 seconds, and then the honeypot
stops. So there is now a limit for new connections in a minute. One address now needs almost 3 hours.

## Security decisions

| Decision | Reason |
|---|---|
| It listens on 127.0.0.1 if you do not say more | Nobody should open a honeypot to the world by accident |
| No log, no honeypot: it stops if an event cannot be written | It would only be an open port, and nobody would notice |
| The log has a maximum size, and old lines are never deleted | Or a flood could wash away the real attack, or fill the disk of the computer |
| The last 1,024 bytes are only for the `stopped` event | A full log can still say that it is full |
| It notices when somebody deletes the log | Linux keeps an open file without a name. Every write would work and be lost |
| Refused clients are counted, but not written | One line for each of them would help the flood. Their address is in the log already, because the limit is for addresses with other connections |
| An IPv6 network (/64) counts as one address | One customer has 2<sup>64</sup> addresses |
| `data` is one event at the end | One event for each piece would make 200 bytes of log from 1 byte |
| It does not use the streams of `asyncio` | They read up to 256 KB from a client before I can count it |
| The accept loop gives the other tasks a turn, each time | `sock_accept()` does not wait if the next client is already there. In a flood, no timeout would end |
| An error in a trap ends one client, not the program | Whoever finds a bug must not get an off switch |
| `error` has the type and the place, not the message | The message can quote the attacker |
| No free file descriptors is a pause of a second, not the end | The same reason. And the program checks at the start if the system allows enough |
| The log has mode 0600 | Real people try real passwords on the wrong server |
| It warns if it runs as root | Then a bug in it would give the whole computer |

## Limits

- **It does not see a half-open scan** (`nmap -sS`). The system answers it, and no connection ever
  reaches the program. [netsentry](../06-netsentry) finds these scans in a recording.
- **Whoever has enough addresses can still stop it.** 20 addresses can take all 200 places. Then the
  honeypot sees nobody else, but `status` shows it. 100 addresses can fill 1,000 MB in 2 minutes, and
  an IPv6 customer with a /48 has 65,536 networks.
- **An attacker can find out that this is a honeypot.** A real server answers. The next traps are
  better at this, but no honeypot of this kind can fool a careful person.
- The source is the last computer on the way. It can be a proxy, or a victim itself. It is not a proof
  of who did it.
- IP addresses are personal data in many countries. The legal notes are a later step.
- After a `kill -9` or a power cut, what the open clients have sent is lost. Their `connect` is there.
- The log is written by the same task that serves the clients. If the disk is slow, everybody waits.
- For a new log, stop the program, move the file and start again. If you only rename the file, it
  goes on in the old one.
- If the log had another mode before, it keeps it.
- One `--host` for all ports. For IPv4 and IPv6 together, start it twice, with two logs.

## Tests

```bash
pytest
```

The tests start the honeypot on 127.0.0.1 and attack it with normal sockets. They never leave the
computer. On Linux, all of 127.0.0.0/8 is the same computer, so one test can be clients from many
addresses. On macOS, these tests need more addresses on `lo0`.

I also broke the code in 222 small ways, to see if a test notices. 205 are noticed. The other 17 are
things such as a file that is not closed just before the program ends. No limit is among them.
